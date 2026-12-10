package runner

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/katana/pkg/engine/common"
	mapsutil "github.com/projectdiscovery/utils/maps"
	"github.com/stretchr/testify/require"
)

// snapshotEngine answers the checkpoint questions SaveState asks and records
// how it was asked.
type snapshotEngine struct {
	snapshotCalls int
	seedInFlight  []bool
}

func (e *snapshotEngine) Crawl(string) error { return nil }
func (e *snapshotEngine) Close() error       { return nil }

func (e *snapshotEngine) Checkpoint() map[string]*common.SeedState    { return nil }
func (e *snapshotEngine) SetResumeState(map[string]*common.SeedState) {}
func (e *snapshotEngine) FinishedVisited() []string                   { return nil }
func (e *snapshotEngine) SetResumeVisited([]string)                   {}

func (e *snapshotEngine) SnapshotState(inFlight func(string) bool) (map[string]*common.SeedState, []string) {
	e.snapshotCalls++
	e.seedInFlight = append(e.seedInFlight, inFlight("https://a.example"), inFlight("https://b.example"))
	return map[string]*common.SeedState{
		"https://a.example": {Pending: []common.RequestState{{URL: "https://a.example/left"}}},
	}, []string{"https://b.example/seen"}
}

// the file is written from one read of the crawler, so a seed cannot be
// checkpointed and also missing from the URLs of the seeds that finished
func TestSaveStateWritesOneSnapshot(t *testing.T) {
	fake := &snapshotEngine{}
	r := &Runner{
		crawler: fake,
		state:   &RunnerState{InFlightUrls: mapsutil.NewSyncLockMap[string, struct{}]()},
	}
	require.NoError(t, r.state.InFlightUrls.Set("https://a.example", struct{}{}))

	path := filepath.Join(t.TempDir(), "resume.cfg")
	require.NoError(t, r.SaveState(path))

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var state RunnerState
	require.NoError(t, json.Unmarshal(data, &state))
	require.Contains(t, state.Seeds, "https://a.example")
	require.Equal(t, []string{"https://b.example/seen"}, state.Visited)

	require.Equal(t, 1, fake.snapshotCalls, "one read of the crawler, not one per question")
	require.Equal(t, []bool{true, false}, fake.seedInFlight, "the crawler is asked about the runner's in-flight set")
}
