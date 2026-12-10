package common

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/katana/pkg/utils/queue"
	"github.com/projectdiscovery/networkpolicy"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

func newExcludePolicy(t *testing.T, excludes ...string) *networkpolicy.NetworkPolicy {
	t.Helper()

	np, err := networkpolicy.New(networkpolicy.Options{DenyList: excludes})
	require.NoError(t, err)
	return np
}

// A host the -exclude policy denies is not requested when a crawled page links
// to it. The runner checks the policy on the seed targets only, so without the
// check in Enqueue every discovered link to an excluded host is fetched.
func TestEnqueueSkipsExcludedHost(t *testing.T) {
	shared, writer := newTestShared(3)
	shared.Options.NetworkPolicy = newExcludePolicy(t, "10.0.0.1")
	q, _ := queue.New("depth-first")

	shared.Enqueue(q,
		&navigation.Request{Method: http.MethodGet, URL: "http://10.0.0.1/admin", Depth: 1},
		&navigation.Request{Method: http.MethodGet, URL: "https://example.com/page", Depth: 1},
	)

	require.Equal(t, 1, q.Len(), "only the host the policy allows is queued")
	item := <-q.Pop()
	require.NotNil(t, item)
	require.Equal(t, "https://example.com/page", item.(*navigation.Request).URL)
	require.Empty(t, writer.results, "an excluded URL is not reported as a crawl result")
}

// The policy covers a regex exclusion as well as an address, and it keeps
// applying at every depth.
func TestEnqueueSkipsExcludedRegexAtAnyDepth(t *testing.T) {
	shared, _ := newTestShared(5)
	shared.Options.NetworkPolicy = newExcludePolicy(t, `excluded\.test`)
	q, _ := queue.New("depth-first")

	shared.Enqueue(q,
		&navigation.Request{Method: http.MethodGet, URL: "https://excluded.test/page", Depth: 1},
		&navigation.Request{Method: http.MethodGet, URL: "https://excluded.test/deep/page", Depth: 4},
		&navigation.Request{Method: http.MethodGet, URL: "https://example.com/page", Depth: 1},
	)

	require.Equal(t, 1, q.Len(), "no URL on the excluded host is queued at any depth")
	item := <-q.Pop()
	require.NotNil(t, item)
	require.Equal(t, "https://example.com/page", item.(*navigation.Request).URL)
}

// Without -exclude nothing is filtered.
func TestEnqueueKeepsURLsWithoutExcludePolicy(t *testing.T) {
	shared, _ := newTestShared(3)
	q, _ := queue.New("depth-first")

	shared.Enqueue(q, &navigation.Request{Method: http.MethodGet, URL: "http://10.0.0.1/admin", Depth: 1})

	require.Equal(t, 1, q.Len())
}

// -e is a host filter, so a value that also matches a path must not drop an
// in-scope path on a host the user allowed.
func TestEnqueueKeepsInScopePathOnAllowedHost(t *testing.T) {
	shared, _ := newTestShared(3)
	shared.Options.NetworkPolicy = newExcludePolicy(t, "admin")
	q, _ := queue.New("depth-first")

	shared.Enqueue(q, &navigation.Request{Method: http.MethodGet, URL: "http://127.0.0.1:8000/admin/panel", Depth: 1})

	require.Equal(t, 1, q.Len(), "a path that matches an exclude value is still queued on an allowed host")
	item := <-q.Pop()
	require.NotNil(t, item)
	require.Equal(t, "http://127.0.0.1:8000/admin/panel", item.(*navigation.Request).URL)
}

// The http client follows a redirect itself, so the target never reaches
// Enqueue. The policy has to be applied to the redirect target too.
func TestRedirectToExcludedHostIsNotFollowed(t *testing.T) {
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	start := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/redirected", http.StatusFound)
	}))
	defer start.Close()

	shared, _ := newTestShared(3)
	// only the policy decides here, so the assertion cannot pass on scope alone
	shared.Options.ScopeManager = nil
	shared.Options.NetworkPolicy = newExcludePolicy(t, regexp.QuoteMeta(strings.TrimPrefix(target.URL, "http://")))

	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	client, _, err := BuildHttpClient(dialer, &types.Options{Timeout: 5}, nil, shared.redirectValidator("127.0.0.1"))
	require.NoError(t, err)

	req, err := retryablehttp.NewRequest("GET", start.URL+"/r", nil)
	require.NoError(t, err)
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	require.Equal(t, http.StatusFound, resp.StatusCode, "the redirect response is returned as it is")
	require.Equal(t, target.URL+"/redirected", resp.Header.Get("Location"), "the Location stays available for discovery")
	require.Zero(t, targetHits.Load(), "the excluded host is never requested")
}

// The same redirect is followed when the policy allows the target, so the test
// above fails on the behavior it names, not on redirects in general.
func TestRedirectToAllowedHostIsFollowed(t *testing.T) {
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	start := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/redirected", http.StatusFound)
	}))
	defer start.Close()

	shared, _ := newTestShared(3)
	shared.Options.ScopeManager = nil
	shared.Options.NetworkPolicy = newExcludePolicy(t, "203.0.113.9")

	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	client, _, err := BuildHttpClient(dialer, &types.Options{Timeout: 5}, nil, shared.redirectValidator("127.0.0.1"))
	require.NoError(t, err)

	req, err := retryablehttp.NewRequest("GET", start.URL+"/r", nil)
	require.NoError(t, err)
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, int32(1), targetHits.Load(), "an allowed redirect target is requested")
}
