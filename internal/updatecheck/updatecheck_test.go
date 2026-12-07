package updatecheck

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const releases = `[
 {"tag_name":"v0.3.0-rc1","prerelease":true},
 {"tag_name":"v0.4.0","draft":true},
 {"tag_name":"v0.0.9"},
 {"tag_name":"v0.2.10"},
 {"tag_name":"v0.2.9"},
 {"tag_name":"nightly"}
]`

func serve(t *testing.T, status int, body string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		if r.Header.Get("User-Agent") != "tlswatch" {
			t.Errorf("User-Agent %q", r.Header.Get("User-Agent"))
		}
		if r.URL.RawQuery != "" && !strings.HasPrefix(r.URL.RawQuery, "per_page=") {
			t.Errorf("query %q", r.URL.RawQuery)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv, &n
}

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"v0.2.0", "v0.1.6", true},
		{"v0.2.10", "v0.2.9", true},
		{"v1.0.0", "v0.99.99", true},
		{"v0.1.6", "v0.1.6", false},
		{"v0.1.5", "v0.1.6", false},
		{"v0.2.0", "dev", false},
		{"v0.2.0", "v0.1.6-5-g5efacf7", false},
		{"v0.2.0", "2026.10.15-5efacf7", false},
		{"v0.2.0", "v0.1.6-dirty", false},
		{"nightly", "v0.1.6", false},
	} {
		if got := Newer(c.a, c.b); got != c.want {
			t.Errorf("Newer(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

// The newest release wins; drafts, pre-releases, v0.0.x test releases and
// other tags are skipped.
func TestCheckFindsNewest(t *testing.T) {
	srv, _ := serve(t, 200, releases)
	c := &Checker{Current: "v0.1.6", URL: srv.URL, Client: srv.Client()}
	if err := c.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	st := c.Status()
	if st.Latest != "v0.2.10" || !st.Available || st.URL != ReleasesPage+"/tag/v0.2.10" || st.Err != "" || st.OKAt.IsZero() {
		t.Fatalf("status %+v", st)
	}
	c.Current = "v0.2.10"
	if err := c.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c.Status().Available {
		t.Fatal("the newest release itself reported as behind")
	}
}

func TestDevelopmentBuildNeverBehind(t *testing.T) {
	srv, _ := serve(t, 200, releases)
	for _, v := range []string{"dev", "v0.1.6-5-g5efacf7", "2026.10.15-5efacf7"} {
		c := &Checker{Current: v, URL: srv.URL, Client: srv.Client()}
		if err := c.Check(context.Background()); err != nil {
			t.Fatal(err)
		}
		if st := c.Status(); st.Available || st.Latest != "v0.2.10" {
			t.Errorf("%s: %+v", v, st)
		}
	}
}

// A GitHub that answers nonsense, an error, too much or nothing at all is a
// failed check that keeps what an earlier one found.
func TestCheckFailures(t *testing.T) {
	good, _ := serve(t, 200, releases)
	down := httptest.NewServer(http.NotFoundHandler())
	downURL := down.URL
	down.Close()
	for name, c := range map[string]struct {
		status int
		body   string
		url    string
		want   string
	}{
		"nonsense":    {200, `{"message":"hello"}`, "", "not a list of releases"},
		"html":        {200, `<html>`, "", "not a list of releases"},
		"rate limit":  {403, `{}`, "", "GitHub answered 403"},
		"server":      {502, ``, "", "GitHub answered 502"},
		"too large":   {200, `[` + strings.Repeat(" ", maxBody) + `]`, "", "too large"},
		"no releases": {200, `[{"tag_name":"v0.0.3"}]`, "", "no release"},
		"unreachable": {0, ``, downURL, "cannot be reached"},
	} {
		t.Run(name, func(t *testing.T) {
			ch := &Checker{Current: "v0.1.6", URL: good.URL, Client: good.Client()}
			if err := ch.Check(context.Background()); err != nil {
				t.Fatal(err)
			}
			url := c.url
			if url == "" {
				srv, _ := serve(t, c.status, c.body)
				url = srv.URL
			}
			ch.URL = url
			err := ch.Check(context.Background())
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err %v, want %q", err, c.want)
			}
			st := ch.Status()
			if st.Err != err.Error() || st.Latest != "v0.2.10" || !st.Available || st.CheckedAt.Before(st.OKAt) {
				t.Fatalf("status after failure %+v", st)
			}
		})
	}
}

func TestNilChecker(t *testing.T) {
	var c *Checker
	if st := c.Status(); st.Available || st.Latest != "" {
		t.Fatalf("%+v", st)
	}
	c.Kick()
}

// Kick makes Run check at once while enabled, and not at all while off.
func TestRunKick(t *testing.T) {
	srv, n := serve(t, 200, releases)
	var on atomic.Bool
	c := &Checker{Current: "v0.1.6", URL: srv.URL, Client: srv.Client(), Enabled: func(context.Context) bool { return on.Load() }}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	c.Kick()
	time.Sleep(100 * time.Millisecond)
	if n.Load() != 0 {
		t.Fatal("checked while switched off")
	}
	on.Store(true)
	c.Kick()
	deadline := time.Now().Add(5 * time.Second)
	for c.Status().OKAt.IsZero() {
		if time.Now().After(deadline) {
			t.Fatal("no check after Kick")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !c.Status().Available || n.Load() != 1 {
		t.Fatalf("status %+v after %d requests", c.Status(), n.Load())
	}
}
