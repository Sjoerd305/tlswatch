// Package updatecheck asks GitHub, about once a day, which tlswatch release
// is the newest, so Settings › About and /metrics can say when the running
// version is behind. The request carries nothing about the instance: no
// version, no identifier, a plain User-Agent.
package updatecheck

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/sjoerd305/tlswatch/internal/netguard"
)

// DefaultURL lists the repository's releases, newest first.
const DefaultURL = "https://api.github.com/repos/sjoerd305/tlswatch/releases?per_page=30"

// ReleasesPage is where a release's notes are read; a release's link is
// this followed by /tag/<version>.
const ReleasesPage = "https://github.com/sjoerd305/tlswatch/releases"

const (
	interval   = 24 * time.Hour   // between successful checks
	retry      = time.Hour        // after a failed one
	startDelay = time.Minute      // after the server starts
	maxBody    = 4 << 20          // the release list, notes included, is far smaller
	timeout    = 30 * time.Second // one request
)

// releaseRE is a release tag, vX.Y.Z exactly. Anything else, such as
// v0.2.0-5-g5efacf7 or a date-and-commit build, is a development build.
var releaseRE = regexp.MustCompile(`^v([0-9]+)\.([0-9]+)\.([0-9]+)$`)

// Status is what the last checks found.
type Status struct {
	// Latest is the newest release, "" until a check succeeded; URL is its
	// release notes.
	Latest string
	URL    string
	// Available is set when Latest is newer than the running version. A
	// development build is never behind.
	Available bool
	// CheckedAt is the last attempt, OKAt the last success, and Err why the
	// last attempt failed ("" when it did not).
	CheckedAt time.Time
	OKAt      time.Time
	Err       string
}

// Checker checks for a newer release while Enabled says so.
type Checker struct {
	// Current is the running version.
	Current string
	// Enabled reports whether Settings › General (or TLSWATCH_UPDATE_CHECK)
	// allows the check.
	Enabled func(context.Context) bool
	// URL and Client default to DefaultURL and an outbound client that
	// refuses link-local and metadata addresses; tests replace them.
	URL    string
	Client *http.Client
	Log    *slog.Logger
	Now    func() time.Time

	mu   sync.Mutex
	st   Status
	kick chan struct{}
	once sync.Once
}

func (c *Checker) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Checker) kickCh() chan struct{} {
	c.once.Do(func() { c.kick = make(chan struct{}, 1) })
	return c.kick
}

// Status returns what the last checks found. A nil Checker has found
// nothing.
func (c *Checker) Status() Status {
	if c == nil {
		return Status{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.st
}

// Kick asks Run to check now, for when the check was just switched on.
func (c *Checker) Kick() {
	if c == nil {
		return
	}
	select {
	case c.kickCh() <- struct{}{}:
	default:
	}
}

// Run checks a minute after the start and then once a day, an hour after a
// failure, while Enabled; it returns when ctx ends.
func (c *Checker) Run(ctx context.Context) {
	next := c.now().Add(startDelay)
	kick := c.kickCh()
	for {
		wait := min(max(next.Sub(c.now()), 0), retry)
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-kick:
			t.Stop()
			next = c.now()
		case <-t.C:
		}
		if c.now().Before(next) {
			continue
		}
		if c.Enabled != nil && !c.Enabled(ctx) {
			next = c.now().Add(retry)
			continue
		}
		if err := c.Check(ctx); err != nil {
			if c.Log != nil {
				c.Log.Warn("release check failed", "err", err)
			}
			next = c.now().Add(retry)
		} else {
			next = c.now().Add(interval)
		}
	}
}

type release struct {
	TagName    string `json:"tag_name"`
	Draft      bool   `json:"draft"`
	Prerelease bool   `json:"prerelease"`
}

// Check asks GitHub once and records the result. A failure keeps what an
// earlier check found, so a passing outage does not hide a newer release.
func (c *Checker) Check(ctx context.Context) error {
	latest, err := c.fetch(ctx)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.st.CheckedAt = c.now()
	if err != nil {
		c.st.Err = err.Error()
		return err
	}
	c.st.Err = ""
	c.st.OKAt = c.st.CheckedAt
	c.st.Latest = latest
	c.st.URL = ReleasesPage + "/tag/" + latest
	c.st.Available = Newer(latest, c.Current)
	return nil
}

func (c *Checker) fetch(ctx context.Context) (string, error) {
	url, client := c.URL, c.Client
	if url == "" {
		url = DefaultURL
	}
	if client == nil {
		client = netguard.Client(timeout)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "tlswatch")
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("GitHub cannot be reached: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GitHub answered %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return "", fmt.Errorf("reading GitHub's answer: %w", err)
	}
	if len(body) > maxBody {
		return "", errors.New("GitHub's answer is too large")
	}
	var rs []release
	if err := json.Unmarshal(body, &rs); err != nil {
		return "", errors.New("GitHub's answer is not a list of releases")
	}
	latest := ""
	for _, r := range rs {
		v, ok := parse(r.TagName)
		if !ok || r.Draft || r.Prerelease || v[0] == 0 && v[1] == 0 {
			continue // v0.0.x are test releases
		}
		if latest == "" || Newer(r.TagName, latest) {
			latest = r.TagName
		}
	}
	if latest == "" {
		return "", errors.New("GitHub lists no release")
	}
	return latest, nil
}

// Newer reports whether release a is newer than b. It is false unless both
// are releases (vX.Y.Z), so a development build never compares as older.
func Newer(a, b string) bool {
	va, ok := parse(a)
	if !ok {
		return false
	}
	vb, ok := parse(b)
	if !ok {
		return false
	}
	for i := range va {
		if va[i] != vb[i] {
			return va[i] > vb[i]
		}
	}
	return false
}

func parse(v string) ([3]int, bool) {
	m := releaseRE.FindStringSubmatch(v)
	if m == nil {
		return [3]int{}, false
	}
	var out [3]int
	for i := range out {
		n, err := strconv.Atoi(m[i+1])
		if err != nil {
			return [3]int{}, false
		}
		out[i] = n
	}
	return out, true
}
