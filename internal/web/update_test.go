package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sjoerd305/tlswatch/internal/authz"
	"github.com/sjoerd305/tlswatch/internal/updatecheck"
)

// withReleases gives the harness a release check that has asked a GitHub
// answering body, as a server running current.
func (hs *harness) withReleases(t *testing.T, current string, status int, body string) *updatecheck.Checker {
	t.Helper()
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(gh.Close)
	c := &updatecheck.Checker{Current: current, URL: gh.URL, Client: gh.Client()}
	_ = c.Check(context.Background())
	hs.srv.Updates = c
	return c
}

const newerMarker = "newer release available"

// Settings › About says when a newer release exists, with a link to its
// notes and a marker on About in the settings navigation; /metrics says
// so too. Switched off, all three are quiet.
func TestUpdateNotice(t *testing.T) {
	hs := newHarness(t)
	ctx := context.Background()
	about := hs.do(authz.Admin, "GET", "/settings/about", nil, false).Body.String()
	if !strings.Contains(about, "not checked yet") || strings.Contains(about, newerMarker) {
		t.Fatal("About before any check")
	}

	hs.withReleases(t, "v0.1.0", 200, `[{"tag_name":"v0.2.0"},{"tag_name":"v0.1.0"}]`)
	about = hs.do(authz.Admin, "GET", "/settings/about", nil, false).Body.String()
	for _, want := range []string{"v0.2.0 is available", `href="https://github.com/sjoerd305/tlswatch/releases/tag/v0.2.0"`, "checked ", newerMarker} {
		if !strings.Contains(about, want) {
			t.Errorf("About lacks %q", want)
		}
	}
	if general := hs.do(authz.Admin, "GET", "/settings/general", nil, false).Body.String(); !strings.Contains(general, newerMarker) || !strings.Contains(general, `name="update_check" value="1" checked`) {
		t.Error("General: no marker on About, or the check not shown as on")
	}

	g := hs.srv.Core.CurrentSettings(ctx).General
	g.Metrics = true
	if err := hs.srv.Settings.SaveGeneral(ctx, g); err != nil {
		t.Fatal(err)
	}
	if body := hs.metrics().Body.String(); !strings.Contains(body, "\ntlswatch_update_available 1\n") || !strings.Contains(body, "# TYPE tlswatch_update_available gauge") {
		t.Fatalf("metrics: %s", body)
	}

	f := generalForm("")
	f.Set("metrics", "1")
	if rec := hs.do(authz.Admin, "POST", "/settings/general", f, true); rec.Code != http.StatusSeeOther {
		t.Fatalf("save general: %d", rec.Code)
	}
	if hs.srv.Core.CurrentSettings(ctx).General.UpdateCheck {
		t.Fatal("unticked, the release check stays on")
	}
	about = hs.do(authz.Admin, "GET", "/settings/about", nil, false).Body.String()
	if !strings.Contains(about, "not checked; switch it on") || strings.Contains(about, newerMarker) || strings.Contains(about, "is available") {
		t.Error("About with the check off")
	}
	if body := hs.metrics().Body.String(); !strings.Contains(body, "\ntlswatch_update_available 0\n") {
		t.Error("metric not 0 with the check off")
	}
	var details string
	_ = hs.db.R.QueryRow("SELECT details FROM audit WHERE action = 'settings.general' ORDER BY id DESC LIMIT 1").Scan(&details)
	if !strings.Contains(details, "update_check=false") {
		t.Errorf("audit: %q", details)
	}
}

// Up to date, and a check that failed: About says which, and why.
func TestUpdateNoticeStates(t *testing.T) {
	hs := newHarness(t)
	hs.withReleases(t, "v0.2.0", 200, `[{"tag_name":"v0.2.0"}]`)
	about := hs.do(authz.Admin, "GET", "/settings/about", nil, false).Body.String()
	if !strings.Contains(about, "up to date") || !strings.Contains(about, "newest release v0.2.0") || strings.Contains(about, newerMarker) {
		t.Error("About when up to date")
	}
	hs.withReleases(t, "v0.2.0", 403, `{"message":"API rate limit exceeded"}`)
	about = hs.do(authz.Admin, "GET", "/settings/about", nil, false).Body.String()
	if !strings.Contains(about, "not known yet") || !strings.Contains(about, "The last check failed: GitHub answered 403 Forbidden") {
		t.Error("About after a failed check")
	}
}

// TLSWATCH_UPDATE_CHECK=false pins the check off and shows the switch
// read-only.
func TestUpdateCheckEnvOverride(t *testing.T) {
	t.Setenv("TLSWATCH_UPDATE_CHECK", "false")
	hs := newHarness(t)
	general := hs.do(authz.Admin, "GET", "/settings/general", nil, false).Body.String()
	if !strings.Contains(general, "set by environment (TLSWATCH_UPDATE_CHECK)") || !strings.Contains(general, `name="update_check" value="1" disabled`) {
		t.Fatal("the release check is not shown as set by the environment")
	}
	f := generalForm("")
	f.Set("update_check", "1")
	if rec := hs.do(authz.Admin, "POST", "/settings/general", f, true); rec.Code != http.StatusSeeOther {
		t.Fatalf("save general: %d", rec.Code)
	}
	if hs.srv.Core.CurrentSettings(context.Background()).General.UpdateCheck {
		t.Fatal("the UI switched on what the environment switched off")
	}
}
