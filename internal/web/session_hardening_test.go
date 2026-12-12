package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/sjoerd305/tlswatch/internal/auth"
	"github.com/sjoerd305/tlswatch/internal/authz"
	"github.com/sjoerd305/tlswatch/internal/config"
)

// A password change, by the user or by an admin, revokes the user's API
// tokens when the box (ticked by default) is left ticked, and keeps them
// when it is not.
func TestPasswordChangeRevokesAPITokens(t *testing.T) {
	hs := newHarness(t)
	ctx := context.Background()
	id := hs.userID(authz.Viewer)
	old := "correct horse battery staple 42"
	if err := hs.srv.Auth.SetPassword(ctx, id, old); err != nil {
		t.Fatal(err)
	}
	alive := func(raw string) bool { _, err := hs.srv.Auth.APIAuth(ctx, raw, "192.0.2.1"); return err == nil }

	kept := hs.apiToken(authz.Viewer, authz.Viewer)
	pw := "another horse battery staple 43"
	if rec := hs.do(authz.Viewer, "POST", "/account/password", url.Values{"current": {old}, "password": {pw}, "password2": {pw}}, true); rec.Code != http.StatusSeeOther {
		t.Fatalf("change: %d", rec.Code)
	}
	if !alive(kept) {
		t.Fatal("a token was revoked without the box ticked")
	}
	raw, csrf, err := hs.srv.Auth.NewSession(ctx, id) // the change rotated this session
	if err != nil {
		t.Fatal(err)
	}
	hs.sess[authz.Viewer] = session{raw, csrf}
	if p := hs.do(authz.Viewer, "GET", "/account", nil, false); p.Code != http.StatusOK || !strings.Contains(p.Body.String(), `name="revoke_tokens" value="1" checked`) {
		t.Errorf("the account page does not offer the box ticked: %d", p.Code)
	}
	pw2 := "a third horse battery staple 44"
	if rec := hs.do(authz.Viewer, "POST", "/account/password", url.Values{"current": {pw}, "password": {pw2}, "password2": {pw2}, "revoke_tokens": {"1"}}, true); rec.Code != http.StatusSeeOther {
		t.Fatalf("change with revoke: %d", rec.Code)
	}
	if alive(kept) {
		t.Fatal("a token survived the password change")
	}

	gone := hs.apiToken(authz.Viewer, authz.Viewer)
	pw3 := "a fourth horse battery staple 45"
	set := url.Values{"password": {pw3}, "password2": {pw3}, "revoke_tokens": {"1"}}
	if rec := hs.do(authz.Admin, "POST", fmt.Sprintf("/settings/users/%d/password", id), set, true); rec.Code != http.StatusSeeOther {
		t.Fatalf("admin set: %d", rec.Code)
	}
	if alive(gone) {
		t.Fatal("a token survived the admin's password reset")
	}
}

// The flash notice is set and cleared under the same name, the __Host-
// one over HTTPS.
func TestFlashCookieName(t *testing.T) {
	s := &Server{}
	for _, https := range []bool{false, true} {
		r := httptest.NewRequest("GET", "/", nil)
		r = r.WithContext(context.WithValue(r.Context(), keyReq, &reqInfo{https: https}))
		rec := httptest.NewRecorder()
		s.setFlash(rec, r, "saved", "ok")
		set := rec.Result().Cookies()
		if len(set) != 1 || set[0].Name != cookieName(flashCookie, https) {
			t.Fatalf("https=%v: set %+v", https, set)
		}
		r = httptest.NewRequest("GET", "/", nil)
		r = r.WithContext(context.WithValue(r.Context(), keyReq, &reqInfo{https: https}))
		r.AddCookie(set[0])
		rec = httptest.NewRecorder()
		if n := s.flash(rec, r); n == nil || n.Text != "saved" {
			t.Fatalf("https=%v: read %+v", https, n)
		}
		cleared := rec.Result().Cookies()
		if len(cleared) != 1 || cleared[0].Name != set[0].Name || cleared[0].MaxAge >= 0 {
			t.Fatalf("https=%v: cleared %+v", https, cleared)
		}
	}
}

// Settings that cannot be read never lift a TOTP requirement.
func TestTOTPDueWhenSettingsFail(t *testing.T) {
	s := &Server{}
	ri := &reqInfo{session: &auth.Session{User: auth.User{Method: auth.MethodLocal, Role: authz.Admin}}, settings: config.DefaultSettings()}
	if s.totpDue(ri) {
		t.Fatal("due with the default settings")
	}
	ri.settingsErr = errors.New("database is locked")
	if !s.totpDue(ri) {
		t.Fatal("not due while the settings cannot be read")
	}
}

// Sign-ins, refused passwords and lockouts of existing accounts are in the
// audit log with the address; attempts for unknown addresses are not.
func TestSignInEventsAudited(t *testing.T) {
	hs := newHarness(t)
	ctx := context.Background()
	id := hs.userID(authz.Viewer)
	u, _ := hs.srv.Auth.UserByID(ctx, id)
	pw := "correct horse battery staple 42"
	if err := hs.srv.Auth.SetPassword(ctx, id, pw); err != nil {
		t.Fatal(err)
	}
	c := &http.Cookie{Name: csrfCookie, Value: "csrf-token-1234567890ab"}
	post := func(email, password string) int {
		return hs.signedOut("POST", "/login", url.Values{"csrf": {c.Value}, "email": {email}, "password": {password}}, c).Code
	}
	count := func(action string) int {
		return hs.count(fmt.Sprintf("SELECT COUNT(*) FROM audit WHERE action = '%s' AND user_email = '%s' AND details LIKE '%%ip=%%'", action, u.Email))
	}
	if code := post("nobody@example.test", "whatever password 1"); code != http.StatusUnauthorized {
		t.Fatalf("unknown: %d", code)
	}
	if n := hs.count("SELECT COUNT(*) FROM audit WHERE action = 'user.signin.failed'"); n != 0 {
		t.Fatalf("%d audit rows for an unknown address", n)
	}
	if code := post(u.Email, "not the password at all"); code != http.StatusUnauthorized || count("user.signin.failed") != 1 {
		t.Fatalf("wrong password: %d, %d rows", code, count("user.signin.failed"))
	}
	if code := post(u.Email, pw); code != http.StatusSeeOther || count("user.signin") != 1 {
		t.Fatalf("sign-in: %d, %d rows", code, count("user.signin"))
	}
}

// A flood of sign-ins against a locked account writes one lockout row per
// lock, not one per request: the audit log is kept for a year.
func TestLockedSignInsAuditedOnce(t *testing.T) {
	hs := newHarness(t)
	ctx := context.Background()
	u, _ := hs.srv.Auth.UserByID(ctx, hs.userID(authz.Viewer))
	c := &http.Cookie{Name: csrfCookie, Value: "csrf-token-1234567890ab"}
	post := func() int {
		return hs.signedOut("POST", "/login", url.Values{"csrf": {c.Value}, "email": {u.Email}, "password": {"not the password at all"}}, c).Code
	}
	count := func(details string) int {
		return hs.count(fmt.Sprintf("SELECT COUNT(*) FROM audit WHERE action = 'user.signin.failed' AND user_email = '%s' AND details LIKE '%s%%'", u.Email, details))
	}
	for i := 0; i < 40; i++ {
		if code := post(); code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d", i, code)
		}
	}
	if wrong, locked := count("wrong password"), count("locked"); wrong != 4 || locked != 1 {
		t.Fatalf("%d wrong-password rows and %d lockout rows, want 4 and 1", wrong, locked)
	}
	// Once the window has passed, a lock is audited again.
	later := time.Now().Add(lockAuditWindow + time.Minute)
	hs.srv.Now = func() time.Time { return later }
	post()
	post()
	if n := count("locked"); n != 2 {
		t.Fatalf("%d lockout rows after the window, want 2", n)
	}
}
