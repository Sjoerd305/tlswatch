package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/sjoerd305/tlswatch/internal/authz"
)

// fakeIdP is a generic OpenID Connect provider: discovery, a token
// endpoint answering with claims, and a userinfo endpoint.
type fakeIdP struct {
	srv      *httptest.Server
	issuer   string // what discovery states
	claims   map[string]any
	userinfo map[string]any
	auth     string // how the client authenticated at the token endpoint
}

func newFakeIdP(t *testing.T) *fakeIdP {
	t.Helper()
	p := &fakeIdP{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /realms/main/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer": p.issuer, "authorization_endpoint": p.srv.URL + "/auth", "token_endpoint": p.srv.URL + "/token",
			"userinfo_endpoint": p.srv.URL + "/userinfo",
		})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("code_verifier") == "" || r.Form.Get("code") != "the-code" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if id, _, ok := r.BasicAuth(); ok && id == "cid" {
			p.auth = "basic"
		} else if r.Form.Get("client_secret") == "cs" {
			p.auth = "params"
		}
		b, _ := json.Marshal(p.claims)
		jwt := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256"}`)) + "." + base64.RawURLEncoding.EncodeToString(b) + ".sig"
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 3600, "id_token": jwt})
	})
	mux.HandleFunc("GET /userinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer at" {
			http.Error(w, "unauthorised", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(p.userinfo)
	})
	p.srv = httptest.NewServer(mux)
	t.Cleanup(p.srv.Close)
	p.issuer = p.srv.URL + "/realms/main"
	return p
}

func genericConfig(t *testing.T, s *Service, p *fakeIdP) OIDCConfig {
	t.Helper()
	d, err := s.Discover(context.Background(), p.srv.URL+"/realms/main/")
	if err != nil {
		t.Fatal(err)
	}
	return OIDCConfig{Provider: ProviderOIDC, ClientID: "cid", ClientSecret: "cs", RedirectURL: "https://w.example/auth/oidc/callback",
		Issuer: d.Issuer, AuthURL: d.AuthURL, TokenURL: d.TokenURL, UserinfoURL: d.UserinfoURL}
}

func TestDiscovery(t *testing.T) {
	s, c := newService(t)
	ctx := context.Background()
	p := newFakeIdP(t)
	if _, err := s.Discover(ctx, p.issuer); err == nil {
		t.Fatal("plain HTTP endpoints accepted")
	}
	s.AllowHTTP = true
	d, err := s.Discover(ctx, p.issuer)
	if err != nil || d.TokenURL != p.srv.URL+"/token" {
		t.Fatalf("discover: %+v %v", d, err)
	}
	// Kept for an hour, then read again; a provider naming another
	// issuer is refused.
	p.issuer = "https://evil.example"
	if _, err := s.Discover(ctx, p.srv.URL+"/realms/main"); err != nil {
		t.Fatalf("cached: %v", err)
	}
	c.add(61 * time.Minute)
	if _, err := s.Discover(ctx, p.srv.URL+"/realms/main"); err == nil {
		t.Fatal("issuer mismatch accepted")
	}
}

func TestGenericOIDC(t *testing.T) {
	s, _ := newService(t)
	s.AllowHTTP = true
	ctx := context.Background()
	p := newFakeIdP(t)
	cfg := genericConfig(t, s, p)
	u0, _ := s.CreateUser(ctx, "kc@example.nl", "", authz.Operator, MethodOIDC)
	if _, err := s.CreateUser(ctx, "g@example.nl", "", authz.Operator, MethodGoogle); err != nil {
		t.Fatal(err)
	}
	redirect, st, err := s.OIDCStart(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if q := mustQuery(t, redirect); q.Get("prompt") != "" || q.Get("scope") != "openid email profile" || q.Get("code_challenge_method") != "S256" {
		t.Fatalf("auth URL: %s", redirect)
	}
	base := func() map[string]any {
		return map[string]any{"iss": p.issuer, "sub": "s-1", "aud": "cid", "exp": s.Now().Add(time.Hour).Unix(), "nonce": st.Nonce,
			"email": "KC@example.nl", "name": "Kay"}
	}
	finish := func() (User, OIDCOutcome, error) { return s.OIDCFinish(ctx, cfg, st, st.State, "the-code") }

	// No email_verified claim is accepted (Entra ID sends none); a
	// verified false is not.
	p.claims = base()
	u, out, err := finish()
	if err != nil || u.ID != u0.ID || u.Name != "Kay" || out.Created || out.OldRole != "" {
		t.Fatalf("good: %+v %+v %v", u, out, err)
	}
	bad := map[string]func(m map[string]any){
		"unverified": func(m map[string]any) { m["email_verified"] = false },
		"google":     func(m map[string]any) { m["email"] = "g@example.nl" },
		"unknown":    func(m map[string]any) { m["email"] = "new@example.nl" },
		"azp":        func(m map[string]any) { m["aud"] = []string{"cid", "other"}; m["azp"] = "other" },
		"iss":        func(m map[string]any) { m["iss"] = "https://accounts.google.com" },
	}
	for name, mutate := range bad {
		p.claims = base()
		mutate(p.claims)
		if _, _, err := finish(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A Google state does not complete a generic sign-in.
	gst := st
	gst.Provider = ProviderGoogle
	p.claims = base()
	if _, _, err := s.OIDCFinish(ctx, cfg, gst, gst.State, "the-code"); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("provider mismatch: %v", err)
	}

	// The e-mail domain.
	cfg.Domain = "corp.example"
	if _, _, err := finish(); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("other domain: %v", err)
	}
	cfg.Domain = "Example.NL"
	if _, _, err := finish(); err != nil {
		t.Fatalf("domain: %v", err)
	}
	cfg.Domain = ""

	// Missing from the ID token, the e-mail address comes from userinfo,
	// for the same subject only.
	p.claims = base()
	delete(p.claims, "email")
	p.userinfo = map[string]any{"sub": "s-1", "email": "kc@example.nl", "email_verified": true}
	if u, _, err := finish(); err != nil || u.ID != u0.ID {
		t.Fatalf("userinfo: %v", err)
	}
	p.userinfo["sub"] = "s-2"
	if _, _, err := finish(); err == nil {
		t.Fatal("userinfo of another subject accepted")
	}
	if p.auth == "" {
		t.Fatal("client did not authenticate at the token endpoint")
	}
}

func TestRoleClaim(t *testing.T) {
	s, _ := newService(t)
	s.AllowHTTP = true
	ctx := context.Background()
	p := newFakeIdP(t)
	cfg := genericConfig(t, s, p)
	cfg.RoleClaim = "realm_access.roles"
	cfg.RoleGroups = map[authz.Role][]string{authz.Admin: {"tls-admins"}, authz.Operator: {"tls-ops"}, authz.Viewer: {"staff"}}
	_, st, _ := s.OIDCStart(cfg)
	claims := func(email string, groups ...string) map[string]any {
		return map[string]any{"iss": p.issuer, "sub": email, "aud": "cid", "exp": s.Now().Add(time.Hour).Unix(), "nonce": st.Nonce,
			"email": email, "realm_access": map[string]any{"roles": groups}}
	}
	finish := func() (User, OIDCOutcome, error) { return s.OIDCFinish(ctx, cfg, st, st.State, "the-code") }

	// Without "create users", someone not added cannot sign in.
	p.claims = claims("new@example.nl", "staff")
	if _, _, err := finish(); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("not added: %v", err)
	}
	cfg.CreateUsers = true
	u, out, err := finish()
	if err != nil || !out.Created || u.Role != authz.Viewer || u.Method != MethodOIDC {
		t.Fatalf("created: %+v %+v %v", u, out, err)
	}
	// The highest role wins, at every sign-in.
	p.claims = claims("new@example.nl", "staff", "tls-ops")
	if u, out, err = finish(); err != nil || u.Role != authz.Operator || out.OldRole != authz.Viewer || out.Created {
		t.Fatalf("promoted: %+v %+v %v", u, out, err)
	}
	// In none of the groups, no sign-in, created or not.
	p.claims = claims("new@example.nl", "other")
	if _, _, err := finish(); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("no group: %v", err)
	}
	p.claims = claims("stranger@example.nl")
	if _, _, err := finish(); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("no claim: %v", err)
	}
	// A top-level claim of that name, or a plain string, counts too.
	cfg.RoleClaim = "groups"
	p.claims = claims("new@example.nl")
	p.claims["groups"] = "tls-admins"
	if u, _, err = finish(); err != nil || u.Role != authz.Admin {
		t.Fatalf("string claim: %+v %v", u, err)
	}
	// The last enabled admin keeps the role whatever the provider says.
	p.claims["groups"] = []string{"staff"}
	if u, out, err = finish(); err != nil || u.Role != authz.Admin || out.OldRole != "" {
		t.Fatalf("last admin demoted: %+v %+v %v", u, out, err)
	}
	// Missing from the ID token, the claim comes from userinfo.
	mkLocal(t, s, "local-admin@example.nl", authz.Admin)
	delete(p.claims, "groups")
	p.userinfo = map[string]any{"sub": "new@example.nl", "groups": []string{"staff"}}
	if u, _, err = finish(); err != nil || u.Role != authz.Viewer {
		t.Fatalf("claim from userinfo: %+v %v", u, err)
	}
}

func mustQuery(t *testing.T, raw string) url.Values {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query()
}

// A user is bound to the provider account of their first sign-in: the same
// e-mail address from another subject at that issuer is refused, until
// the login method is switched or the provider's issuer changes.
func TestOIDCBindsSubject(t *testing.T) {
	s, _ := newService(t)
	s.AllowHTTP = true
	ctx := context.Background()
	p := newFakeIdP(t)
	cfg := genericConfig(t, s, p)
	u0, _ := s.CreateUser(ctx, "kc@example.nl", "", authz.Operator, MethodOIDC)
	signIn := func(sub string) error {
		_, st, err := s.OIDCStart(cfg)
		if err != nil {
			t.Fatal(err)
		}
		p.claims = map[string]any{"iss": p.issuer, "sub": sub, "aud": "cid", "exp": s.Now().Add(time.Hour).Unix(), "nonce": st.Nonce, "email": "kc@example.nl"}
		_, _, err = s.OIDCFinish(ctx, cfg, st, st.State, "the-code")
		return err
	}
	if err := signIn("owner"); err != nil {
		t.Fatalf("first sign-in: %v", err)
	}
	if err := signIn("owner"); err != nil {
		t.Fatalf("again: %v", err)
	}
	if err := signIn("someone-else"); !errors.Is(err, ErrOtherSubject) {
		t.Fatalf("another subject: %v", err)
	}
	if err := signIn(""); err == nil {
		t.Fatal("a token without a subject signed in")
	}
	// Switching the login method away and back lets the next sign-in bind.
	if err := s.UpdateUser(ctx, u0.ID, "", authz.Operator, MethodGoogle, true); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateUser(ctx, u0.ID, "", authz.Operator, MethodOIDC, true); err != nil {
		t.Fatal(err)
	}
	if err := signIn("someone-else"); err != nil {
		t.Fatalf("after switching the method: %v", err)
	}
}

// The role claim changes only the role of a user still enabled with the
// provider's login method: an admin's disable or method switch that lands
// between the sign-in reading the user and writing the role is kept, and
// the sign-in is refused. A trigger on binding the subject, which happens
// in that window, stands in for the admin.
func TestRoleClaimKeepsConcurrentDisable(t *testing.T) {
	for name, change := range map[string]string{
		"disabled": "enabled = 0",
		"switched": "method = 'local'",
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := newService(t)
			s.AllowHTTP = true
			ctx := context.Background()
			p := newFakeIdP(t)
			cfg := genericConfig(t, s, p)
			cfg.RoleClaim = "groups"
			cfg.RoleGroups = map[authz.Role][]string{authz.Admin: {"tls-admins"}, authz.Viewer: {"staff"}}
			mkLocal(t, s, "local-admin@example.nl", authz.Admin)
			u0, err := s.CreateUser(ctx, "kc@example.nl", "Kay", authz.Viewer, MethodOIDC)
			if err != nil {
				t.Fatal(err)
			}
			_, st, _ := s.OIDCStart(cfg)
			p.claims = map[string]any{"iss": p.issuer, "sub": "s-1", "aud": "cid", "exp": s.Now().Add(time.Hour).Unix(), "nonce": st.Nonce,
				"email": "kc@example.nl", "groups": []string{"tls-admins"}}
			if _, err := s.DB.W.ExecContext(ctx, "CREATE TRIGGER admin_acts AFTER UPDATE OF oidc_subject ON users WHEN NEW.oidc_subject != '' BEGIN UPDATE users SET "+change+" WHERE id = NEW.id; END"); err != nil {
				t.Fatal(err)
			}
			if _, _, err := s.OIDCFinish(ctx, cfg, st, st.State, "the-code"); !errors.Is(err, ErrNotAllowed) {
				t.Fatalf("sign-in after the admin's change: %v", err)
			}
			var role, method string
			var enabled int
			if err := s.DB.R.QueryRowContext(ctx, "SELECT role, method, enabled FROM users WHERE id = ?", u0.ID).Scan(&role, &method, &enabled); err != nil {
				t.Fatal(err)
			}
			if role != string(authz.Viewer) {
				t.Errorf("role %s, want viewer", role)
			}
			if name == "disabled" && enabled != 0 {
				t.Error("disabled user enabled again")
			}
			if name == "switched" && method != MethodLocal {
				t.Errorf("method %s, want local", method)
			}
		})
	}
}

func TestSetRole(t *testing.T) {
	s, _ := newService(t)
	ctx := context.Background()
	a, _ := s.CreateUser(ctx, "a@example.nl", "", authz.Admin, MethodOIDC)
	if err := s.SetRole(ctx, a.ID, authz.Viewer, MethodOIDC); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("last admin: %v", err)
	}
	if err := s.SetRole(ctx, a.ID, authz.Operator, MethodGoogle); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other method: %v", err)
	}
	if err := s.SetRole(ctx, a.ID, "root", MethodOIDC); err == nil {
		t.Fatal("unknown role accepted")
	}
	v, _ := s.CreateUser(ctx, "v@example.nl", "Vee", authz.Viewer, MethodOIDC)
	if err := s.SetRole(ctx, v.ID, authz.Admin, MethodOIDC); err != nil {
		t.Fatal(err)
	}
	if err := s.SetRole(ctx, a.ID, authz.Viewer, MethodOIDC); err != nil {
		t.Fatalf("demote with another admin: %v", err)
	}
	if err := s.UpdateUser(ctx, v.ID, "Vee", authz.Admin, MethodOIDC, false); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("disable last admin: %v", err)
	}
	b, _ := s.CreateUser(ctx, "b@example.nl", "", authz.Viewer, MethodOIDC)
	if err := s.UpdateUser(ctx, b.ID, "", authz.Viewer, MethodOIDC, false); err != nil {
		t.Fatal(err)
	}
	if err := s.SetRole(ctx, b.ID, authz.Operator, MethodOIDC); !errors.Is(err, ErrNotFound) {
		t.Fatalf("disabled user: %v", err)
	}
	got, err := s.UserByEmail(ctx, "b@example.nl")
	if err != nil || got.Enabled || got.Role != authz.Viewer {
		t.Fatalf("disabled user changed: %+v %v", got, err)
	}
}

// A user the role claim no longer puts in any role group loses what the
// old role gave at the refused sign-in: their sessions and API tokens.
// A sign-in with their address from another provider account touches
// nothing, and the last enabled admin keeps theirs.
func TestRoleClaimLossRevokesTokensAndSessions(t *testing.T) {
	s, _ := newService(t)
	s.AllowHTTP = true
	ctx := context.Background()
	p := newFakeIdP(t)
	cfg := genericConfig(t, s, p)
	cfg.RoleClaim = "groups"
	cfg.RoleGroups = map[authz.Role][]string{authz.Admin: {"tls-admins"}, authz.Viewer: {"staff"}}
	signIn := func(email, sub string, groups ...string) (User, OIDCOutcome, error) {
		_, st, err := s.OIDCStart(cfg)
		if err != nil {
			t.Fatal(err)
		}
		p.claims = map[string]any{"iss": p.issuer, "sub": sub, "aud": "cid", "exp": s.Now().Add(time.Hour).Unix(), "nonce": st.Nonce,
			"email": email, "groups": groups}
		return s.OIDCFinish(ctx, cfg, st, st.State, "the-code")
	}
	alive := func(raw string) bool { _, err := s.APIAuth(ctx, raw, "192.0.2.1"); return err == nil }

	admin, _ := s.CreateUser(ctx, "boss@example.nl", "", authz.Admin, MethodOIDC)
	if _, _, err := signIn("boss@example.nl", "boss", "tls-admins"); err != nil {
		t.Fatalf("admin sign-in: %v", err)
	}
	u, _ := s.CreateUser(ctx, "leaver@example.nl", "", authz.Viewer, MethodOIDC)
	if _, _, err := signIn("leaver@example.nl", "leaver", "tls-admins"); err != nil {
		t.Fatalf("sign-in: %v", err)
	}
	u, _ = s.UserByID(ctx, u.ID)
	_, tok, err := s.CreateAPIToken(ctx, u, "ci", authz.Admin, 0)
	if err != nil {
		t.Fatal(err)
	}
	sess, _, err := s.NewSession(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}

	// Another account at the provider with the same address is refused
	// and leaves the user's access alone.
	if _, out, err := signIn("leaver@example.nl", "someone-else", "other"); !errors.Is(err, ErrNotAllowed) || out.Revoked {
		t.Fatalf("other subject: %+v %v", out, err)
	}
	if !alive(tok) {
		t.Fatal("a sign-in from another provider account revoked the user's token")
	}

	// Removed from every group: refused, and the token and session end.
	got, out, err := signIn("leaver@example.nl", "leaver", "other")
	if !errors.Is(err, ErrNotAllowed) || !out.Revoked || out.RevokedTokens != 1 || got.Email != "leaver@example.nl" {
		t.Fatalf("removed from the groups: %+v %+v %v", got, out, err)
	}
	if alive(tok) {
		t.Fatal("an API token survived the loss of every role group")
	}
	if _, err := s.Session(ctx, sess); err == nil {
		t.Fatal("a session survived the loss of every role group")
	}

	// The last enabled admin keeps their access, as they keep the role.
	if err := s.UpdateUser(ctx, u.ID, "", authz.Viewer, MethodOIDC, false); err != nil {
		t.Fatal(err)
	}
	_, atok, err := s.CreateAPIToken(ctx, admin, "ci", authz.Admin, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, out, err := signIn("boss@example.nl", "boss"); !errors.Is(err, ErrNotAllowed) || out.Revoked {
		t.Fatalf("last admin: %+v %v", out, err)
	}
	if !alive(atok) {
		t.Fatal("the last enabled admin's token was revoked")
	}
}

// Switching the login method revokes the API tokens made under the old
// one.
func TestSwitchMethodRevokesAPITokens(t *testing.T) {
	s, _ := newService(t)
	ctx := context.Background()
	mkLocal(t, s, "admin@example.nl", authz.Admin)
	u := mkLocal(t, s, "u@example.nl", authz.Operator)
	_, tok, err := s.CreateAPIToken(ctx, u, "ci", authz.Operator, 30*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	// Other changes keep the tokens.
	if err := s.UpdateUser(ctx, u.ID, "U", authz.Operator, MethodLocal, true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.APIAuth(ctx, tok, "192.0.2.1"); err != nil {
		t.Fatalf("a token was revoked by an edit that kept the method: %v", err)
	}
	if err := s.UpdateUser(ctx, u.ID, "U", authz.Operator, MethodOIDC, true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.APIAuth(ctx, tok, "192.0.2.1"); err == nil {
		t.Fatal("an API token survived the switch to single sign-on")
	}
}
