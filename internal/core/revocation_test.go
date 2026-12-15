package core

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sjoerd305/tlswatch/internal/check"
	"github.com/sjoerd305/tlswatch/internal/crl"
	"github.com/sjoerd305/tlswatch/internal/notify"
	"github.com/sjoerd305/tlswatch/internal/probe"
)

// refuse is a transport that fails the test when used.
type refuse struct{ t *testing.T }

func (r refuse) RoundTrip(*http.Request) (*http.Response, error) {
	r.t.Error("fetched from the server")
	return nil, http.ErrNotSupported
}

// crlServer serves one CA's CRL, revoking the serials in revoked, or a
// 404 while down.
type crlServer struct {
	mu      sync.Mutex
	ca      ca
	revoked []*big.Int
	issued  time.Time
	down    bool
	fetches int
}

func (c *crlServer) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.fetches++
	if c.down {
		http.NotFound(w, nil)
		return
	}
	tpl := &x509.RevocationList{Number: big.NewInt(c.issued.Unix()), ThisUpdate: c.issued, NextUpdate: c.issued.Add(7 * 24 * time.Hour)}
	for _, s := range c.revoked {
		tpl.RevokedCertificateEntries = append(tpl.RevokedCertificateEntries,
			x509.RevocationListEntry{SerialNumber: s, RevocationTime: c.issued.Add(-time.Hour), ReasonCode: 1})
	}
	der, err := x509.CreateRevocationList(rand.Reader, tpl, c.ca.cert, c.ca.key)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Write(der)
}

// crlCA is a CA that may sign CRLs.
func crlCA(t *testing.T) ca {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serial++
	tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "Private CA", Organization: []string{"Example"}},
		NotBefore: time.Now().Add(-1000 * 24 * time.Hour), NotAfter: time.Now().Add(3000 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return ca{c, key}
}

func crlLeaf(t *testing.T, iss ca, url string) *x509.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serial++
	tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "portal.example.nl"}, DNSNames: []string{"portal.example.nl"},
		NotBefore: time.Now().Add(-24 * time.Hour), NotAfter: time.Now().Add(200 * 24 * time.Hour), CRLDistributionPoints: []string{url},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, iss.cert, &key.PublicKey, iss.key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

func TestCRLRevocation(t *testing.T) {
	e := newEnv(t)
	iss := crlCA(t)
	cs := &crlServer{ca: iss, issued: time.Now().Add(-time.Hour)}
	srv := httptest.NewServer(cs)
	defer srv.Close()
	e.svc.CRLClient = srv.Client()
	leaf := crlLeaf(t, iss, srv.URL+"/private.crl")
	tg := e.target(nil)
	r := result(served("192.0.2.1", leaf, iss.cert))
	run := func() {
		t.Helper()
		cur, _ := e.svc.Target(e.ctx, tg.ID)
		e.svc.RefreshCRLs(e.ctx, cur, r, nil)
		e.apply(tg.ID, r)
	}

	run()
	if _, open := e.open(tg.ID)[check.Revoked]; open || cs.fetches != 1 {
		t.Fatalf("clean CRL: open=%v fetches=%d", open, cs.fetches)
	}
	c, err := e.svc.CRLByURL(e.ctx, srv.URL+"/private.crl")
	if err != nil || c.FetchedAt == 0 || c.Entries != 0 || c.IssuerKey == "" {
		t.Fatalf("cached: %+v %v", c, err)
	}

	// Revoked an hour later: the copy is fresh, so nothing is fetched and
	// nothing opens until the next day.
	cs.mu.Lock()
	cs.revoked, cs.issued = append(cs.revoked, leaf.SerialNumber), cs.issued.Add(time.Hour)
	cs.mu.Unlock()
	e.clock.Add(time.Hour)
	run()
	if _, open := e.open(tg.ID)[check.Revoked]; open || cs.fetches != 1 {
		t.Fatalf("within the day: open=%v fetches=%d", open, cs.fetches)
	}
	e.clock.Add(CRLEvery)
	run()
	f, open := e.open(tg.ID)[check.Revoked]
	if !open || f.Severity != "critical" || !strings.Contains(f.Details, "key compromise") || cs.fetches != 2 {
		t.Fatalf("revoked: %+v fetches=%d", f, cs.fetches)
	}
	e.flush()
	if got := e.take("telegram"); len(got) != 1 || !strings.Contains(got[0].Subject, "revoked") {
		t.Fatalf("telegram: %+v", got)
	}
	cur, _ := e.svc.Target(e.ctx, tg.ID)
	rv, err := e.svc.TargetRevocation(e.ctx, cur, nil)
	if err != nil || !rv.Listed || rv.Entry.Reason != "key compromise" || rv.CRL == nil {
		t.Fatalf("page: %+v %v", rv, err)
	}
}

// An expired CRL, validly signed before the leaf was revoked, is not taken
// as the current list, also on the first fetch when no copy is held.
func TestCRLExpiredRefusedOnFirstFetch(t *testing.T) {
	e := newEnv(t)
	iss := crlCA(t)
	// Issued 8 days ago with a next update 7 days after: expired a day ago.
	cs := &crlServer{ca: iss, issued: e.clock.Now().Add(-8 * 24 * time.Hour)}
	srv := httptest.NewServer(cs)
	defer srv.Close()
	e.svc.CRLClient = srv.Client()
	u := srv.URL + "/old.crl"
	tg := e.target(nil)
	r := result(served("192.0.2.1", crlLeaf(t, iss, u), iss.cert))
	cur, _ := e.svc.Target(e.ctx, tg.ID)
	e.svc.RefreshCRLs(e.ctx, cur, r, nil)
	c, err := e.svc.CRLByURL(e.ctx, u)
	if err != nil || c.FetchedAt != 0 || c.FailStreak != 1 || !strings.Contains(c.Error, "expired") {
		t.Fatalf("expired CRL cached: %+v %v", c, err)
	}
}

func TestCRLUnknownIsSilent(t *testing.T) {
	e := newEnv(t)
	if _, err := e.svc.Channels.Save(e.ctx, notify.Channel{Name: "all", Kind: notify.KindWebhook, MinSeverity: "info", Enabled: true,
		Webhook: notify.WebhookSettings{URL: "https://hooks.example.nl/x"}}); err != nil {
		t.Fatal(err)
	}
	iss := crlCA(t)
	cs := &crlServer{ca: iss, down: true}
	srv := httptest.NewServer(cs)
	defer srv.Close()
	e.svc.CRLClient = srv.Client()
	tg := e.target(nil)
	r := result(served("192.0.2.1", crlLeaf(t, iss, srv.URL+"/down.crl"), iss.cert))

	for day := 1; day <= check.UnknownAfter; day++ {
		cur, _ := e.svc.Target(e.ctx, tg.ID)
		e.svc.RefreshCRLs(e.ctx, cur, r, nil)
		sum, err := e.svc.Apply(e.ctx, cur, r)
		if err != nil {
			t.Fatal(err)
		}
		_, open := e.open(tg.ID)[check.RevocationUnknown]
		if open != (day == check.UnknownAfter) {
			t.Fatalf("day %d: open=%v", day, open)
		}
		if sum.Queued != 0 {
			t.Fatalf("day %d: %d alerts queued", day, sum.Queued)
		}
		e.clock.Add(CRLEvery)
	}
	f := e.open(tg.ID)[check.RevocationUnknown]
	if f.Severity != check.Info || !strings.Contains(f.Details, "404") {
		t.Fatalf("unknown: %+v", f)
	}

	// The CRL comes back: the finding resolves.
	cs.mu.Lock()
	cs.down, cs.issued = false, time.Now()
	cs.mu.Unlock()
	cur, _ := e.svc.Target(e.ctx, tg.ID)
	e.svc.RefreshCRLs(e.ctx, cur, r, nil)
	e.apply(tg.ID, r)
	if _, open := e.open(tg.ID)[check.RevocationUnknown]; open {
		t.Fatal("still open after a good fetch")
	}
}

func TestCRLOnNodeForPrivateCA(t *testing.T) {
	e := newEnv(t)
	iss := crlCA(t)
	cs := &crlServer{ca: iss, issued: time.Now()}
	srv := httptest.NewServer(cs)
	defer srv.Close()
	// The server's own client is never used: only the node reaches it.
	e.svc.CRLClient = &http.Client{Transport: refuse{t}}
	id, tok, err := e.svc.CreateNode(e.ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.EnrolNode(e.ctx, tok, Enrolment{Facts: NodeFacts{Hostname: "probe1"}}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ConfirmNode(e.ctx, id, "dc1", "admin"); err != nil {
		t.Fatal(err)
	}
	var asked []string
	onNode := func(_ context.Context, nodeID int64, url string) ([]byte, error) {
		asked = append(asked, url)
		resp, err := srv.Client().Get(url)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		return io.ReadAll(resp.Body)
	}
	tg := e.target(nil)
	tg.NodeID, tg.Trust = id, probe.TrustBundle
	r := result(served("10.0.0.5", crlLeaf(t, iss, srv.URL+"/inside.crl"), iss.cert))
	e.svc.RefreshCRLs(e.ctx, tg, r, onNode)
	c, err := e.svc.CRLByURL(e.ctx, srv.URL+"/inside.crl")
	if err != nil || len(asked) != 1 || c.FetchedAt == 0 || c.NodeName != "dc1" {
		t.Fatalf("node fetch: %v %+v %v", asked, c, err)
	}
}

// The CRL of a chain that does not verify is named by whoever runs the
// endpoint, so the server fetches it only from a public address, whatever
// the local-target setting; a trusted chain's CRL may be on a private one.
func TestCRLOfUntrustedChainOnlyFromPublicAddresses(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer srv.Close()
	s := &Service{}
	if _, err := s.serverCRLFetch(true, true)(context.Background(), srv.URL+"/x.crl"); err == nil || !strings.Contains(err.Error(), "public address") {
		t.Fatalf("untrusted chain: %v", err)
	}
	if hits != 0 {
		t.Fatal("fetched from a loopback address")
	}
	if _, _ = s.serverCRLFetch(true, false)(context.Background(), srv.URL+"/x.crl"); hits != 1 {
		t.Fatal("a trusted chain's CRL on an allowed local address was not fetched")
	}

	iss := crlCA(t)
	leaf := crlLeaf(t, iss, "http://crl.example/a.crl")
	r := probe.Result{Addresses: []probe.Address{
		{OK: true, Chain: []*x509.Certificate{leaf, iss.cert}},
		{OK: true, Chain: []*x509.Certificate{leaf, iss.cert}, Verified: true},
	}}
	refs := crlRefs(r)
	if len(refs) != 1 || !refs[0].trusted {
		t.Fatalf("refs %+v", refs)
	}
	r.Addresses = r.Addresses[:1]
	if refs := crlRefs(r); len(refs) != 1 || refs[0].trusted {
		t.Fatalf("unverified refs %+v", refs)
	}
}

// unverified serves a chain that does not verify under the target's trust.
func unverified(ip string, chain ...*x509.Certificate) probe.Address {
	a := served(ip, chain...)
	a.Verified, a.VerifyError = false, "x509: certificate signed by unknown authority"
	return a
}

// A chain that does not verify may name a CA's CRL with an issuer of its
// own making. Its failed attempts must not hold back the daily fetch of
// that CRL for the leaves that verify, nor count towards their
// revocation_unknown.
func TestCRLOfUntrustedChainCannotHoldBackOthers(t *testing.T) {
	e := newEnv(t)
	iss := crlCA(t)
	cs := &crlServer{ca: iss, issued: time.Now().Add(-time.Hour)}
	srv := httptest.NewServer(cs)
	defer srv.Close()
	e.svc.CRLClient = srv.Client()
	url := srv.URL + "/shared.crl"
	fake := crlCA(t)
	bad := result(unverified("192.0.2.66", crlLeaf(t, fake, url), fake.cert))
	leaf := crlLeaf(t, iss, url)
	good := result(served("192.0.2.1", leaf, iss.cert))
	attacker, victim := e.target(func(t *Target) { t.Name = "Attacker" }), e.target(nil)
	run := func(tg Target, r probe.Result) {
		t.Helper()
		cur, _ := e.svc.Target(e.ctx, tg.ID)
		e.svc.RefreshCRLs(e.ctx, cur, r, nil)
		e.apply(tg.ID, r)
	}

	// The unverified chain comes first while nothing is cached: its
	// attempt fails, and the verified chain still fetches the same hour.
	run(attacker, bad)
	run(victim, good)
	c, err := e.svc.CRLByURL(e.ctx, url)
	if err != nil || cs.fetches != 2 || c.FetchedAt == 0 || c.IssuerKey != probe.KeyID(iss.cert) || c.FailStreak != 0 {
		t.Fatalf("first day: fetches=%d %+v %v", cs.fetches, c, err)
	}
	for day := 1; day <= check.UnknownAfter+1; day++ {
		cs.mu.Lock()
		cs.issued = cs.issued.Add(CRLEvery)
		if day == check.UnknownAfter+1 {
			cs.revoked = append(cs.revoked, leaf.SerialNumber)
		}
		cs.mu.Unlock()
		e.clock.Add(CRLEvery)
		before := cs.fetches
		run(attacker, bad)
		if cs.fetches != before {
			t.Fatalf("day %d: the unverified chain fetched the CRL held for another issuer", day)
		}
		if c2, _ := e.svc.CRLByURL(e.ctx, url); c2.AttemptedAt != c.AttemptedAt || c2.FailStreak != 0 {
			t.Fatalf("day %d: the unverified chain recorded its attempt: %+v", day, c2)
		}
		run(victim, good)
		if cs.fetches != before+1 {
			t.Fatalf("day %d: the verified chain did not fetch: %d", day, cs.fetches)
		}
		c, _ = e.svc.CRLByURL(e.ctx, url)
		open := e.open(victim.ID)
		if _, unknown := open[check.RevocationUnknown]; unknown {
			t.Fatalf("day %d: revocation_unknown on the verified target", day)
		}
		if _, revoked := open[check.Revoked]; revoked != (day == check.UnknownAfter+1) {
			t.Fatalf("day %d: revoked=%v", day, revoked)
		}
	}
}

// A chain that does not verify may well come from the same CA as one that
// does (an expired certificate, a wrong host name), and its fetch may fail
// where the other's works: it goes past the proxy and only to a public
// address. Its failures must not hold back the verified chain then either.
func TestCRLOfUntrustedChainSameIssuerCannotHoldBackOthers(t *testing.T) {
	for _, held := range []bool{false, true} {
		t.Run(fmt.Sprintf("held=%v", held), func(t *testing.T) {
			e := newEnv(t)
			iss := crlCA(t)
			cs := &crlServer{ca: iss, issued: time.Now().Add(-time.Hour)}
			srv := httptest.NewServer(cs)
			defer srv.Close()
			url := srv.URL + "/shared.crl"
			leaf := crlLeaf(t, iss, url)
			good := result(served("192.0.2.1", leaf, iss.cert))
			verified := crlRefs(good)[0]
			expired := crlRefs(result(unverified("192.0.2.66", crlLeaf(t, iss, url), iss.cert)))[0]
			works := func(ctx context.Context, u string) ([]byte, error) { return crl.Fetch(ctx, srv.Client(), u) }
			blocked := func(context.Context, string) ([]byte, error) { return nil, errors.New("no direct way out") }
			run := func(ref crlRef, fetch func(context.Context, string) ([]byte, error)) CRL {
				t.Helper()
				if err := e.svc.refreshCRL(e.ctx, ref, fetch, 0); err != nil {
					t.Fatal(err)
				}
				c, err := e.svc.CRLByURL(e.ctx, url)
				if err != nil {
					t.Fatal(err)
				}
				return c
			}
			if held {
				run(verified, works)
			}
			for day := 1; day <= check.UnknownAfter+1; day++ {
				e.clock.Add(CRLEvery)
				cs.mu.Lock()
				cs.issued = cs.issued.Add(CRLEvery)
				cs.revoked = []*big.Int{leaf.SerialNumber}
				cs.mu.Unlock()
				before := cs.fetches
				run(expired, blocked)
				c := run(verified, works)
				if cs.fetches != before+1 || c.FailStreak != 0 || c.Unverified || c.Partial {
					t.Fatalf("day %d: fetches=%d %+v", day, cs.fetches-before, c)
				}
				st, err := e.svc.crlStatus(e.ctx, good)
				if got := st[probe.Fingerprint(leaf)]; err != nil || !got.Revoked || got.Unknown != "" {
					t.Fatalf("day %d: %+v %v", day, got, err)
				}
				// The fetch of the day is done: neither chain fetches again.
				run(expired, works)
				run(verified, works)
				if cs.fetches != before+1 {
					t.Fatalf("day %d: fetched again", day)
				}
			}
		})
	}
}

// When the verified chain's own fetch fails, it is tried once a day and
// counted from its own first failure, whatever an unverified chain of the
// same issuer did before or does in between.
func TestCRLVerifiedFailuresAreItsOwn(t *testing.T) {
	e := newEnv(t)
	iss := crlCA(t)
	cs := &crlServer{ca: iss, issued: time.Now().Add(-time.Hour)}
	srv := httptest.NewServer(cs)
	defer srv.Close()
	url := srv.URL + "/shared.crl"
	verified := crlRefs(result(served("192.0.2.1", crlLeaf(t, iss, url), iss.cert)))[0]
	expired := crlRefs(result(unverified("192.0.2.66", crlLeaf(t, iss, url), iss.cert)))[0]
	tries := 0
	down := func(context.Context, string) ([]byte, error) { tries++; return nil, errors.New("down") }
	works := func(ctx context.Context, u string) ([]byte, error) { return crl.Fetch(ctx, srv.Client(), u) }
	run := func(ref crlRef, fetch func(context.Context, string) ([]byte, error)) CRL {
		t.Helper()
		if err := e.svc.refreshCRL(e.ctx, ref, fetch, 0); err != nil {
			t.Fatal(err)
		}
		c, err := e.svc.CRLByURL(e.ctx, url)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	for day := 1; day <= 2; day++ {
		if c := run(expired, down); c.FailStreak != day || !c.Unverified {
			t.Fatalf("unverified day %d: %+v", day, c)
		}
		e.clock.Add(CRLEvery)
	}
	for day := 1; day <= check.UnknownAfter; day++ {
		tries = 0
		run(verified, down)
		run(verified, down)
		if c := run(expired, works); tries != 1 || cs.fetches != 0 || c.FailStreak != day || c.Unverified {
			t.Fatalf("verified day %d: tries=%d fetches=%d %+v", day, tries, cs.fetches, c)
		}
		e.clock.Add(CRLEvery)
	}
}

// A CRL fetched only for a chain that does not verify is named and may be
// signed by whoever runs the endpoint: only the serials of the leaves it
// served are stored, and a verified chain of the same issuer fetches the
// whole list itself.
func TestCRLOfUntrustedChainKeepsOnlyItsLeaves(t *testing.T) {
	e := newEnv(t)
	iss := crlCA(t)
	url := "/own.crl"
	cs := &crlServer{ca: iss, issued: time.Now().Add(-time.Hour)}
	srv := httptest.NewServer(cs)
	defer srv.Close()
	e.svc.CRLClient = srv.Client()
	url = srv.URL + url
	leaf := crlLeaf(t, iss, url)
	cs.revoked = append(cs.revoked, leaf.SerialNumber)
	for i := int64(1); i <= 500; i++ {
		cs.revoked = append(cs.revoked, big.NewInt(1_000_000+i))
	}
	rows := func(id int64) (n int) {
		t.Helper()
		if err := e.svc.DB.R.QueryRow("SELECT COUNT(*) FROM crl_entries WHERE crl_id = ?", id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	tg := e.target(nil)
	r := result(unverified("192.0.2.66", leaf, iss.cert))
	e.svc.RefreshCRLs(e.ctx, tg, r, nil)
	e.apply(tg.ID, r)
	c, err := e.svc.CRLByURL(e.ctx, url)
	if err != nil || !c.Partial || c.FetchedAt == 0 || c.Entries != 501 || rows(c.ID) != 1 {
		t.Fatalf("unverified: %+v rows=%d %v", c, rows(c.ID), err)
	}
	if _, revoked := e.open(tg.ID)[check.Revoked]; !revoked {
		t.Fatal("the unverified chain's own revoked leaf was not found")
	}
	// Again the same day: nothing is fetched.
	e.svc.RefreshCRLs(e.ctx, tg, r, nil)
	if cs.fetches != 1 {
		t.Fatalf("fetches %d", cs.fetches)
	}

	// A verified chain of the same issuer does not make do with the
	// partial copy, and once it holds the whole list, the unverified chain
	// keeps it whole.
	other := e.target(func(t *Target) { t.Name = "Other" })
	e.svc.RefreshCRLs(e.ctx, other, result(served("192.0.2.1", crlLeaf(t, iss, url), iss.cert)), nil)
	c, _ = e.svc.CRLByURL(e.ctx, url)
	if cs.fetches != 2 || c.Partial || rows(c.ID) != 501 {
		t.Fatalf("verified: fetches=%d %+v rows=%d", cs.fetches, c, rows(c.ID))
	}
	e.clock.Add(CRLEvery)
	cs.mu.Lock()
	cs.issued = cs.issued.Add(time.Hour)
	cs.mu.Unlock()
	e.svc.RefreshCRLs(e.ctx, tg, r, nil)
	c, _ = e.svc.CRLByURL(e.ctx, url)
	if cs.fetches != 3 || c.Partial || rows(c.ID) != 501 {
		t.Fatalf("unverified after verified: fetches=%d %+v rows=%d", cs.fetches, c, rows(c.ID))
	}
}

// The CRL of a chain that did not verify is fetched directly, never
// through HTTPS_PROXY, so the public-address rule judges the CRL host and
// not the proxy. A trusted chain's CRL keeps the proxy.
func TestServerCRLClientProxy(t *testing.T) {
	if p := serverCRLClient(false, true).Transport.(*http.Transport).Proxy; p != nil {
		t.Error("an untrusted chain's CRL is fetched through the proxy")
	}
	for _, local := range []bool{false, true} {
		if p := serverCRLClient(local, false).Transport.(*http.Transport).Proxy; p == nil {
			t.Errorf("allowLocal %v: a trusted chain's CRL ignores the proxy", local)
		}
	}
}
