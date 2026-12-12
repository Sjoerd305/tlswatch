package crl

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

type ca struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newCA(t *testing.T, cn string) ca {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return ca{c, key}
}

// idp is an issuing distribution point naming uris.
func idp(t testing.TB, uris ...string) pkix.Extension {
	t.Helper()
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.Tag(0).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) {
			b.AddASN1(cbasn1.Tag(0).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) {
				for _, u := range uris {
					b.AddASN1(cbasn1.Tag(6).ContextSpecific(), func(b *cryptobyte.Builder) { b.AddBytes([]byte(u)) })
				}
			})
		})
	})
	return pkix.Extension{Id: oidIssuingDistributionPoint, Critical: true, Value: b.BytesOrPanic()}
}

func (c ca) crl(t testing.TB, exts ...pkix.Extension) []byte {
	t.Helper()
	tpl := &x509.RevocationList{Number: big.NewInt(7), ThisUpdate: time.Now().Add(-time.Hour), NextUpdate: time.Now().Add(24 * time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: big.NewInt(42), RevocationTime: time.Now().Add(-2 * time.Hour), ReasonCode: 1}},
		ExtraExtensions:           exts}
	der, err := x509.CreateRevocationList(rand.Reader, tpl, c.cert, c.key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestCheck(t *testing.T) {
	iss, other := newCA(t, "Example CA"), newCA(t, "Other CA")
	u := "http://crl.example.nl/7.crl"

	rl, err := Check(iss.crl(t, idp(t, u)), iss.cert, u, time.Now())
	if err != nil || len(rl.RevokedCertificateEntries) != 1 || Reason(rl.RevokedCertificateEntries[0].ReasonCode) != "key compromise" {
		t.Fatalf("partition for this URL: %v %+v", err, rl)
	}
	// PEM is accepted too, and a CRL without a distribution point covers
	// every URL that names it.
	p := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: iss.crl(t)})
	if _, err := Check(p, iss.cert, u, time.Now()); err != nil {
		t.Fatalf("pem: %v", err)
	}
	for name, c := range map[string]struct {
		data   []byte
		issuer *x509.Certificate
		want   string
	}{
		"another partition": {iss.crl(t, idp(t, "http://crl.example.nl/8.crl")), iss.cert, "a partition for http://crl.example.nl/8.crl"},
		"another issuer":    {other.crl(t), iss.cert, "issued by CN=Other CA"},
		"delta":             {iss.crl(t, pkix.Extension{Id: oidDeltaCRLIndicator, Value: []byte{2, 1, 6}}), iss.cert, "a delta CRL"},
		"garbage":           {[]byte("<html>"), iss.cert, "not a CRL"},
	} {
		if _, err := Check(c.data, c.issuer, u, time.Now()); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Same name, another key: the signature does not verify.
	impostor := newCA(t, "Example CA")
	if _, err := Check(impostor.crl(t), iss.cert, u, time.Now()); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Errorf("impostor: %v", err)
	}
}

// rawIDP is an issuing distribution point with the given DER content.
func rawIDP(content ...byte) pkix.Extension {
	return pkix.Extension{Id: oidIssuingDistributionPoint, Critical: true, Value: append([]byte{0x30, byte(len(content))}, content...)}
}

// A CRL of the same issuer that is validly signed but covers less than
// every certificate, or a partition that cannot be matched to the URL,
// is not taken as the leaf's CRL.
func TestCheckIDPScope(t *testing.T) {
	iss := newCA(t, "Example CA")
	u := "http://crl.example.nl/7.crl"
	full := idp(t, u).Value[2:] // [0] distributionPoint naming u
	for name, c := range map[string]struct {
		ext  pkix.Extension
		want string // "" when taken
	}{
		"only user certificates":          {rawIDP(0x81, 0x01, 0xff), ""},
		"full name and user certificates": {rawIDP(append(append([]byte{}, full...), 0x81, 0x01, 0xff)...), ""},
		"false flag written out":          {rawIDP(0x82, 0x01, 0x00), ""},
		"only CA certificates":            {rawIDP(0x82, 0x01, 0xff), "limited in scope (only CA certificates)"},
		"only some reasons":               {rawIDP(0x83, 0x02, 0x07, 0x80), "limited in scope (only some revocation reasons)"},
		"indirect":                        {rawIDP(0x84, 0x01, 0xff), "limited in scope (indirect)"},
		"only attribute certificates":     {rawIDP(0x85, 0x01, 0xff), "limited in scope (only attribute certificates)"},
		"for this URL but only CA":        {rawIDP(append(append([]byte{}, full...), 0x82, 0x01, 0xff)...), "limited in scope"},
		// nameRelativeToCRLIssuer: [1] { SET OF AttributeTypeAndValue CN=a }
		"relative name":           {rawIDP(0xa0, 0x0d, 0xa1, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x02, 'a', 'b'), "named without a URL"},
		"full name without a URI": {idp(t), "named without a URL"},
		"bad flag":                {rawIDP(0x82, 0x02, 0xff, 0xff), "malformed flag"},
		"trailing data":           {rawIDP(0x82, 0x01, 0xff, 0x05, 0x00), "malformed"},
	} {
		_, err := Check(iss.crl(t, c.ext), iss.cert, u, time.Now())
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A validly signed CRL past its next update, or issued after now, is
// refused, so an old one signed before a leaf was revoked cannot be
// replayed as the current list (RFC 5280, 6.3.3).
func TestCheckFreshness(t *testing.T) {
	iss := newCA(t, "Example CA")
	u := "http://crl.example.nl/7.crl"
	data := iss.crl(t) // this update an hour ago, next update in 24 hours
	now := time.Now()
	for name, c := range map[string]struct {
		at   time.Time
		want string
	}{
		"current":                  {now, ""},
		"just past, within skew":   {now.Add(24*time.Hour + Skew/2), ""},
		"expired":                  {now.Add(24*time.Hour + Skew + time.Minute), "expired"},
		"long expired":             {now.Add(30 * 24 * time.Hour), "expired"},
		"just issued, within skew": {now.Add(-time.Hour - Skew/2), ""},
		"issued in the future":     {now.Add(-time.Hour - Skew - time.Minute), "issued in the future"},
	} {
		_, err := Check(data, iss.cert, u, c.at)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

func TestURL(t *testing.T) {
	c := &x509.Certificate{CRLDistributionPoints: []string{"ldap://dir.example.nl/cn=CA", "http://user:pw@crl.example.nl/a.crl", "http://crl.example.nl/b.crl"}}
	if got := URL(c); got != "http://crl.example.nl/b.crl" {
		t.Fatalf("URL = %q", got)
	}
	if URL(&x509.Certificate{}) != "" {
		t.Fatal("no distribution point")
	}
}

func TestFetch(t *testing.T) {
	ctx := context.Background()
	big := bytes.Repeat([]byte{0}, MaxSize+1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok.crl":
			w.Write([]byte("crl bytes"))
		case "/big.crl":
			w.Header().Set("Content-Length", "52428801")
			w.Write(big)
		case "/chunked.crl":
			w.(http.Flusher).Flush()
			w.Write(big)
		case "/ftp":
			http.Redirect(w, r, "ftp://crl.example.nl/a.crl", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	client := srv.Client()

	if b, err := Fetch(ctx, client, srv.URL+"/ok.crl"); err != nil || string(b) != "crl bytes" {
		t.Fatalf("ok: %q %v", b, err)
	}
	for _, path := range []string{"/big.crl", "/chunked.crl"} {
		if _, err := Fetch(ctx, client, srv.URL+path); !errors.Is(err, ErrTooLarge) {
			t.Errorf("%s: %v", path, err)
		}
	}
	if _, err := Fetch(ctx, client, srv.URL+"/missing.crl"); err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("404: %v", err)
	}
	if _, err := Fetch(ctx, client, srv.URL+"/ftp"); err == nil || !strings.Contains(err.Error(), "ftp") {
		t.Errorf("redirect to ftp: %v", err)
	}
	if _, err := Fetch(ctx, client, "ldap://dir.example.nl/x"); err == nil {
		t.Error("ldap fetched")
	}

	// The dialer refuses what allow refuses.
	refusing := NewClient(func(net.IP) error { return errors.New("not here") })
	if _, err := Fetch(ctx, refusing, srv.URL+"/ok.crl"); err == nil || !strings.Contains(err.Error(), "not here") {
		t.Errorf("refused address: %v", err)
	}
}

// A direct client never goes through HTTP_PROXY, so allow judges the CRL
// host and not the proxy. The proxy from the environment is read once per
// process, so the fetches run in a child test process with it set.
func TestDirectClientSkipsProxy(t *testing.T) {
	const target = "http://192.0.2.1/ca.crl"
	refuse := func(ip net.IP) error {
		if ip.Equal(net.ParseIP("192.0.2.1")) {
			return errors.New("not here")
		}
		return nil
	}
	if os.Getenv("TLSWATCH_CRL_PROXY_CHILD") == "1" {
		ctx := context.Background()
		// Through the proxy, allow sees only the proxy's loopback address.
		if b, err := Fetch(ctx, NewClient(refuse), target); err != nil || string(b) != "from the proxy" {
			t.Fatalf("proxied client: %q %v", b, err)
		}
		if b, err := Fetch(ctx, NewDirectClient(refuse), target); err == nil || !strings.Contains(err.Error(), "not here") {
			t.Fatalf("direct client went through the proxy: %q %v", b, err)
		}
		return
	}
	var mu sync.Mutex
	var seen []string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.URL.String())
		mu.Unlock()
		w.Write([]byte("from the proxy"))
	}))
	defer proxy.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestDirectClientSkipsProxy$", "-test.v")
	env := []string{"TLSWATCH_CRL_PROXY_CHILD=1", "HTTP_PROXY=" + proxy.URL, "http_proxy=" + proxy.URL}
	for _, kv := range os.Environ() {
		k := strings.ToUpper(strings.SplitN(kv, "=", 2)[0])
		if k != "HTTP_PROXY" && k != "NO_PROXY" && k != "REQUEST_METHOD" {
			env = append(env, kv)
		}
	}
	cmd.Env = env
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("child: %v\n%s", err, out)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 1 || seen[0] != target {
		t.Fatalf("the proxy saw %q, want only the proxied client's request", seen)
	}
}
