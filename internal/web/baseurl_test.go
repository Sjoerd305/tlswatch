package web

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sjoerd305/tlswatch/internal/config"
)

// Without a configured base URL, links are built from the request's host,
// and only from one that is a plain host and port.
func TestBaseURLFromRequest(t *testing.T) {
	s := &Server{}
	for _, c := range []struct {
		host, fwd string
		proxy     bool
		want      string
	}{
		{"tlswatch.example.nl", "", false, "http://tlswatch.example.nl"},
		{"10.0.0.5:8080", "", false, "http://10.0.0.5:8080"},
		{"[::1]:8080", "", false, "http://[::1]:8080"},
		{"h'$(id)", "", false, "http://localhost"},
		{"tlswatch.example.nl", "evil.example", false, "http://tlswatch.example.nl"},
		{"tlswatch.example.nl", "public.example.nl", true, "http://public.example.nl"},
		{"tlswatch.example.nl", "evil.example/x?y", true, "http://tlswatch.example.nl"},
		{"tlswatch.example.nl", "a.example, b.example", true, "http://tlswatch.example.nl"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Host = c.host
		if c.fwd != "" {
			r.Header.Set("X-Forwarded-Host", c.fwd)
		}
		ri := &reqInfo{settings: config.Settings{General: config.General{BehindProxy: c.proxy}}}
		r = r.WithContext(context.WithValue(r.Context(), keyReq, ri))
		if got := s.baseURL(r); got != c.want {
			t.Errorf("%q %q proxy=%v: %s, want %s", c.host, c.fwd, c.proxy, got, c.want)
		}
	}
	r := httptest.NewRequest("GET", "/", nil)
	ri := &reqInfo{settings: config.Settings{General: config.General{BaseURL: "https://set.example.nl"}}}
	r = r.WithContext(context.WithValue(r.Context(), keyReq, ri))
	if got := s.baseURL(r); got != "https://set.example.nl" {
		t.Errorf("configured: %s", got)
	}
}

// Label values are escaped as the Prometheus exposition format wants.
func TestMetricLabelEscaping(t *testing.T) {
	var b strings.Builder
	promWriter{w: &b}.sample("m", map[string]string{"tag": "a\\b\"c\nd", "name": "café"}, 1)
	if got, want := b.String(), "m{name=\"café\",tag=\"a\\\\b\\\"c\\nd\"} 1\n"; got != want {
		t.Fatalf("%q, want %q", got, want)
	}
}
