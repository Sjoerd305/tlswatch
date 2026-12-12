package notify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDiscordSend(t *testing.T) {
	var got map[string]string
	var query string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query = r.URL.RawQuery
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.Write([]byte(`{"id":"1234567890","channel_id":"42","content":"…"}`))
	}))
	defer srv.Close()
	s := &DiscordSender{S: DiscordSettings{WebhookURL: srv.URL + "/api/webhooks/42/TOKEN"}}
	ref, err := s.SendRef(context.Background(), Message{Subject: "[info] x", Body: strings.Repeat("y", 3000)})
	if err != nil {
		t.Fatal(err)
	}
	if ref != "1234567890" || query != "wait=true" {
		t.Fatalf("ref %q query %q", ref, query)
	}
	if n := len([]rune(got["content"])); n != maxDiscordChars || !strings.HasPrefix(got["content"], `\[info\] x`+"\n\nyyy") {
		t.Fatalf("content %d runes: %.20q", n, got["content"])
	}
}

func TestDiscordErrorsHideURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(401)
		w.Write([]byte(`{"message":"Invalid Webhook Token","code":50027}`))
	}))
	defer srv.Close()
	s := &DiscordSender{S: DiscordSettings{WebhookURL: srv.URL + "/api/webhooks/42/TOKEN"}}
	err := s.Send(context.Background(), Message{Subject: "s"})
	if err == nil || !strings.Contains(err.Error(), "401 Invalid Webhook Token") || strings.Contains(err.Error(), "TOKEN") {
		t.Fatalf("got %v", err)
	}
	if d := s.S.Destination(); strings.Contains(d, "TOKEN") {
		t.Fatalf("destination %q shows the token", d)
	}
}

// Discord reads Markdown in a message: a certificate field or target name
// shows as it is, never as a masked link or formatting, and the link to
// tlswatch still works.
func TestDiscordEscapesMarkdown(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"[Renew certificate](https://evil.example/x)", `\[Renew certificate\]\(https://evil.example/x%29`},
		{"**bold** _it_ ~~s~~ ||spoiler|| `code` > quote # head", `\*\*bold\*\* \_it\_ \~\~s\~\~ \|\|spoiler\|\| \` + "`code\\`" + ` \> quote \# head`},
		{`back\slash`, `back\\slash`},
		{"https://tlswatch.example.nl/targets/1", "https://tlswatch.example.nl/targets/1"},
		{"see https://h.example/a_b(c)#frag done_", `see https://h.example/a%5Fb%28c%29#frag done\_`},
		{"plain portal.example.nl:443 – ünïcødé", "plain portal.example.nl:443 – ünïcødé"},
	} {
		if got := discordEscape(c.in); got != c.want {
			t.Errorf("discordEscape(%q) = %q, want %q", c.in, got, c.want)
		}
	}

	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.Write([]byte(`{"id":"1"}`))
	}))
	defer srv.Close()
	a := hostile()
	a.SubjectCN = "[Renew certificate](https://evil.example)"
	s := &DiscordSender{S: DiscordSettings{WebhookURL: srv.URL + "/api/webhooks/42/TOKEN"}}
	if err := s.Send(context.Background(), Render(a)); err != nil {
		t.Fatal(err)
	}
	content, _ := got["content"].(string)
	if strings.Contains(content, "](") || strings.Contains(content, " [Renew") {
		t.Fatalf("masked link left in: %s", content)
	}
	if !strings.Contains(content, `\[Renew certificate\]\(https://evil.example%29`) || !strings.Contains(content, "\nhttps://tlswatch.example.nl/targets/1") {
		t.Fatalf("content: %s", content)
	}
}
