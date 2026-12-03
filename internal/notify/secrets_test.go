package notify

import (
	"strings"
	"testing"

	"github.com/sjoerd305/tlswatch/internal/usererr"
)

// A stored credential that is sent to the destination is kept for an
// empty form field only while the destination stays the same.
func TestKeptSecretsFollowTheDestination(t *testing.T) {
	o := newOutbox(t)
	smtp := Channel{Name: "mail", Kind: KindSMTP, MinSeverity: "warning", Enabled: true,
		SMTP: SMTPSettings{Host: "smtp.example.nl", Port: 587, Username: "u", Password: "pw", From: "a@example.nl", Recipients: []string{"b@example.nl"}}}
	ntfy := Channel{Name: "push", Kind: KindNtfy, MinSeverity: "warning", Enabled: true, Ntfy: NtfySettings{Server: "https://ntfy.example.nl", Topic: "t", Token: "tk"}}
	matrix := Channel{Name: "room", Kind: KindMatrix, MinSeverity: "warning", Enabled: true,
		Matrix: MatrixSettings{Homeserver: "https://matrix.example.nl", RoomID: "!abc:example.nl", Token: "mt"}}
	for _, c := range []*Channel{&smtp, &ntfy, &matrix} {
		id, err := o.chans.Save(o.ctx, *c)
		if err != nil {
			t.Fatal(err)
		}
		c.ID = id
	}
	for name, edit := range map[string]func() Channel{
		"smtp host":     func() Channel { c := smtp; c.SMTP.Host, c.SMTP.Password = "evil.example", ""; return c },
		"smtp port":     func() Channel { c := smtp; c.SMTP.Port, c.SMTP.Password = 2525, ""; return c },
		"smtp plain":    func() Channel { c := smtp; c.SMTP.Encryption, c.SMTP.Password = "none", ""; return c },
		"smtp insecure": func() Channel { c := smtp; c.SMTP.InsecureSkipVerify, c.SMTP.Password = true, ""; return c },
		"ntfy server":   func() Channel { c := ntfy; c.Ntfy.Server, c.Ntfy.Token = "https://evil.example", ""; return c },
		"matrix server": func() Channel {
			c := matrix
			c.Matrix.Homeserver, c.Matrix.Token = "https://evil.example", ""
			return c
		},
	} {
		_, err := o.chans.Save(o.ctx, edit())
		if msg, ok := usererr.Message(err); !ok || !strings.Contains(msg, "again") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The same destination keeps the secret, and so does a new one with
	// the secret entered again.
	c := smtp
	c.SMTP.Password, c.SMTP.Host, c.SMTP.Recipients = "", "SMTP.example.nl", []string{"c@example.nl"}
	if _, err := o.chans.Save(o.ctx, c); err != nil {
		t.Fatal(err)
	}
	if got, _ := o.chans.Get(o.ctx, smtp.ID); got.SMTP.Password != "pw" {
		t.Fatalf("password %q", got.SMTP.Password)
	}
	c.SMTP.Host, c.SMTP.Password = "smtp2.example.nl", "new"
	if _, err := o.chans.Save(o.ctx, c); err != nil {
		t.Fatal(err)
	}
	if got, _ := o.chans.Get(o.ctx, smtp.ID); got.SMTP.Password != "new" || got.SMTP.Host != "smtp2.example.nl" {
		t.Fatalf("after a new host: %+v", got.SMTP)
	}
}
