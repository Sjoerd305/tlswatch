package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// DiscordSettings configure a Discord channel through a webhook. The URL is
// the credential; it is stored encrypted and never shown back.
type DiscordSettings struct {
	WebhookURL string `json:"webhook_url"`
}

// Validate checks the settings before they are saved.
func (s DiscordSettings) Validate() error {
	_, err := validateURL("Webhook URL", s.WebhookURL)
	return err
}

// Destination is a summary for the channel table: the host only, since
// the path is the secret.
func (s DiscordSettings) Destination() string { return hostOf(s.WebhookURL) }

// DiscordSender posts messages to a webhook.
type DiscordSender struct {
	S      DiscordSettings
	Client *http.Client
}

// maxDiscordChars is Discord's limit on a message.
const maxDiscordChars = 2000

// Send posts m as one message.
func (d *DiscordSender) Send(ctx context.Context, m Message) error {
	_, err := d.SendRef(ctx, m)
	return err
}

// SendRef posts m and returns Discord's message ID.
func (d *DiscordSender) SendRef(ctx context.Context, m Message) (string, error) {
	text := truncateRunes(discordEscape(m.Subject+"\n\n"+strings.TrimRight(m.Body, "\n")), maxDiscordChars)
	// No mentions: a target name or a certificate field must not be able
	// to page the whole server with @everyone.
	body, err := json.Marshal(map[string]any{"content": text, "allowed_mentions": map[string]any{"parse": []string{}}})
	if err != nil {
		return "", err
	}
	// wait=true makes Discord answer with the message it created.
	u, err := url.Parse(d.S.WebhookURL)
	if err != nil {
		return "", d.redact(fmt.Errorf("discord: %w", err))
	}
	q := u.Query()
	q.Set("wait", "true")
	u.RawQuery = q.Encode()
	status, resp, err := httpPost(ctx, d.Client, u.String(), "application/json", body, nil)
	if err != nil {
		return "", d.redact(fmt.Errorf("discord: %w", err))
	}
	if status/100 != 2 {
		var e struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(resp, &e)
		if e.Message != "" {
			return "", d.redact(failed(status, fmt.Errorf("discord: %d %s", status, e.Message)))
		}
		return "", d.redact(failed(status, fmt.Errorf("discord: %w", statusError(strconv.Itoa(status)+" "+http.StatusText(status), resp))))
	}
	var r struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(resp, &r)
	return r.ID, nil
}

func (d *DiscordSender) redact(err error) error {
	return redactErr(err, d.S.WebhookURL, url.PathEscape(d.S.WebhookURL), secretPath(d.S.WebhookURL))
}

// discordMarkup are the characters Discord's Markdown acts on: emphasis,
// strike-through, spoilers, code, block quotes, headings and masked links.
const discordMarkup = "\\*_~`|>#[]()"

// discordURLRe is a URL in the text, which Discord turns into a link of
// its own.
var discordURLRe = regexp.MustCompile(`https?://[^\s<>]+`)

// discordEscape makes the text show as it is: a certificate field or a
// target name such as "[Renew](https://evil.example)" must not become a
// masked link, or bold text, in a trusted alert. Markup outside a URL is
// escaped with a backslash; inside a URL, where a backslash would end the
// link, the same characters are percent-encoded so the link still works
// and shows its full address (all but "#", which starts the fragment and
// is no markup there).
func discordEscape(s string) string {
	var b strings.Builder
	last := 0
	for _, loc := range discordURLRe.FindAllStringIndex(s, -1) {
		backslashMarkup(&b, s[last:loc[0]])
		for _, r := range s[loc[0]:loc[1]] {
			if r != '#' && strings.ContainsRune(discordMarkup, r) {
				fmt.Fprintf(&b, "%%%02X", r)
			} else {
				b.WriteRune(r)
			}
		}
		last = loc[1]
	}
	backslashMarkup(&b, s[last:])
	return b.String()
}

func backslashMarkup(b *strings.Builder, s string) {
	for _, r := range s {
		if strings.ContainsRune(discordMarkup, r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
}
