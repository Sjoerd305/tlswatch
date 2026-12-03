package notify

import (
	"context"
	"strings"
	"testing"
	"time"
)

// An admin can point a channel at loopback or a private address, but not
// at a link-local or cloud metadata address.
func TestChannelsRefuseMetadataAddresses(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	m := Message{Subject: "s", Body: "b"}
	w := &WebhookSender{S: WebhookSettings{URL: "http://169.254.169.254/latest/meta-data/"}}
	if err := w.Send(ctx, m); err == nil || !strings.Contains(err.Error(), "metadata") {
		t.Errorf("webhook: %v", err)
	}
	s := &SMTPSender{S: SMTPSettings{Host: "169.254.169.254", Port: 25, Encryption: "none", From: "a@example.nl", Recipients: []string{"b@example.nl"}}}
	if err := s.Send(ctx, m); err == nil || !strings.Contains(err.Error(), "metadata") {
		t.Errorf("smtp: %v", err)
	}
}
