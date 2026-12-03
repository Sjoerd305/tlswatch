package auth

import (
	"context"
	"strings"
	"testing"
)

// A provider on a link-local or cloud metadata address is not asked.
func TestOIDCRefusesMetadataAddress(t *testing.T) {
	s, _ := newService(t)
	s.HTTPClient = nil
	if _, err := s.Discover(context.Background(), "http://169.254.169.254"); err == nil || !strings.Contains(err.Error(), "metadata") {
		t.Fatalf("discover: %v", err)
	}
}
