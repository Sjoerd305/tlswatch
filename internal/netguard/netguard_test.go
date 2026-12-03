package netguard

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

func TestCheck(t *testing.T) {
	for _, ip := range []string{"169.254.169.254", "169.254.0.1", "fe80::1", "fd00:ec2::254", "100.100.100.200", "::ffff:169.254.169.254"} {
		if Check(net.ParseIP(ip)) == nil {
			t.Errorf("%s allowed", ip)
		}
	}
	for _, ip := range []string{"127.0.0.1", "::1", "10.0.0.5", "192.168.1.10", "172.16.0.1", "fd00::1", "100.64.0.1", "203.0.113.7", "2001:db8::1"} {
		if err := Check(net.ParseIP(ip)); err != nil {
			t.Errorf("%s refused: %v", ip, err)
		}
	}
}

// The dialer refuses the address it connects to, whatever name led there.
func TestDialerRefusesMetadata(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := Dialer(time.Second).DialContext(ctx, "tcp", "169.254.169.254:80")
	if err == nil || !strings.Contains(err.Error(), "metadata") {
		t.Fatalf("dial: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := Dialer(time.Second).DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("loopback refused: %v", err)
	}
	c.Close()
}
