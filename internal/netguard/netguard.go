// Package netguard keeps the connections an admin points somewhere, alert
// channels and sign-in providers, off link-local and cloud metadata
// addresses. Loopback and private addresses stay allowed: a local webhook
// receiver or an internal SMTP relay is an ordinary setup, a metadata
// endpoint never is, and reaching one from the server would hand out the
// cloud credentials of the machine.
package netguard

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"
)

// metadata are cloud metadata addresses outside the link-local ranges:
// AWS's IPv6 endpoint and Alibaba Cloud's.
var metadata = []netip.Prefix{
	netip.MustParsePrefix("fd00:ec2::254/128"),
	netip.MustParsePrefix("100.100.100.200/32"),
}

// Check refuses a link-local or cloud metadata address.
func Check(ip net.IP) error {
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return nil
	}
	a = a.Unmap()
	refused := a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast()
	for _, p := range metadata {
		refused = refused || p.Contains(a)
	}
	if refused {
		return fmt.Errorf("%s is a link-local or cloud metadata address; alerts and sign-in requests are not sent there", a)
	}
	return nil
}

// Control is a net.Dialer Control that applies Check to the address being
// dialled, after the name was resolved, so a name that resolves to a
// metadata address is refused too. Through a proxy it judges the proxy.
func Control(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); ip != nil {
		return Check(ip)
	}
	return nil
}

// Dialer is a net.Dialer with Control.
func Dialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{Timeout: timeout, Control: Control}
}

// Client is an HTTP client with the default transport's settings (the
// proxy from the environment among them) whose connections go through
// Control.
func Client(timeout time.Duration) *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DialContext = Dialer(30 * time.Second).DialContext
	return &http.Client{Timeout: timeout, Transport: t}
}
