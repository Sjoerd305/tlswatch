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

var (
	nat64      = netip.MustParsePrefix("64:ff9b::/96")
	nat64Local = netip.MustParsePrefix("64:ff9b:1::/48")
	sixToFour  = netip.MustParsePrefix("2002::/16")
)

// Embedded returns the IPv4 addresses an IPv6 address carries for a
// translator: the NAT64 well-known prefix 64:ff9b::/96, the local-use
// NAT64 prefix 64:ff9b:1::/48 at each RFC 6052 prefix length that fits in
// it (/48, /56, /64, /96), and 6to4 2002::/16. A gateway on the network
// may forward such an address to the IPv4 address inside, so a guard
// judges that one too. Other addresses carry none.
func Embedded(a netip.Addr) []netip.Addr {
	a = a.Unmap().WithZone("")
	if !a.Is6() {
		return nil
	}
	b := a.As16()
	v4 := func(x ...byte) netip.Addr { return netip.AddrFrom4([4]byte{x[0], x[1], x[2], x[3]}) }
	switch {
	case nat64.Contains(a):
		return []netip.Addr{v4(b[12:]...)}
	case nat64Local.Contains(a):
		// RFC 6052 section 2.2: bits 64-71 are skipped.
		return []netip.Addr{
			v4(b[6], b[7], b[9], b[10]),
			v4(b[7], b[9], b[10], b[11]),
			v4(b[9], b[10], b[11], b[12]),
			v4(b[12:]...),
		}
	case sixToFour.Contains(a):
		return []netip.Addr{v4(b[2:6]...)}
	}
	return nil
}

func refused(a netip.Addr) bool {
	if a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() {
		return true
	}
	for _, p := range metadata {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Check refuses a link-local or cloud metadata address, also when it is
// embedded in a NAT64 or 6to4 address (see Embedded).
func Check(ip net.IP) error {
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return fmt.Errorf("%q is not an IP address", ip)
	}
	return checkAddr(a)
}

func checkAddr(a netip.Addr) error {
	a = a.Unmap().WithZone("")
	r := refused(a)
	for _, e := range Embedded(a) {
		r = r || refused(e)
	}
	if r {
		return fmt.Errorf("%s is a link-local or cloud metadata address; alerts and sign-in requests are not sent there", a)
	}
	return nil
}

// Control is a net.Dialer Control that applies Check to the address being
// dialled, after the name was resolved, so a name that resolves to a
// metadata address is refused too. Through a proxy it judges the proxy.
// An IPv6 zone (fe80::1%eth0) is ignored for the check, and an address
// that does not parse is refused rather than let through.
func Control(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("%q is not an IP address; alerts and sign-in requests are not sent there", host)
	}
	return checkAddr(a)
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
