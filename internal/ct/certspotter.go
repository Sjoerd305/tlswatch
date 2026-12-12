package ct

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// CertSpotter is the api.certspotter.com v1 issuances API. Without a key
// it works within the public rate limit; a key raises it. Entries come in
// id order, up to 100 a page, and `after` continues from an id, which is
// the cursor.
type CertSpotter struct {
	Client *http.Client
	APIKey string
	// BaseURL overrides the API root in tests.
	BaseURL string
}

func (c *CertSpotter) Name() string { return "certspotter" }

// certSpotterEntry is one issuance as the API returns it with
// expand=dns_names, expand=issuer and expand=cert.
type certSpotterEntry struct {
	ID       string   `json:"id"`
	DNSNames []string `json:"dns_names"`
	Issuer   struct {
		Name string `json:"name"`
	} `json:"issuer"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	Cert      struct {
		Type string `json:"type"` // "cert" or "precert"
		Data string `json:"data"` // base64 DER
	} `json:"cert"`
}

// Issuances pages through the entries after cursor.
func (c *CertSpotter) Issuances(ctx context.Context, domain string, subdomains bool, cursor string) ([]Issuance, string, error) {
	base := c.BaseURL
	if base == "" {
		base = "https://api.certspotter.com"
	}
	headers := map[string]string{}
	if c.APIKey != "" {
		headers["Authorization"] = "Bearer " + c.APIKey
	}
	var out []Issuance
	for page := 0; page < 50; page++ {
		q := url.Values{"domain": {domain}, "expand": {"dns_names", "issuer", "cert"}}
		if subdomains {
			q.Set("include_subdomains", "true")
		}
		if cursor != "" {
			q.Set("after", cursor)
		}
		var entries []certSpotterEntry
		if err := get(ctx, c.Client, base+"/v1/issuances?"+q.Encode(), headers, &entries); err != nil {
			return out, cursor, err
		}
		for _, e := range entries {
			out = append(out, c.issuance(e, domain, subdomains))
			cursor = e.ID
		}
		if len(entries) < 100 {
			break
		}
	}
	return out, cursor, nil
}

func parseEntryCert(data string) *x509.Certificate {
	if data == "" {
		return nil
	}
	der, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		return nil
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil
	}
	return cert
}

func (c *CertSpotter) issuance(e certSpotterEntry, domain string, subdomains bool) Issuance {
	// Cert Spotter has no page per entry, so the link opens the certificate
	// on crt.sh by its SHA-256 (which finds a precertificate as well), or the
	// domain's listing there when no certificate came with the entry.
	// The issuer comes as a distinguished name; matching is on its CN.
	cn, org := dnParts(e.Issuer.Name)
	i := Issuance{ID: e.ID, Names: capNames(e.DNSNames, domain, subdomains), NotBefore: e.NotBefore.UTC(), NotAfter: e.NotAfter.UTC(), IssuerCN: cn, IssuerOrg: org}
	if len(e.DNSNames) > 0 {
		i.LogURL = "https://crt.sh/?q=" + url.QueryEscape(e.DNSNames[0])
	}
	// Certificate data that does not parse (a precertificate Go refuses,
	// say) leaves the entry's own fields: one odd entry must not stop the
	// poll for good.
	if cert := parseEntryCert(e.Cert.Data); cert != nil {
		der := cert.Raw
		parsed := fromCertificate(cert)
		sum := sha256.Sum256(der)
		parsed.ID, parsed.LogURL = i.ID, "https://crt.sh/?q="+strings.ToUpper(hex.EncodeToString(sum[:]))
		if len(parsed.Names) == 0 {
			parsed.Names = i.Names
		}
		parsed.Names = capNames(parsed.Names, domain, subdomains)
		return parsed
	}
	if i.Serial == "" {
		// Without the certificate there is no serial; the id stands in, so
		// the entry is still unique and visible.
		i.Serial = "CERTSPOTTER-" + e.ID
	}
	return i
}
