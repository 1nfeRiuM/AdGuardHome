package configmgr

import (
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/AdguardTeam/golibs/netutil"
	"golang.org/x/net/publicsuffix"
)

// NXRetryConfig is replaced as a unit on explicit API writes. Its zero value
// never sends queries to any additional resolver.
type NXRetryConfig struct {
	Enabled   bool     `yaml:"enabled" json:"enabled"`
	Domains   []string `yaml:"domains" json:"domains"`
	Upstreams []string `yaml:"upstreams" json:"upstreams"`
}

// Clone keeps mutable slices private and encodes empty arrays as [] in the API.
func (c NXRetryConfig) Clone() NXRetryConfig {
	c.Domains = append([]string{}, c.Domains...)
	c.Upstreams = append([]string{}, c.Upstreams...)
	return c
}

// PublicRetryName rejects single labels, local namespaces and public suffixes.
// Require ASCII DNS labels (punycode for international names).
func PublicRetryName(host string) bool {
	if strings.ContainsAny(host, "\\*") || strings.HasSuffix(host, ".") || netutil.ValidateHostname(host) != nil {
		return false
	}
	for _, r := range host {
		if r > 127 {
			return false
		}
	}
	suffix, icann := publicsuffix.PublicSuffix(host)
	return icann && host != suffix && host != "arpa" && !strings.HasSuffix(host, ".arpa")
}

// Validate checks a complete configuration before changing the running server.
func (c NXRetryConfig) Validate() error {
	if len(c.Domains) > 64 || len(c.Upstreams) > 2 || (c.Enabled && (len(c.Domains) == 0 || len(c.Upstreams) == 0)) {
		return fmt.Errorf("nxdomain_retry: enable with 1–64 public domains and 1–2 HTTPS upstreams")
	}
	for i, d := range c.Domains {
		if !PublicRetryName(strings.ToLower(d)) {
			return fmt.Errorf("nxdomain_retry: invalid public domain at line %d", i+1)
		}
	}
	for i, a := range c.Upstreams {
		u, err := url.Parse(a)
		if err != nil || !strings.HasPrefix(a, "https://") || !validRetryHost(u) || u.User != nil || u.Hostname() == "" || u.Path == "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(a, " \r\n\t#") || slices.Contains(c.Upstreams[:i], a) {
			return fmt.Errorf("nxdomain_retry: expected distinct HTTPS DNS URLs with paths and no credentials, query or fragment at line %d", i+1)
		}
	}
	return nil
}

// validRetryHost also permits a literal address for a locally operated DoH resolver.
func validRetryHost(u *url.URL) bool {
	if strings.HasSuffix(u.Host, ":") {
		return false
	}
	if p := u.Port(); p != "" {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 {
			return false
		}
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if err == nil {
		return ip.Zone() == ""
	}
	return !strings.ContainsAny(u.Host, "[]") && netutil.ValidateHostname(u.Hostname()) == nil && netutil.ValidateDomainName(u.Hostname()) == nil
}
