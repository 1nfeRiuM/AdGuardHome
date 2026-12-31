package client

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/AdguardTeam/AdGuardHome/internal/filtering"
	"github.com/AdguardTeam/urlfilter/rules"
	"github.com/miekg/dns"
)

// SNIProxyConfig is an independent, reversible address override for one
// encrypted ClientID. It never replaces stored policy rules or counters.
type SNIProxyConfig struct {
	Enabled bool   `json:"enabled" yaml:"enabled"`
	IPv4    string `json:"ipv4" yaml:"ipv4"`
	IPv6    string `json:"ipv6" yaml:"ipv6"`
}

// Validate checks both address families, including addresses saved while off.
func (c *SNIProxyConfig) Validate() error {
	if c == nil {
		return nil
	}
	if c.Enabled && c.IPv4 == "" && c.IPv6 == "" {
		return fmt.Errorf("SNI proxy requires at least one IP address")
	}
	for i, v := range []string{c.IPv4, c.IPv6} {
		if v == "" {
			continue
		}
		ip, err := netip.ParseAddr(v)
		if err != nil || ip.Zone() != "" || !ip.IsGlobalUnicast() ||
			ip.Is4In6() || (i == 0 && !ip.Is4()) || (i == 1 && !ip.Is6()) {
			return fmt.Errorf("SNI proxy: invalid IPv%d address", 4+i*2)
		}
	}
	return nil
}

// SNIProxyRewrite returns synthetic responses for public address/service
// discovery requests. Reserved, local, and DNS server names remain normal.
func (p *DNSPolicy) SNIProxyRewrite(host, serverName string, rr uint16) (r filtering.Result, ok bool) {
	c := p.SNIProxy
	if c == nil || !c.Enabled {
		return r, false
	}
	host = policyDomain(host)
	serverName = policyDomain(serverName)
	if !strings.Contains(host, ".") {
		return r, false
	}
	for _, suffix := range []string{"localhost", "local", "lan", "home", "arpa", "invalid", "test", "onion", serverName} {
		if suffix != "" && (host == suffix || strings.HasSuffix(host, "."+suffix)) {
			return r, false
		}
	}
	switch rr {
	case dns.TypeA, dns.TypeAAAA, dns.TypeHTTPS, dns.TypeSVCB, dns.TypeANY:
	default:
		return r, false
	}
	r.Reason = filtering.RewrittenRule
	r.Rules = []*filtering.ResultRule{{Text: "client temporary SNI proxy"}}
	r.DNSRewriteResult = &filtering.DNSRewriteResult{Response: filtering.DNSRewriteResultResponse{}}
	var value string
	if rr == dns.TypeA {
		value = c.IPv4
	} else if rr == dns.TypeAAAA {
		value = c.IPv6
	}
	if ip, err := netip.ParseAddr(value); err == nil {
		r.DNSRewriteResult.Response[rules.RRType(rr)] = []rules.RRValue{ip}
	}
	// Suppress unavailable address families and direct HTTPS/SVCB hints.
	return r, true
}

// SetSNIProxy replaces only the SNI proxy config using the current stored
// client under the storage lock.  In-flight DNS requests use the old snapshot.
func (s *Storage) SetSNIProxy(name string, enabled bool, ipv4, ipv6 *string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	stored, ok := s.index.findByName(name)
	if !ok {
		return fmt.Errorf("client %q is not found", name)
	}
	if len(stored.ClientIDs) == 0 {
		return fmt.Errorf("SNI proxy requires a ClientID")
	}
	next := *stored
	policy := DNSPolicy{}
	if stored.DNSPolicy != nil {
		policy = *stored.DNSPolicy
	}
	config := SNIProxyConfig{}
	if policy.SNIProxy != nil {
		config = *policy.SNIProxy
	}
	config.Enabled = enabled
	if ipv4 != nil {
		config.IPv4 = strings.TrimSpace(*ipv4)
	}
	if ipv6 != nil {
		config.IPv6 = strings.TrimSpace(*ipv6)
	}
	if err := config.Validate(); err != nil {
		return err
	}
	policy.SNIProxy = &config
	next.DNSPolicy = &policy
	s.index.remove(stored)
	s.index.add(&next)
	return nil
}
