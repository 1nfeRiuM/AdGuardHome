package client

import (
	"encoding/json"
	"fmt"
	bbolt "go.etcd.io/bbolt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/filtering"
	"github.com/AdguardTeam/golibs/netutil"
	"github.com/AdguardTeam/urlfilter/rules"
	"github.com/miekg/dns"
)

// DNSPolicy is an optional policy for encrypted DNS requests identified by ClientID.
// Zero values preserve the upstream AdGuard Home behavior.
type DNSPolicy struct {
	BlockedDomains []string `json:"blocked_domains" yaml:"blocked_domains"`
	AllowedDomains []string `json:"allowed_domains" yaml:"allowed_domains"`

	Rate     uint32             `json:"rate" yaml:"rate"`
	Burst    uint32             `json:"burst" yaml:"burst"`
	Daily    uint64             `json:"daily" yaml:"daily"`
	Monthly  uint64             `json:"monthly" yaml:"monthly"`
	Disabled bool               `json:"disabled" yaml:"disabled"`
	Expires  string             `json:"expires" yaml:"expires"`
	Rewrites []DNSPolicyRewrite `json:"rewrites" yaml:"rewrites"`
	SNIProxy *SNIProxyConfig    `json:"sni_proxy,omitempty" yaml:"sni_proxy,omitempty"`
}

type DNSPolicyRewrite struct {
	Domain string `json:"domain" yaml:"domain"`
	Type   string `json:"type" yaml:"type"`
	Answer string `json:"answer" yaml:"answer"`
}

func policyDomain(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }

// Validate checks policy configuration before persistence or activation.
func (p *DNSPolicy) Validate() error {
	if p == nil {
		return nil
	}
	if err := p.SNIProxy.Validate(); err != nil {
		return err
	}
	if p.Rate > 100000 || p.Burst > 100000 || (p.Rate == 0 && p.Burst != 0) {
		return fmt.Errorf("DNS policy: rate/burst must be 0–100000; burst requires a rate")
	}
	if p.Daily > 1000000000000 || p.Monthly > 1000000000000 {
		return fmt.Errorf("DNS policy: quota exceeds 10^12")
	}
	if p.Expires != "" {
		if _, err := time.Parse(time.RFC3339, p.Expires); err != nil {
			return fmt.Errorf("DNS policy: expiration must be RFC3339: %w", err)
		}
	}
	for _, list := range [][]string{p.BlockedDomains, p.AllowedDomains} {
		if len(list) > 10000 {
			return fmt.Errorf("DNS policy: at most 10000 entries in each domain list")
		}
		for _, name := range list {
			if err := netutil.ValidateDomainName(strings.TrimPrefix(policyDomain(name), "*.")); err != nil {
				return fmt.Errorf("DNS policy: invalid domain %q: %w", name, err)
			}
		}
	}
	if len(p.Rewrites) > 1000 {
		return fmt.Errorf("DNS policy: at most 1000 rewrites per client")
	}
	// A/AAAA may coexist. CNAME and NXDOMAIN cannot coexist with other types.
	seen := map[string]map[string]bool{}
	for i, r := range p.Rewrites {
		name := policyDomain(r.Domain)
		if err := netutil.ValidateDomainName(strings.TrimPrefix(name, "*.")); err != nil {
			return fmt.Errorf("rewrite %d: invalid domain: %w", i+1, err)
		}
		if seen[name] == nil {
			seen[name] = map[string]bool{}
		}
		types := seen[name]
		if types[r.Type] || types["CNAME"] || types["NXDOMAIN"] || ((r.Type == "CNAME" || r.Type == "NXDOMAIN") && len(types) > 0) {
			return fmt.Errorf("rewrite %d: duplicate or conflicting record", i+1)
		}
		types[r.Type] = true
		switch r.Type {
		case "A", "AAAA":
			ip, err := netip.ParseAddr(r.Answer)
			if err != nil || ip.Zone() != "" || (r.Type == "A" && !ip.Is4()) || (r.Type == "AAAA" && (!ip.Is6() || ip.Is4In6())) {
				return fmt.Errorf("rewrite %d: invalid %s address", i+1, r.Type)
			}
		case "CNAME":
			target := policyDomain(r.Answer)
			if err := netutil.ValidateDomainName(target); err != nil || target == name {
				return fmt.Errorf("rewrite %d: invalid CNAME target", i+1)
			}
		case "NXDOMAIN":
			if r.Answer != "" {
				return fmt.Errorf("rewrite %d: NXDOMAIN must have an empty answer", i+1)
			}
		default:
			return fmt.Errorf("rewrite %d: unsupported record type", i+1)
		}
	}
	return nil
}

// Rewrite returns an isolated result using the most specific matching rule.
// An address rewrite for a different record type returns NODATA rather than
// leaking the original answer from another upstream or policy.
func (p *DNSPolicy) Rewrite(host string) (result filtering.Result, ok bool) {
	host = policyDomain(host)
	best := ""
	bestScore := 0
	for _, r := range p.Rewrites {
		name := policyDomain(r.Domain)
		score := 0
		if name == host {
			score = len(name) + 1000
		} else if strings.HasPrefix(name, "*.") && strings.HasSuffix(host, name[1:]) {
			score = len(name)
		}
		if score > bestScore {
			best = name
			bestScore = score
		}
	}
	if bestScore == 0 {
		return result, false
	}
	result.Reason = filtering.RewrittenRule
	result.DNSRewriteResult = &filtering.DNSRewriteResult{Response: filtering.DNSRewriteResultResponse{}}
	for _, r := range p.Rewrites {
		if policyDomain(r.Domain) != best {
			continue
		}
		result.Rules = append(result.Rules, &filtering.ResultRule{Text: fmt.Sprintf("client DNS rewrite: %s %s %s", r.Domain, r.Type, r.Answer)})
		switch r.Type {
		case "NXDOMAIN":
			result.DNSRewriteResult.RCode = dns.RcodeNameError
		case "CNAME":
			result.CanonName = policyDomain(r.Answer)
			result.DNSRewriteResult = nil
		case "A", "AAAA":
			ip, _ := netip.ParseAddr(r.Answer)
			var rt rules.RRType = dns.TypeA
			if r.Type == "AAAA" {
				rt = dns.TypeAAAA
			}
			result.DNSRewriteResult.Response[rt] = append(result.DNSRewriteResult.Response[rt], ip)
		}
	}
	return result, true
}

// Filter returns the explicit rewrite first, then client allow and block lists.
func (p *DNSPolicy) Filter(host string) (result filtering.Result, ok bool) {
	if result, ok = p.Rewrite(host); ok {
		return result, true
	}
	return p.FilterDomains(host)
}

// FilterDomains applies only explicit allow/block lists, not stored DNS rewrites.
func (p *DNSPolicy) FilterDomains(host string) (result filtering.Result, ok bool) {
	host = policyDomain(host)
	match := func(name string) bool {
		name = policyDomain(name)
		return name == host || (strings.HasPrefix(name, "*.") && strings.HasSuffix(host, name[1:]))
	}
	for _, name := range p.AllowedDomains {
		if match(name) {
			return filtering.Result{Reason: filtering.NotFilteredAllowList, Rules: []*filtering.ResultRule{{Text: "client allow: " + name}}}, true
		}
	}
	for _, name := range p.BlockedDomains {
		if match(name) {
			return filtering.Result{Reason: filtering.FilteredBlockList, IsFiltered: true, Rules: []*filtering.ResultRule{{Text: "client block: " + name}}}, true
		}
	}
	return result, false
}

// DNSPolicyUsage holds policy counters; periods are in UTC.
// Accepted quota usage is durable when a quota is enabled. Rejections are in-memory.
type DNSPolicyUsage struct {
	Accepted  uint64 `json:"accepted"`
	Rejected  uint64 `json:"rejected"`
	Today     uint64 `json:"today"`
	ThisMonth uint64 `json:"this_month"`
}

type dnsPolicyRuntime struct {
	persist func(policyRecord) error

	mu          sync.Mutex
	usage       DNSPolicyUsage
	day, month  string
	rate, burst uint32
	tokens      float64
	last        time.Time
}

func (r *dnsPolicyRuntime) roll(now time.Time) {
	day, month := now.UTC().Format("2006-01-02"), now.UTC().Format("2006-01")
	if day != r.day {
		r.day = day
		r.usage.Today = 0
	}
	if month != r.month {
		r.month = month
		r.usage.ThisMonth = 0
	}
}
func (r *dnsPolicyRuntime) allow(p *DNSPolicy, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.roll(now)
	expires, _ := time.Parse(time.RFC3339, p.Expires)
	if p.Disabled || (!expires.IsZero() && !now.Before(expires)) || (p.Daily > 0 && r.usage.Today >= p.Daily) || (p.Monthly > 0 && r.usage.ThisMonth >= p.Monthly) {
		r.usage.Rejected++
		return false
	}
	if p.Rate > 0 {
		burst := p.Burst
		if burst == 0 {
			burst = p.Rate
		}
		if r.last.IsZero() || r.rate != p.Rate || r.burst != burst {
			r.tokens = float64(burst)
			r.rate = p.Rate
			r.burst = burst
			r.last = now
		}
		elapsed := now.Sub(r.last).Seconds()
		if elapsed > 0 {
			r.tokens = min(float64(burst), r.tokens+elapsed*float64(p.Rate))
			r.last = now
		}
		if r.tokens < 1 {
			r.usage.Rejected++
			return false
		}
		r.tokens--
	} else {
		r.last = time.Time{}
	}
	r.usage.Accepted++
	r.usage.Today++
	r.usage.ThisMonth++
	if r.persist != nil && (p.Daily > 0 || p.Monthly > 0) {
		if err := r.persist(policyRecord{Usage: r.usage, Day: r.day, Month: r.month}); err != nil {
			r.usage.Accepted--
			r.usage.Today--
			r.usage.ThisMonth--
			r.usage.Rejected++
			return false
		}
	}
	return true
}

func (c *Persistent) DNSPolicyUsage() DNSPolicyUsage {
	if c.dnsPolicyRuntime == nil {
		return DNSPolicyUsage{}
	}
	r := c.dnsPolicyRuntime
	r.mu.Lock()
	defer r.mu.Unlock()
	r.roll(time.Now())
	return r.usage
}

// AdmitDNSPolicy looks up a registered ClientID, never falls back to IP, and
// debits the client's shared token bucket before any cache or upstream lookup.
func (s *Storage) AdmitDNSPolicy(id string, now time.Time) (policy *DNSPolicy, allowed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.index.findByClientID(ClientID(id))
	if !ok || c.DNSPolicy == nil {
		return nil, true
	}
	return c.DNSPolicy, c.dnsPolicyRuntime.allow(c.DNSPolicy, now)
}

// policyRecord stores UTC quota windows by stable client UID, not by IP or name.
type policyRecord struct {
	Usage DNSPolicyUsage
	Day   string
	Month string
}

var policyBucket = []byte("client-quota-v1")

func openPolicyDB(path string) (*bbolt.DB, error) {
	if path == "" {
		return nil, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	db, err := bbolt.Open(path, 0600, &bbolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, err
	}
	err = db.Update(func(tx *bbolt.Tx) error { _, e := tx.CreateBucketIfNotExists(policyBucket); return e })
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

func newDNSPolicyRuntime(db *bbolt.DB, uid UID) (*dnsPolicyRuntime, error) {
	r := &dnsPolicyRuntime{}
	if db == nil {
		return r, nil
	}
	key := uid[:]
	var record policyRecord
	err := db.View(func(tx *bbolt.Tx) error {
		data := tx.Bucket(policyBucket).Get(key)
		if data == nil {
			return nil
		}
		return json.Unmarshal(data, &record)
	})
	if err != nil {
		return nil, err
	}
	r.usage = record.Usage
	r.usage.Rejected = 0
	r.day = record.Day
	r.month = record.Month
	r.persist = func(record policyRecord) error {
		data, err := json.Marshal(record)
		if err != nil {
			return err
		}
		return db.Update(func(tx *bbolt.Tx) error { return tx.Bucket(policyBucket).Put(key, data) })
	}
	return r, nil
}
