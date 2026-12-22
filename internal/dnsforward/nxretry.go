package dnsforward

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/configmgr"
	"github.com/AdguardTeam/dnsproxy/proxy"
	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/miekg/dns"
	"golang.org/x/time/rate"
)

const (
	nxAttempt  = 800 * time.Millisecond
	nxParallel = 8
	nxRate     = 8
	nxBurst    = 16
)

// nxRetry is immutable for the lifetime of a single public DNS proxy.
// Use sequential probes to avoid sending the name to both services on success.
type nxRetry struct {
	domains   []string
	routes    []*proxy.UpstreamConfig
	resolvers []upstream.Upstream
	slots     chan struct{}
	probes    *rate.Limiter
}

func (s *Server) setupNXRetry(c *proxy.Config) error {
	cfg := s.conf.NXRetry
	if err := cfg.Validate(); err != nil {
		return err
	}
	if !cfg.Enabled {
		return nil
	}
	r := &nxRetry{
		routes: []*proxy.UpstreamConfig{c.UpstreamConfig, c.Fallbacks},
		slots:  make(chan struct{}, nxParallel),
		probes: rate.NewLimiter(nxRate, nxBurst),
	}
	for _, d := range cfg.Domains {
		r.domains = append(r.domains, strings.ToLower(d))
	}
	for i, addr := range cfg.Upstreams {
		u, err := upstream.AddressToUpstream(addr, &upstream.Options{
			Logger: s.logger, Bootstrap: s.bootstrap, Timeout: nxAttempt, StrictDoH: true,
			RootCAs: s.tlsManager.RootCAs(), CipherSuites: s.conf.TLSCiphers, PreferIPv6: s.conf.BootstrapPreferIPv6,
		})
		if err != nil {
			_ = r.Close()
			return fmt.Errorf("invalid retry upstream %d", i+1)
		}
		r.resolvers = append(r.resolvers, u)
	}
	c.NXRetry = r
	return nil
}

func (r *nxRetry) Close() error {
	var err error
	for _, u := range r.resolvers {
		err = errors.Join(err, u.Close())
	}
	return err
}

// reserved covers scoped servers, wildcard rules and explicit [/*.zone/]#
// exceptions, even if the same resolver is also configured as a default.
func (r *nxRetry) reserved(host string) bool {
	for _, c := range r.routes {
		if c == nil {
			continue
		}
		for suffix := host; suffix != ""; {
			if c.SubdomainExclusions != nil && c.SubdomainExclusions.Has(suffix) {
				return true
			}
			if _, ok := c.DomainReservedUpstreams[suffix]; ok {
				return true
			}
			if _, ok := c.SpecifiedDomainUpstreams[suffix]; ok {
				return true
			}
			_, suffix, _ = strings.Cut(suffix, ".")
		}
	}
	return false
}

func (r *nxRetry) match(host string) bool {
	host = strings.ToLower(host)
	for _, d := range r.domains {
		if host == d+"." || strings.HasSuffix(host, "."+d+".") {
			return configmgr.PublicRetryName(strings.TrimSuffix(host, ".")) && !r.reserved(host)
		}
	}
	return false
}

func validReply(req, resp *dns.Msg) bool {
	if resp == nil || !resp.Response || resp.Truncated || resp.CheckingDisabled || resp.Opcode != dns.OpcodeQuery || resp.Id != req.Id || len(resp.Question) != 1 {
		return false
	}
	a, b := req.Question[0], resp.Question[0]
	return strings.EqualFold(a.Name, b.Name) && a.Qclass == b.Qclass && a.Qtype == b.Qtype
}

// Preserve authenticated denials, explicit policy/validation errors (EDE)
// and denial proofs even if the upstream did not set AD.
func protectedNegative(m *dns.Msg) bool {
	if (m.AuthenticatedData || m.Authoritative) && m.Rcode != dns.RcodeSuccess {
		return true
	}
	if opt := m.IsEdns0(); opt != nil {
		for _, o := range opt.Option {
			if _, ok := o.(*dns.EDNS0_EDE); ok {
				return true
			}
		}
	}
	for _, rr := range m.Ns {
		switch rr.(type) {
		case *dns.NSEC, *dns.NSEC3, *dns.RRSIG:
			return true
		}
	}
	return false
}

// positive follows only the answer's own CNAME chain. A bare alias for an
// address lookup, unrelated records, loops and NODATA are not recoveries.
func (r *nxRetry) positive(q dns.Question, m *dns.Msg) bool {
	if m.Rcode != dns.RcodeSuccess || len(m.Answer) > 128 {
		return false
	}
	host := strings.ToLower(q.Name)
	for depth := 0; depth <= 8; depth++ {
		next := ""
		found := false
		for _, rr := range m.Answer {
			h := rr.Header()
			if h.Class != dns.ClassINET || !strings.EqualFold(h.Name, host) {
				continue
			}
			if alias, ok := rr.(*dns.CNAME); ok {
				if next != "" {
					return false
				}
				next = strings.ToLower(alias.Target)
				if !configmgr.PublicRetryName(strings.TrimSuffix(next, ".")) || r.reserved(next) || next == host {
					return false
				}
			} else if h.Rrtype == q.Qtype {
				var ip net.IP
				switch v := rr.(type) {
				case *dns.A:
					ip = v.A
				case *dns.AAAA:
					ip = v.AAAA
				default:
					return false
				}
				if !ip.IsGlobalUnicast() || ip.IsPrivate() {
					return false
				}
				found = true
			}
		}
		if next == "" {
			return found
		}
		if found {
			return false
		}
		if q.Qtype == dns.TypeCNAME {
			return true
		}
		host = next
	}
	return false
}

// Eligible limits the AD request and the retry to the same routes and types.
func (r *nxRetry) Eligible(req *dns.Msg) bool {
	if len(req.Question) != 1 || req.Opcode != dns.OpcodeQuery || req.CheckingDisabled ||
		!req.RecursionDesired || req.IsTsig() != nil {
		return false
	}
	q := req.Question[0]
	return q.Qclass == dns.ClassINET &&
		(q.Qtype == dns.TypeA || q.Qtype == dns.TypeAAAA || q.Qtype == dns.TypeCNAME) && r.match(q.Name)
}

func (r *nxRetry) Retry(ctx context.Context, req, negative *dns.Msg) (*dns.Msg, upstream.Upstream) {
	if !r.Eligible(req) || !validReply(req, negative) || negative.Rcode != dns.RcodeNameError ||
		len(negative.Answer) != 0 || protectedNegative(negative) {
		return nil, nil
	}
	q := req.Question[0]
	select {
	case r.slots <- struct{}{}:
		defer func() { <-r.slots }()
	default:
		return nil, nil
	}

	// Rebuild a minimal recursive query. Preserve DNSSEC DO/AD, never forward
	// ECS, cookies, client identifiers or other additional records.
	clean := new(dns.Msg).SetQuestion(q.Name, q.Qtype)
	clean.Id = req.Id
	clean.AuthenticatedData = req.AuthenticatedData
	if opt := req.IsEdns0(); opt != nil {
		clean.SetEdns0(1232, opt.Do())
	}
	budget, stop := context.WithTimeout(ctx, 2*nxAttempt)
	defer stop()
	for _, u := range r.resolvers {
		// Charge every DoH attempt, including the second candidate, failures
		// and timeouts. Never wait for a token or queue a rejected probe.
		if budget.Err() != nil || !r.probes.Allow() {
			break
		}
		attempt, cancel := context.WithTimeout(budget, nxAttempt)
		resp, err := u.Exchange(attempt, clean)
		expired := attempt.Err() != nil
		cancel()
		if expired || err != nil || !validReply(clean, resp) {
			continue
		}
		if protectedNegative(resp) {
			break
		}
		if r.positive(q, resp) {
			return resp, u
		}
	}
	return nil, nil
}
