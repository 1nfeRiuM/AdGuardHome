package dnsforward

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"
)

type retryProbe func(context.Context, *dns.Msg) (*dns.Msg, error)

func (f retryProbe) Exchange(c context.Context, q *dns.Msg) (*dns.Msg, error) { return f(c, q) }
func (retryProbe) Address() string                                            { return "probe" }
func (retryProbe) Close() error                                               { return nil }

func TestNXRetry(t *testing.T) {
	q := new(dns.Msg).SetQuestion("A.example.com.", dns.TypeA)
	q.SetEdns0(4096, true)
	q.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "0102030405060708"}}
	nx := new(dns.Msg).SetRcode(q, dns.RcodeNameError)
	calls := 0
	var probe retryProbe = func(ctx context.Context, m *dns.Msg) (*dns.Msg, error) {
		calls++
		_, ok := ctx.Deadline()
		require.True(t, ok)
		require.True(t, m.IsEdns0().Do())
		require.Empty(t, m.IsEdns0().Option)
		a := new(dns.Msg).SetReply(m)
		rr, err := dns.NewRR("a.example.com. 60 IN A 192.0.2.1")
		require.NoError(t, err)
		a.Answer = []dns.RR{rr}
		return a, nil
	}
	r := nxRetry{domains: []string{"example.com"}, resolvers: []upstream.Upstream{probe, probe}, slots: make(chan struct{}, 1), probes: rate.NewLimiter(nxRate, nxBurst)}
	for _, mutate := range []func(*dns.Msg, *dns.Msg){
		func(_, n *dns.Msg) { n.AuthenticatedData = true },
		func(_, n *dns.Msg) { n.Authoritative = true },
		func(_, n *dns.Msg) { n.Ns = []dns.RR{&dns.NSEC{}} },
		func(_, n *dns.Msg) {
			n.SetEdns0(1232, false)
			n.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_EDE{InfoCode: 6}}
		},
		func(_, n *dns.Msg) { n.Truncated = true },
		func(_, n *dns.Msg) { n.Rcode = dns.RcodeServerFailure },
		func(_, n *dns.Msg) { n.Rcode = dns.RcodeSuccess },
		func(_, n *dns.Msg) { n.Id++ },
		func(m, _ *dns.Msg) { m.CheckingDisabled = true },
		func(m, n *dns.Msg) { m.Question[0].Name = "notexample.com."; n.Question = m.Question },
		func(m, n *dns.Msg) { m.Question[0].Qtype = dns.TypeTXT; n.Question = m.Question },
	} {
		m, n := q.Copy(), nx.Copy()
		mutate(m, n)
		a, _ := r.Retry(t.Context(), m, n)
		require.Nil(t, a)
	}
	r.slots <- struct{}{}
	a, _ := r.Retry(t.Context(), q, nx)
	require.Nil(t, a)
	<-r.slots
	require.Zero(t, calls)
	a, _ = r.Retry(t.Context(), q, nx)
	require.NotNil(t, a)
	require.Equal(t, 1, calls)
	require.Len(t, q.IsEdns0().Option, 1)
	for _, bad := range []string{"b.example.com. 60 IN A 192.0.2.1", "a.example.com. 60 IN A 0.0.0.0", "a.example.com. 60 IN A 10.0.0.1", "a.example.com. 60 IN CNAME a.example.com.", "a.example.com. 60 IN CNAME b.example.com."} {
		rr, err := dns.NewRR(bad)
		require.NoError(t, err)
		a.Answer = []dns.RR{rr}
		require.False(t, r.positive(q.Question[0], a))
	}
}

// TestNXRetryBurst exercises both candidates under concurrent fast NXDOMAINs.
// A zero refill rate gives a deterministic token budget across all callers.
func TestNXRetryBurst(t *testing.T) {
	q := new(dns.Msg).SetQuestion("load.example.com.", dns.TypeA)
	n := new(dns.Msg).SetRcode(q, dns.RcodeNameError)
	var calls atomic.Int64
	var probe retryProbe = func(context.Context, *dns.Msg) (*dns.Msg, error) {
		calls.Add(1)
		return n, nil
	}
	r := nxRetry{domains: []string{"example.com"}, resolvers: []upstream.Upstream{probe, probe},
		slots: make(chan struct{}, nxParallel), probes: rate.NewLimiter(0, nxBurst)}
	done := make(chan bool, 500)
	for range cap(done) {
		go func() { a, _ := r.Retry(t.Context(), q, n); done <- a == nil }()
	}
	for range cap(done) {
		require.True(t, <-done)
	}
	require.EqualValues(t, nxBurst, calls.Load())
	require.Empty(t, r.slots)
	r.probes = rate.NewLimiter(0, 1)
	r.Retry(t.Context(), q, n)
	require.EqualValues(t, nxBurst+1, calls.Load())
	lim := rate.NewLimiter(nxRate, nxBurst)
	now := time.Now()
	require.True(t, lim.AllowN(now, nxBurst))
	require.False(t, lim.AllowN(now, 1))
	require.True(t, lim.AllowN(now.Add(time.Second), nxRate))
	require.False(t, lim.AllowN(now.Add(time.Second), 1))
}

func TestNXRetryParallel(t *testing.T) {
	q := new(dns.Msg).SetQuestion("busy.example.com.", dns.TypeA)
	n := new(dns.Msg).SetRcode(q, dns.RcodeNameError)
	started := make(chan struct{}, nxParallel)
	release := make(chan struct{})
	done := make(chan struct{}, nxParallel)
	var probe retryProbe = func(ctx context.Context, _ *dns.Msg) (*dns.Msg, error) {
		started <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
		}
		return n, nil
	}
	r := nxRetry{domains: []string{"example.com"}, resolvers: []upstream.Upstream{probe},
		slots: make(chan struct{}, nxParallel), probes: rate.NewLimiter(0, nxBurst)}
	for range nxParallel {
		go func() { r.Retry(t.Context(), q, n); done <- struct{}{} }()
	}
	for range nxParallel {
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("missing probe")
		}
	}
	require.Len(t, r.slots, nxParallel)
	for range 500 {
		a, _ := r.Retry(t.Context(), q, n)
		require.Nil(t, a)
	}
	require.Empty(t, started)
	close(release)
	for range nxParallel {
		<-done
	}
	require.Empty(t, r.slots)
	require.Equal(t, float64(nxBurst-nxParallel), r.probes.Tokens())
}
