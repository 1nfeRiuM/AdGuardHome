package dnsforward

import (
	"github.com/AdguardTeam/AdGuardHome/internal/client"
	"github.com/AdguardTeam/AdGuardHome/internal/filtering"
	"github.com/AdguardTeam/dnsproxy/proxy"
	"github.com/AdguardTeam/golibs/testutil"
	"github.com/AdguardTeam/golibs/timeutil"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"net"
	"path/filepath"
	"testing"
)

// Two actual TLS clients from the same IP get isolated rewrites and quotas.
func TestServer_DNSPolicyDoT(t *testing.T) {
	ctx := testutil.ContextWithTimeout(t, testTimeout)
	s, _ := createTestTLS(t, &TLSConfig{TLSListenAddrs: []*net.TCPAddr{{}}, ServerName: tlsServerName})
	mk := func(id, answer string, daily uint64) *client.Persistent {
		c := &client.Persistent{Name: id, UID: client.NewUID(), SafeSearchConf: &filtering.SafeSearchConfig{}, BlockedServices: emptyFilteringBlockedServices(), DNSPolicy: &client.DNSPolicy{Daily: daily, Rewrites: []client.DNSPolicyRewrite{{Domain: "example.org", Type: "A", Answer: answer}}}}
		require.NoError(t, c.SetIDs([]string{id}))
		return c
	}
	storage, err := client.NewStorage(ctx, &client.StorageConfig{BaseLogger: testLogger, Logger: testLogger, Clock: timeutil.SystemClock{}, DHCP: client.EmptyDHCP{}, InitialClients: []*client.Persistent{mk("alpha", "192.0.2.1", 2), mk("beta", "192.0.2.2", 0)}, DNSPolicyDBPath: filepath.Join(t.TempDir(), "policy.db")})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, storage.Shutdown(ctx)) })
	s.conf.ClientsContainer = storage
	s.conf.UpstreamDNS = []string{newTestUpstream(t, newTestDNSAnswer(testFQDN, net.IP{1, 2, 3, 4}))}
	s.conf.AllowedClients = []string{"alpha", "beta"}
	require.NoError(t, s.Prepare(ctx, &s.conf))
	startDeferStop(t, s)
	addr := s.dnsProxy.Addr(proxy.ProtoTLS).String()
	ask := func(id string, rr uint16) *dns.Msg {
		req := new(dns.Msg)
		req.SetQuestion("example.org.", rr)
		res, _, e := newTestTCPClient(id+"."+tlsServerName).Exchange(req, addr)
		require.NoError(t, e)
		return res
	}
	a := ask("alpha", dns.TypeA)
	require.Len(t, a.Answer, 1)
	assert.Equal(t, "192.0.2.1", a.Answer[0].(*dns.A).A.String())
	b := ask("beta", dns.TypeA)
	require.Len(t, b.Answer, 1)
	assert.Equal(t, "192.0.2.2", b.Answer[0].(*dns.A).A.String())
	a = ask("alpha", dns.TypeAAAA)
	assert.Equal(t, dns.RcodeSuccess, a.Rcode)
	assert.Empty(t, a.Answer)
	assert.Equal(t, dns.RcodeRefused, ask("alpha", dns.TypeA).Rcode)
	assert.Equal(t, dns.RcodeSuccess, ask("beta", dns.TypeA).Rcode)
	assert.Equal(t, dns.RcodeRefused, ask("unknown", dns.TypeA).Rcode)
}

// TestServer_SNIProxyDoT verifies real TLS requests, per-client isolation,
// a low TTL, and restoration of saved rewrites without resetting counters.
func TestServer_SNIProxyDoT(t *testing.T) {
	ctx := testutil.ContextWithTimeout(t, testTimeout)
	s, _ := createTestTLS(t, &TLSConfig{TLSListenAddrs: []*net.TCPAddr{{}}, ServerName: tlsServerName})
	mk := func(id, answer string) *client.Persistent {
		c := &client.Persistent{Name: id, UID: client.NewUID(), SafeSearchConf: &filtering.SafeSearchConfig{},
			BlockedServices: emptyFilteringBlockedServices(),
			DNSPolicy: &client.DNSPolicy{Daily: 30, BlockedDomains: []string{"blocked.example.org"},
				Rewrites: []client.DNSPolicyRewrite{{Domain: "example.org", Type: "A", Answer: answer},
					{Domain: "device.local", Type: "A", Answer: "192.0.2.3"},
					{Domain: tlsServerName, Type: "A", Answer: "192.0.2.4"}}}}
		require.NoError(t, c.SetIDs([]string{id}))
		return c
	}
	storage, err := client.NewStorage(ctx, &client.StorageConfig{BaseLogger: testLogger, Logger: testLogger, Clock: timeutil.SystemClock{}, DHCP: client.EmptyDHCP{}, InitialClients: []*client.Persistent{mk("alpha", "192.0.2.1"), mk("beta", "192.0.2.2")}, DNSPolicyDBPath: filepath.Join(t.TempDir(), "policy.db")})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, storage.Shutdown(ctx)) })
	s.conf.ClientsContainer = storage
	s.conf.UpstreamDNS = []string{newTestUpstream(t, newTestDNSAnswer(testFQDN, net.IP{1, 2, 3, 4}))}
	s.conf.AllowedClients = []string{"alpha", "beta"}
	require.NoError(t, s.Prepare(ctx, &s.conf))
	startDeferStop(t, s)
	addr := s.dnsProxy.Addr(proxy.ProtoTLS).String()
	ask := func(id, host string, typ uint16) *dns.Msg {
		t.Helper()
		q := new(dns.Msg)
		q.SetQuestion(dns.Fqdn(host), typ)
		res, _, e := newTestTCPClient(id+"."+tlsServerName).Exchange(q, addr)
		require.NoError(t, e)
		return res
	}
	expectA := func(id, host, ip string, ttl uint32) {
		t.Helper()
		r := ask(id, host, dns.TypeA)
		require.Len(t, r.Answer, 1)
		a := r.Answer[0].(*dns.A)
		assert.Equal(t, ip, a.A.String())
		if ttl != 0 {
			assert.Equal(t, ttl, a.Hdr.Ttl)
		}
		assert.False(t, r.AuthenticatedData)
	}
	expectA("alpha", "example.org", "192.0.2.1", 0)
	ip := "192.0.2.100"
	require.NoError(t, storage.SetSNIProxy("alpha", true, &ip, nil))
	expectA("alpha", "example.org", ip, 10)
	expectA("alpha", "other.example.org", ip, 10)
	expectA("beta", "example.org", "192.0.2.2", 0)
	expectA("alpha", "device.local", "192.0.2.3", 0)
	expectA("alpha", tlsServerName, "192.0.2.4", 0)
	for _, typ := range []uint16{dns.TypeAAAA, dns.TypeHTTPS, dns.TypeSVCB} {
		r := ask("alpha", "example.org", typ)
		assert.Equal(t, dns.RcodeSuccess, r.Rcode)
		assert.Empty(t, r.Answer)
	}
	blocked := ask("alpha", "blocked.example.org", dns.TypeA)
	for _, a := range blocked.Answer {
		if a, ok := a.(*dns.A); ok {
			assert.NotEqual(t, ip, a.A.String())
		}
	}
	assert.Equal(t, dns.RcodeRefused, ask("unknown", "example.org", dns.TypeA).Rcode)
	v6 := "2001:db8::100"
	require.NoError(t, storage.SetSNIProxy("alpha", true, nil, &v6))
	v6reply := ask("alpha", "example.org", dns.TypeAAAA)
	require.Len(t, v6reply.Answer, 1)
	assert.Equal(t, v6, v6reply.Answer[0].(*dns.AAAA).AAAA.String())
	require.NoError(t, storage.SetSNIProxy("alpha", false, nil, nil))
	expectA("alpha", "example.org", "192.0.2.1", 0)
	require.NoError(t, storage.SetSNIProxy("alpha", true, nil, nil))
	expectA("alpha", "example.org", ip, 10)
	storage.RangeByName(func(c *client.Persistent) bool {
		if c.Name == "alpha" {
			assert.Equal(t, uint64(12), c.DNSPolicyUsage().Today)
			assert.Equal(t, uint64(30), c.DNSPolicy.Daily)
			assert.Len(t, c.DNSPolicy.Rewrites, 3)
		}
		return true
	})
}
