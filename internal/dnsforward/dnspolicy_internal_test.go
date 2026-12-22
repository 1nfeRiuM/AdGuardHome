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
