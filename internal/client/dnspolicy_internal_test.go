package client

import (
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v4"
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

func TestDNSPolicy_QuotaAndRate(t *testing.T) {
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	r := &dnsPolicyRuntime{}
	p := &DNSPolicy{Rate: 2, Burst: 2, Daily: 3, Monthly: 4}
	require.True(t, r.allow(p, now))
	require.True(t, r.allow(p, now))
	require.False(t, r.allow(p, now))
	require.False(t, r.allow(p, now.Add(499*time.Millisecond)))
	require.True(t, r.allow(p, now.Add(500*time.Millisecond)))
	require.False(t, r.allow(p, now.Add(time.Hour)))
	require.True(t, r.allow(p, now.Add(24*time.Hour)))
	require.False(t, r.allow(p, now.Add(48*time.Hour)))
	require.True(t, r.allow(p, now.AddDate(0, 1, 0)))
	p.Disabled = true
	require.False(t, r.allow(p, now.AddDate(0, 1, 0)))
	p.Disabled = false
	p.Expires = now.Format(time.RFC3339)
	require.False(t, r.allow(p, now.AddDate(0, 1, 0)))
}

func TestDNSPolicy_DurableQuota(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.db")
	uid := NewUID()
	now := time.Now()
	p := &DNSPolicy{Daily: 1}
	db, err := openPolicyDB(path)
	require.NoError(t, err)
	r, err := newDNSPolicyRuntime(db, uid)
	require.NoError(t, err)
	require.True(t, r.allow(p, now))
	require.NoError(t, db.Close())
	db, err = openPolicyDB(path)
	require.NoError(t, err)
	defer db.Close()
	r, err = newDNSPolicyRuntime(db, uid)
	require.NoError(t, err)
	require.False(t, r.allow(p, now))
	require.True(t, r.allow(p, now.AddDate(0, 0, 1)))
	other, err := newDNSPolicyRuntime(db, NewUID())
	require.NoError(t, err)
	require.True(t, other.allow(p, now))
}

func TestDNSPolicy_Rewrites(t *testing.T) {
	p := &DNSPolicy{Rewrites: []DNSPolicyRewrite{{Domain: "*.example.org", Type: "A", Answer: "192.0.2.1"}, {Domain: "api.example.org", Type: "A", Answer: "192.0.2.2"}, {Domain: "api.example.org", Type: "AAAA", Answer: "2001:db8::1"}, {Domain: "no.example.org", Type: "NXDOMAIN"}, {Domain: "alias.example.org", Type: "CNAME", Answer: "target.example.net"}}}
	require.NoError(t, p.Validate())
	r, ok := p.Rewrite("API.EXAMPLE.ORG.")
	require.True(t, ok)
	assert.Equal(t, netip.MustParseAddr("192.0.2.2"), r.DNSRewriteResult.Response[dns.TypeA][0])
	assert.Equal(t, netip.MustParseAddr("2001:db8::1"), r.DNSRewriteResult.Response[dns.TypeAAAA][0])
	r, ok = p.Rewrite("sub.example.org")
	require.True(t, ok)
	assert.Equal(t, netip.MustParseAddr("192.0.2.1"), r.DNSRewriteResult.Response[dns.TypeA][0])
	_, ok = p.Rewrite("example.org")
	require.False(t, ok)
	r, ok = p.Rewrite("no.example.org")
	require.True(t, ok)
	assert.Equal(t, dns.RcodeNameError, r.DNSRewriteResult.RCode)
	r, ok = p.Rewrite("alias.example.org")
	require.True(t, ok)
	assert.Equal(t, "target.example.net", r.CanonName)
	p.Rewrites = append(p.Rewrites, DNSPolicyRewrite{Domain: "API.example.org", Type: "CNAME", Answer: "elsewhere.example"})
	require.Error(t, p.Validate())
}

func TestSNIProxyConfig_YAMLRoundTrip(t *testing.T) {
	policy := &DNSPolicy{Rate: 25, Daily: 100, AllowedDomains: []string{"example.org"},
		Rewrites: []DNSPolicyRewrite{{Domain: "example.org", Type: "A", Answer: "192.0.2.1"}},
		SNIProxy: &SNIProxyConfig{Enabled: true, IPv4: "192.0.2.100"}}
	b, err := yaml.Marshal(policy)
	require.NoError(t, err)
	var restored DNSPolicy
	require.NoError(t, yaml.Unmarshal(b, &restored))
	require.NoError(t, restored.Validate())
	assert.Equal(t, policy.Rate, restored.Rate)
	assert.Equal(t, policy.Daily, restored.Daily)
	assert.Equal(t, policy.AllowedDomains, restored.AllowedDomains)
	assert.Equal(t, policy.Rewrites, restored.Rewrites)
	assert.Equal(t, policy.SNIProxy, restored.SNIProxy)
	restored.SNIProxy.Enabled = false
	b, err = yaml.Marshal(&restored)
	require.NoError(t, err)
	var off DNSPolicy
	require.NoError(t, yaml.Unmarshal(b, &off))
	assert.False(t, off.SNIProxy.Enabled)
	assert.Equal(t, "192.0.2.100", off.SNIProxy.IPv4)
	assert.Equal(t, policy.Rewrites, off.Rewrites)
	var old DNSPolicy
	require.NoError(t, yaml.Unmarshal([]byte("rate: 5\n"), &old))
	require.NoError(t, old.Validate())
	assert.Nil(t, old.SNIProxy)
}
