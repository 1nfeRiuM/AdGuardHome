package configmgr

import (
	"github.com/stretchr/testify/require"
	"testing"
)

func TestNXRetryConfig(t *testing.T) {
	c := NXRetryConfig{}
	require.NoError(t, c.Validate())
	c.Enabled = true
	require.Error(t, c.Validate())
	c.Upstreams = []string{"https://unfiltered.adguard-dns.com/dns-query", "https://freedns.controld.com/p0"}
	for _, d := range []string{"com", "co.uk", "home.arpa", "lan", "localhost", "*.example.com", "foo.local", "10.0.0.1", "x.com."} {
		c.Domains = []string{d}
		require.Error(t, c.Validate(), d)
	}
	c.Domains = []string{"x.com", "twitter.com", "twimg.com", "t.co"}
	require.NoError(t, c.Validate())
	for _, s := range []string{"http://example.com/dns-query", "https://user@example.com/path", "https://example.com:99999/path", "https://example.com:0/path", "https://example.com/path?a=3", "[/foo/]#", "https://freedns.controld.com/p0"} {
		c.Upstreams[0] = s
		require.Error(t, c.Validate(), s)
	}
}
