// PerClient extension to dnsproxy v0.87.1.
package proxy

import (
	"context"
	"io"

	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/miekg/dns"
)

// NXRetry may replace a primary NXDOMAIN before the cache and DNS64 stages.
// Returning nil preserves the primary response. The input messages are read-only.
type NXRetry interface {
	io.Closer
	Eligible(req *dns.Msg) bool
	Retry(ctx context.Context, req, negative *dns.Msg) (*dns.Msg, upstream.Upstream)
}
