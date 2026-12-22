# Local dnsproxy module

Based on github.com/AdguardTeam/dnsproxy v0.87.1 (Apache-2.0, see LICENSE).
Go module checksum from the parent go.sum:
`h1:pmdgloR+CbyhEwFjwZsSys/aq7QzGu6BeLUulwf5M80=`.
The copy contains library Go sources and module metadata. CLI and test cases
are omitted. The version-specific replace must be reviewed at every upgrade.

PerClient changes are confined to proxy/{config,dnscontext,nxretry,proxy,proxycache}.go
and upstream/{doh,upstream}.go. The hook runs once after normal resolver
selection and before DNS64, bogus address handling and caching. StrictDoH
prevents redirects and explicit retries on the two optional resolvers.
All policy and result validation live in internal/dnsforward in the parent.
