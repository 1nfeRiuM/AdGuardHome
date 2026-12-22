/**
 * Optional complete replacement. Retry unsigned upstream NXDOMAIN only on selected public domains and their subdomains.
 */
export type DNSConfigNxdomainRetry = {
    enabled: boolean;
    /** @maxItems 64 */
    domains: string[];
    /** @maxItems 2 */
    upstreams: string[];
};
