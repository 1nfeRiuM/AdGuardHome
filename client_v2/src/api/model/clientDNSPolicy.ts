import type { ClientDNSRewrite } from './clientDNSRewrite';

/**
 * Policy applied only to requests identified by a configured encrypted DNS ClientID. Omit on update to keep existing policy.
 */
export interface ClientDNSPolicy {
    /**
     * @minimum 0
     * @maximum 100000
     */
    rate?: number;
    /**
     * @minimum 0
     * @maximum 100000
     */
    burst?: number;
    /**
     * @minimum 0
     * @maximum 1000000000000
     */
    daily?: number;
    /**
     * @minimum 0
     * @maximum 1000000000000
     */
    monthly?: number;
    disabled?: boolean;
    allowed_domains?: string[];
    blocked_domains?: string[];
    /** RFC3339 timestamp or empty for no expiration. */
    expires?: string;
    rewrites?: ClientDNSRewrite[];
    sni_proxy?: { enabled?: boolean; ipv4?: string; ipv6?: string };
}
