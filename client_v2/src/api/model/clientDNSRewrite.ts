import type { ClientDNSRewriteType } from './clientDNSRewriteType';

export interface ClientDNSRewrite {
    domain: string;
    type: ClientDNSRewriteType;
    answer: string;
}
