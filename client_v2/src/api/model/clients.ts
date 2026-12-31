import type { ClientsArray } from './clientsArray';
import type { ClientsAutoArray } from './clientsAutoArray';

export interface Clients {
    clients?: ClientsArray;
    sni_proxy_supported?: boolean;
    auto_clients?: ClientsAutoArray;
    supported_tags?: string[];
}
