export interface ClientDNSPolicyUsage {
    /** @minimum 0 */
    readonly accepted: number;
    /** @minimum 0 */
    readonly rejected: number;
    /** @minimum 0 */
    readonly today: number;
    /** @minimum 0 */
    readonly this_month: number;
}
