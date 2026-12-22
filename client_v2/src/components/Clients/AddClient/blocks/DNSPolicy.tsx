import { createResource, For, Index, Show } from 'solid-js';
import cn from 'clsx';
import intl from 'panel/common/intl';
import { Input } from 'panel/common/controls/Input';
import { Textarea } from 'panel/common/controls/Textarea';
import { Button } from 'panel/common/ui/Button';
import { SwitchGroup } from 'panel/common/ui/SettingsGroup';
import { clientFormState, updateClientFormField } from 'panel/stores/clientForm';
import type { ClientDNSPolicy } from 'panel/api/model/clientDNSPolicy';
import type { ClientDNSRewrite } from 'panel/api/model/clientDNSRewrite';
import { tlsStatus } from 'panel/api/generated';
import copy from 'copy-to-clipboard';
import theme from 'panel/lib/theme';
import s from './DNSPolicy.module.pcss';

export const DNSPolicy = () => {
    const [tls] = createResource(async () => {
        try {
            return await tlsStatus();
        } catch {
            return undefined;
        }
    });
    const t = (key: string) => intl.getMessage(`client_policy_${key}`);
    const policy = () => clientFormState.dns_policy ?? {};
    const patch = (change: Partial<ClientDNSPolicy>) =>
        updateClientFormField(
            { field: 'dns_policy', value: { ...policy(), ...change } },
            undefined,
            true,
        );
    const ids = () => clientFormState.ids.filter((id) => /^[a-z0-9-]{1,63}$/i.test(id));
    const generate = () => {
        const id = Array.from(crypto.getRandomValues(new Uint8Array(16)), (n) =>
            n.toString(16).padStart(2, '0'),
        ).join('');
        updateClientFormField({
            field: 'ids',
            value: [...clientFormState.ids.filter((x) => x.trim()), id],
        });
    };
    const updateRewrite = (index: number, change: Partial<ClientDNSRewrite>) =>
        patch({
            rewrites: (policy().rewrites ?? []).map((r, i) =>
                i === index ? { ...r, ...change } : r,
            ),
        });
    const numberField = (field: 'rate' | 'burst' | 'daily' | 'monthly', max: number) => (
        <div>
            {' '}
            <Input
                id={`dns-policy-${field}`}
                type="number"
                min="0"
                max={max}
                step="1"
                size="large"
                label={t(field)}
                value={String(policy()[field] ?? 0)}
                onInput={(e) => patch({ [field]: Number(e.currentTarget.value) })}
            />
        </div>
    );
    return (
        <>
            <h2 class={cn(theme.layout.subtitle, theme.title.h5, theme.title.h4_tablet)}>
                {t('title')}
            </h2>
            <div class={s.section}>
                <p>{t('description')}</p>
                <Show
                    when={ids().length > 0}
                    fallback={
                        <Button variant="secondary" size="small" onClick={generate}>
                            {t('generate')}
                        </Button>
                    }
                >
                    <div class={s.ids}>
                        <For each={ids()}>
                            {(id) => (
                                <div class={s.endpoint}>
                                    <code>
                                        {id}.{tls()?.server_name || `<${t('server')}>`}
                                    </code>
                                    <Show when={tls()?.server_name}>
                                        <Button
                                            variant="secondary"
                                            size="very-small"
                                            onClick={() => copy(`${id}.${tls()?.server_name}`)}
                                        >
                                            {intl.getMessage('copy')}
                                        </Button>
                                    </Show>
                                </div>
                            )}
                        </For>
                    </div>
                    <Show
                        when={clientFormState.dns_policy}
                        fallback={
                            <Button
                                variant="secondary"
                                size="small"
                                onClick={() => patch({ rate: 0, rewrites: [] })}
                            >
                                {t('configure')}
                            </Button>
                        }
                    >
                        <SwitchGroup
                            id="dns-policy-disabled"
                            title={t('disabled')}
                            checked={!!policy().disabled}
                            onChange={(e) =>
                                patch({ disabled: (e.target as HTMLInputElement).checked })
                            }
                        />
                        <div class={s.grid}>
                            {numberField('rate', 100000)}
                            {numberField('burst', 100000)}
                            {numberField('daily', 1000000000000)}
                            {numberField('monthly', 1000000000000)}
                        </div>
                        <p class={s.note}>{t('quota_note')}</p>
                        <Input
                            id="dns-policy-expires"
                            size="large"
                            label={t('expires')}
                            placeholder="2027-01-01T00:00:00Z"
                            value={policy().expires ?? ''}
                            onInput={(e) => patch({ expires: e.currentTarget.value })}
                        />
                        <Show when={clientFormState.dns_policy_usage}>
                            {(usage) => (
                                <div class={s.stats}>
                                    <span>
                                        {t('accepted')}: <b>{usage().accepted}</b>
                                    </span>
                                    <span>
                                        {t('rejected')}: <b>{usage().rejected}</b>
                                    </span>
                                    <span>
                                        {t('today')}: <b>{usage().today}</b>
                                    </span>
                                    <span>
                                        {t('month')}: <b>{usage().this_month}</b>
                                    </span>
                                </div>
                            )}
                        </Show>
                        <h3>{t('domains')}</h3>
                        <p>{t('domain_note')}</p>
                        <Textarea
                            id="dns-policy-allowed-domains"
                            rows={3}
                            label={t('allowed')}
                            value={(policy().allowed_domains ?? []).join('\n')}
                            onInput={(e) =>
                                patch({ allowed_domains: e.currentTarget.value.split('\n') })
                            }
                        />
                        <Textarea
                            id="dns-policy-blocked-domains"
                            rows={3}
                            label={t('blocked')}
                            value={(policy().blocked_domains ?? []).join('\n')}
                            onInput={(e) =>
                                patch({ blocked_domains: e.currentTarget.value.split('\n') })
                            }
                        />
                        <h3>{t('rewrites')}</h3>
                        <p>{t('rewrite_note')}</p>
                        <Index each={policy().rewrites ?? []}>
                            {(r, i) => (
                                <div class={s.rewrite}>
                                    <Input
                                        id={`policy-domain-${i}`}
                                        size="large"
                                        label={t('domain')}
                                        placeholder="*.example.org"
                                        value={r().domain}
                                        onInput={(e) =>
                                            updateRewrite(i, { domain: e.currentTarget.value })
                                        }
                                    />
                                    <label class={s.select}>
                                        {t('type')}
                                        <select
                                            value={r().type}
                                            onChange={(e) => {
                                                const type = e.currentTarget
                                                    .value as ClientDNSRewrite['type'];
                                                updateRewrite(i, {
                                                    type,
                                                    answer: type === 'NXDOMAIN' ? '' : r().answer,
                                                });
                                            }}
                                        >
                                            <For each={['A', 'AAAA', 'CNAME', 'NXDOMAIN']}>
                                                {(type) => <option value={type}>{type}</option>}
                                            </For>
                                        </select>
                                    </label>
                                    <Input
                                        id={`policy-answer-${i}`}
                                        size="large"
                                        label={t('answer')}
                                        disabled={r().type === 'NXDOMAIN'}
                                        value={r().answer}
                                        onInput={(e) =>
                                            updateRewrite(i, { answer: e.currentTarget.value })
                                        }
                                    />
                                    <Button
                                        variant="secondary-danger"
                                        size="small"
                                        onClick={() =>
                                            patch({
                                                rewrites: (policy().rewrites ?? []).filter(
                                                    (_, j) => i !== j,
                                                ),
                                            })
                                        }
                                    >
                                        {t('remove')}
                                    </Button>
                                </div>
                            )}
                        </Index>
                        <Button
                            variant="secondary"
                            size="small"
                            onClick={() =>
                                patch({
                                    rewrites: [
                                        ...(policy().rewrites ?? []),
                                        { domain: '', type: 'A', answer: '' },
                                    ],
                                })
                            }
                        >
                            {t('add')}
                        </Button>
                    </Show>
                </Show>
            </div>
        </>
    );
};
