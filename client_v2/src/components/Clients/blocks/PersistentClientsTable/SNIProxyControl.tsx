import { createSignal, Show } from 'solid-js';
import { Button } from 'panel/common/ui/Button';
import { Input } from 'panel/common/controls/Input';
import { ConfirmDialog } from 'panel/common/ui/ConfirmDialog';
import intl from 'panel/common/intl';
import { customFetch } from 'panel/api/customFetch';
import type { Client } from 'panel/initialState';
import { getClients } from 'panel/stores/dashboard';
import { addErrorToast } from 'panel/stores/toasts';

export const SNIProxyControl = (props: { client: Client }) => {
    const [busy, setBusy] = createSignal(false);
    const [editing, setEditing] = createSignal(false);
    const [enable, setEnable] = createSignal(false);
    const [ipv4, setIPv4] = createSignal('');
    const [ipv6, setIPv6] = createSignal('');
    const config = () => props.client.dns_policy?.sni_proxy;
    const t = (key: string) => intl.getMessage(`client_sni_proxy_${key}`);
    const save = async (enabled: boolean, updateAddress = false) => {
        if (busy() || !props.client.name) return;
        setBusy(true);
        try {
            await customFetch<void>('control/clients/sni_proxy', {
                method: 'POST',
                skipAuthRedirect: true,
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    name: props.client.name,
                    enabled,
                    ...(updateAddress ? { ipv4: ipv4().trim(), ipv6: ipv6().trim() } : {}),
                }),
            });
            setEditing(false);
            await getClients();
        } catch (error) {
            addErrorToast({ error });
            await getClients();
        } finally {
            setBusy(false);
        }
    };
    const open = (enabled: boolean) => {
        setEnable(enabled);
        setIPv4(config()?.ipv4 ?? '');
        setIPv6(config()?.ipv6 ?? '');
        setEditing(true);
    };
    const toggle = () => {
        if (config()?.enabled) void save(false);
        else if (config()?.ipv4 || config()?.ipv6) void save(true);
        else open(true);
    };
    return (
        <>
            <Button
                size="very-small"
                compact
                variant={config()?.enabled ? 'primary' : 'secondary'}
                data-table-action
                disabled={busy()}
                aria-pressed={!!config()?.enabled}
                onClick={toggle}
            >
                {t(config()?.enabled ? 'on' : 'off')}
            </Button>
            <Button
                size="very-small"
                compact
                variant="secondary"
                data-table-action
                disabled={busy()}
                onClick={() => open(!!config()?.enabled)}
            >
                {t('address')}
            </Button>
            <Show when={editing()}>
                <ConfirmDialog
                    title={t('title')}
                    text={
                        <>
                            <p>{t('note')}</p>
                            <Input
                                id="sni-proxy-ipv4"
                                size="large"
                                label="IPv4"
                                value={ipv4()}
                                onInput={(e) => setIPv4(e.currentTarget.value)}
                            />
                            <Input
                                id="sni-proxy-ipv6"
                                size="large"
                                label="IPv6"
                                value={ipv6()}
                                onInput={(e) => setIPv6(e.currentTarget.value)}
                            />
                        </>
                    }
                    buttonText={intl.getMessage('save')}
                    cancelText={intl.getMessage('cancel')}
                    submitDisabled={busy() || (!ipv4().trim() && !ipv6().trim())}
                    onConfirm={() => void save(enable(), true)}
                    onClose={() => {
                        if (!busy()) setEditing(false);
                    }}
                />
            </Show>
        </>
    );
};
