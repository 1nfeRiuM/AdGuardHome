import { type Accessor } from 'solid-js';
import { dnsConfigState, setDnsConfig } from 'panel/stores/dnsConfig';
import intl from 'panel/common/intl';
import { ConfigDialog } from 'panel/common/ui/ConfigDialog';
import { Textarea } from 'panel/common/controls/Textarea';
import { Checkbox } from 'panel/common/controls/Checkbox';
import { useField } from 'panel/hooks/useField';
import theme from 'panel/lib/theme';

type Props = {
    open: Accessor<boolean>;
    onClose: () => void;
    processing: boolean;
};

const lines = (value: string) =>
    value
        .split('\n')
        .map((line) => line.trim())
        .filter(Boolean);

export const NXRetryDialog = (props: Props) => {
    const config = () => dnsConfigState.nxdomain_retry;
    const empty = () => !config()?.domains.length && !config()?.upstreams.length;
    const enabled = useField<boolean>(() => props.open(), () => !!config()?.enabled);
    const domains = useField<string>(
        () => props.open(),
        () => (empty() ? 'x.com\ntwitter.com\ntwimg.com\nt.co' : config()?.domains.join('\n') || ''),
    );
    const servers = useField<string>(
        () => props.open(),
        () =>
            empty()
                ? 'https://unfiltered.adguard-dns.com/dns-query\nhttps://freedns.controld.com/p0'
                : config()?.upstreams.join('\n') || '',
    );

    return (
        <ConfigDialog
            open={props.open()}
            title={intl.getMessage('dns_retry_title')}
            description={intl.getMessage('dns_retry_note')}
            onClose={props.onClose}
            onSubmit={() => {
                setDnsConfig(
                    {
                        nxdomain_retry: {
                            enabled: enabled.value(),
                            domains: lines(domains.value()),
                            upstreams: lines(servers.value()),
                        },
                    },
                    { onSaved: props.onClose },
                );
            }}
            processing={props.processing}
        >
            <Checkbox
                id="retry_enabled"
                checked={enabled.value()}
                onChange={(e) => enabled.setValue(e.currentTarget.checked)}
            >
                {intl.getMessage('dns_retry_enable')}
            </Checkbox>
            <div class={theme.form.input}>
                <Textarea
                    id="retry_domains"
                    label={intl.getMessage('dns_retry_domains')}
                    value={domains.value()}
                    onChange={(e: Event) => domains.setValue((e.target as HTMLTextAreaElement).value)}
                    size="medium"
                    onCard
                />
            </div>
            <div class={theme.form.input}>
                <Textarea
                    id="retry_servers"
                    label={intl.getMessage('dns_retry_servers')}
                    value={servers.value()}
                    onChange={(e: Event) => servers.setValue((e.target as HTMLTextAreaElement).value)}
                    size="medium"
                    onCard
                />
            </div>
        </ConfigDialog>
    );
};
