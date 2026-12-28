import type { FC, FormEvent } from 'react';
import { useEffect, useRef, useState } from 'react';

import { Button } from '@proton/atoms/Button/Button';
import { InputField } from '@proton/atoms/InputField/InputField';
import PasswordInputTwo from '@proton/components/components/v2/input/PasswordInput';
import { Card } from '@proton/pass/components/Layout/Card/Card';
import { SettingsPanel } from '@proton/pass/components/Settings/SettingsPanel';
import browser from '@proton/pass/lib/globals/browser';
import noop from '@proton/utils/noop';

import type { AliasServiceId, AliasSettings, AliasSettingsView } from '../../../../lib/bitwarden/aliases';
import { ALIAS_LABELS, ALIAS_SERVICES, getAliasLabel } from '../../../../lib/bitwarden/aliases';
import { onDuckDuckGoToken } from '../../../../lib/bitwarden/duckduckgo';
import { pageMessage, sendMessage } from '../../../../lib/message/send-message';
import { WorkerMessageType } from '../../../../types/messages';

type Method = AliasServiceId | keyof typeof ALIAS_LABELS;

const getMethod = (settings: AliasSettings): Method => (settings.type === 'service' ? settings.service : settings.type);
const isService = (method: Method): method is AliasServiceId => method in ALIAS_SERVICES;

const requestSettings = async (settings?: AliasSettings) => {
    const res = await sendMessage(pageMessage({ type: WorkerMessageType.BITWARDEN_ALIAS_SETTINGS, payload: { settings } }));
    if (res.type === 'error') throw new Error(res.error);
    return res.settings;
};

export const EmailAliases: FC = () => {
    const form = useRef<HTMLFormElement>(null);
    const [saved, setSaved] = useState<AliasSettingsView>();
    const [method, setMethod] = useState<Method>('duckduckgo');
    const [busy, setBusy] = useState(false);
    const [connecting, setConnecting] = useState(false);
    const [error, setError] = useState<string>();
    const [value, setValue] = useState<string>();

    const service = isService(method) ? ALIAS_SERVICES[method] : undefined;
    const current = saved && getMethod(saved) === method ? saved : undefined;

    const run = async (job: () => Promise<void>) => {
        setBusy(true);
        setError(undefined);
        setValue(undefined);
        await job().catch((err) => setError(err instanceof Error ? err.message : 'Something went wrong. Please try again.'));
        setBusy(false);
    };

    const show = (settings?: AliasSettingsView) => {
        setSaved(settings);
        if (settings) setMethod(getMethod(settings));
    };

    useEffect(() => void run(async () => show(await requestSettings())), []);

    useEffect(() => {
        if (!connecting) return;
        return onDuckDuckGoToken((token) => {
            setConnecting(false);
            void run(async () => show(await requestSettings({ type: 'service', service: 'duckduckgo', token })));
            /** Back to this page */
            browser.tabs
                .getCurrent()
                .then(({ id }) => browser.tabs.update(id, { active: true }))
                .catch(noop);
        });
    }, [connecting]);

    const onConnect = () => {
        setConnecting(true);
        void browser.tabs.create({ url: ALIAS_SERVICES.duckduckgo.url });
    };

    const onSubmit = (evt: FormEvent) => {
        evt.preventDefault();
        const data = new FormData(form.current!);
        const read = (name: string) => String(data.get(name) ?? '');
        const settings: AliasSettings = (() => {
            if (isService(method)) return { type: 'service', service: method, token: read('token'), domain: read('domain') };
            if (method === 'plus') return { type: 'plus', email: read('email') };
            if (method === 'catchall') return { type: 'catchall', domain: read('domain') };
            return { type: 'word' };
        })();

        setConnecting(false);
        void run(async () => show(await requestSettings(settings)));
    };

    const onGenerate = () =>
        run(async () => {
            const res = await sendMessage(pageMessage({ type: WorkerMessageType.BITWARDEN_ALIAS_GENERATE, payload: {} }));
            if (res.type === 'error') throw new Error(res.error);
            if (!res.ok) throw new Error(res.error ?? 'Save your settings first.');
            setValue(res.value);
        });

    const select = (next: Method) => {
        setConnecting(false);
        setError(undefined);
        setValue(undefined);
        setMethod(next);
    };

    const domain = current && 'domain' in current ? current.domain : undefined;

    return (
        <>
            <SettingsPanel title="Username generator">
                <p className="text-sm color-weak mt-0 mb-4">
                    Used by the button next to the email field when you create a login, and by "Hide my email" on sign-up pages.
                </p>

                {/* `key`: the inputs are uncontrolled, their values are for one method only */}
                <form
                    key={`${method}-${Boolean(current)}`}
                    ref={form}
                    className="flex flex-column gap-3"
                    data-protonpass-autosave-ignore
                    onSubmit={onSubmit}
                >
                    <label className="text-semibold text-sm" htmlFor="method">
                        Generate with
                    </label>
                    <select
                        id="method"
                        className="field w-full p-2 rounded border bg-norm color-norm"
                        disabled={busy}
                        value={method}
                        onChange={({ target }) => select(target.value as Method)}
                    >
                        <optgroup label="Email alias service">
                            {Object.entries(ALIAS_SERVICES).map(([id, { label }]) => (
                                <option key={id} value={id}>
                                    {label}
                                </option>
                            ))}
                        </optgroup>
                        <optgroup label="Other">
                            {Object.entries(ALIAS_LABELS).map(([id, label]) => (
                                <option key={id} value={id}>
                                    {label}
                                </option>
                            ))}
                        </optgroup>
                    </select>

                    {method === 'duckduckgo' && (
                        <>
                            <Button pill shape="solid" color="norm" disabled={busy} onClick={onConnect}>
                                {current ? 'Connect DuckDuckGo again' : 'Connect DuckDuckGo'}
                            </Button>
                            <p className="text-sm color-weak m-0" role="status">
                                {connecting
                                    ? 'Waiting… On the DuckDuckGo page, sign in if needed and click "Generate Private Duck Address". You will come back here automatically.'
                                    : 'Opens your DuckDuckGo Email Protection page. Click "Generate Private Duck Address" there: that is all.'}
                            </p>
                        </>
                    )}

                    {service && method !== 'duckduckgo' && (
                        <p className="text-sm color-weak m-0">
                            {service.help}{' '}
                            <a href={service.url} target="_blank" rel="noreferrer">
                                Open {service.label}
                            </a>
                        </p>
                    )}

                    {service && (
                        <InputField
                            as={PasswordInputTwo}
                            autoComplete="off"
                            dense
                            disabled={busy}
                            label={method === 'duckduckgo' ? 'Or paste your token' : 'API token'}
                            name="token"
                            placeholder={current ? 'Saved. Leave empty to keep it.' : undefined}
                            required={!current}
                        />
                    )}

                    {method === 'plus' && (
                        <InputField
                            dense
                            defaultValue={current?.type === 'plus' ? current.email : undefined}
                            disabled={busy}
                            label="Your email address"
                            assistiveText="you@example.com becomes you+k3x9m2pq@example.com. Your email provider must support it."
                            name="email"
                            required
                            type="email"
                        />
                    )}

                    {(method === 'catchall' || service?.domain) && (
                        <InputField
                            dense
                            defaultValue={domain ?? service?.domain}
                            disabled={busy}
                            label="Domain"
                            assistiveText={method === 'catchall' ? 'A domain of yours, which accepts mail for any address.' : undefined}
                            name="domain"
                            placeholder="example.com"
                            required
                        />
                    )}

                    <Button pill shape={method === 'duckduckgo' ? 'outline' : 'solid'} color="norm" type="submit" loading={busy}>
                        Save
                    </Button>
                </form>

                {error && (
                    <div role="alert" className="mt-3">
                        <Card type="danger" className="text-sm">
                            {error}
                        </Card>
                    </div>
                )}
            </SettingsPanel>

            {saved && (
                <SettingsPanel title={`Ready: ${getAliasLabel(saved)}`}>
                    {saved.type === 'service' && (
                        <p className="text-sm color-weak mt-0 mb-3">
                            Your token is encrypted with your vault, and removed when you sign out. Each new address is created in
                            your {getAliasLabel(saved)} account{saved.service !== 'duckduckgo' && ', with the name of the website'}.
                        </p>
                    )}
                    <Button pill shape="outline" disabled={busy} onClick={onGenerate}>
                        Generate one now
                    </Button>
                    {value && (
                        <output className="block mt-3 text-lg text-center text-break user-select" aria-live="polite">
                            {value}
                        </output>
                    )}
                </SettingsPanel>
            )}
        </>
    );
};
