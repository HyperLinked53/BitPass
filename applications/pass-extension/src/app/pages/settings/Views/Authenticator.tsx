import type { ChangeEvent, FC, FormEvent } from 'react';
import { useMemo, useRef, useState } from 'react';
import { useSelector } from 'react-redux';

import { Button } from '@proton/atoms/Button/Button';
import { InputField } from '@proton/atoms/InputField/InputField';
import PasswordInputTwo from '@proton/components/components/v2/input/PasswordInput';
import { Card } from '@proton/pass/components/Layout/Card/Card';
import { SettingsPanel } from '@proton/pass/components/Settings/SettingsPanel';
import { useAsyncRequestDispatch } from '@proton/pass/hooks/useDispatchAsyncRequest';
import { fileAttachmentBuilder } from '@proton/pass/lib/file-attachments/helpers';
import { hasOTP, isActive, isMasked } from '@proton/pass/lib/items/item.predicates';
import { itemEdit } from '@proton/pass/store/actions/creators/item';
import { selectVisibleLoginItems } from '@proton/pass/store/selectors/items';
import { selectWritableVaults } from '@proton/pass/store/selectors/shares';
import { truthy } from '@proton/pass/utils/fp/predicates';
import { deobfuscate, obfuscate } from '@proton/pass/utils/obfuscate/xor';

import type { AuthenticatorExport } from '../../../../lib/bitwarden/authenticator';
import {
    AuthenticatorError,
    decryptExport,
    isEncryptedExport,
    isSameSecret,
    parseExport,
    suggestLogin,
} from '../../../../lib/bitwarden/authenticator';

export const Authenticator: FC = () => {
    const dispatch = useAsyncRequestDispatch();
    const items = useSelector(selectVisibleLoginItems);
    const vaults = useSelector(selectWritableVaults);

    const password = useRef<HTMLInputElement>(null);
    const [encrypted, setEncrypted] = useState<string>();
    const [data, setData] = useState<AuthenticatorExport>();
    /** entry index → item ID */
    const [selected, setSelected] = useState<Record<number, string>>({});
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState<string>();

    const codes = useMemo(() => items.map(({ data }) => deobfuscate(data.content.totpUri)).filter(truthy), [items]);

    /** An existing code is never replaced: these logins cannot be selected */
    const logins = useMemo(() => {
        const writable = new Set(vaults.map(({ shareId }) => shareId));
        return items
            .filter((item) => isActive(item) && !isMasked(item) && !hasOTP(item) && writable.has(item.shareId))
            .map((item) => ({
                item,
                id: item.itemId,
                name: item.data.metadata.name,
                urls: item.data.content.autofillUrls.map(({ url }) => url),
                userIdentifiers: [item.data.content.itemUsername, item.data.content.itemEmail]
                    .map((value) => deobfuscate(value))
                    .filter(truthy),
            }))
            .sort((a, b) => a.name.localeCompare(b.name));
    }, [items, vaults]);

    const run = async (job: () => Promise<void>) => {
        setBusy(true);
        setError(undefined);
        await job().catch((err) =>
            setError(err instanceof AuthenticatorError ? err.message : 'Something went wrong. Please try again.')
        );
        setBusy(false);
    };

    const show = (file: string) => {
        const next = parseExport(file);
        const used = new Set<string>();
        const suggestions: Record<number, string> = {};

        next.entries.forEach((entry, idx) => {
            if (codes.some((code) => isSameSecret(code, entry.totpUri))) return;
            const id = suggestLogin(entry, logins)?.id;
            if (id && !used.has(id)) suggestions[idx] = id;
            if (id) used.add(id);
        });

        setEncrypted(undefined);
        setSelected(suggestions);
        setData(next);
    };

    const onFile = ({ target }: ChangeEvent<HTMLInputElement>) =>
        run(async () => {
            const content = await target.files?.[0]?.text();
            /** allows to select the same file again */
            target.value = '';
            if (content === undefined) return;
            setData(undefined);
            setEncrypted(undefined);
            if (isEncryptedExport(content)) setEncrypted(content);
            else show(content);
        });

    const onDecrypt = (evt: FormEvent) => {
        evt.preventDefault();
        void run(async () => show(await decryptExport(encrypted!, password.current?.value ?? '')));
    };

    const onSave = () =>
        run(async () => {
            let failed = 0;
            /** One at a time, as Bitwarden limits the rate of requests */
            for (const [idx, id] of Object.entries(selected)) {
                const item = logins.find((login) => login.id === id)?.item;
                if (!item) continue;

                const { content } = item.data;
                const res = await dispatch(itemEdit, {
                    ...item.data,
                    content: { ...content, totpUri: obfuscate(data!.entries[Number(idx)].totpUri) },
                    files: fileAttachmentBuilder(),
                    itemId: item.itemId,
                    lastRevision: item.revision,
                    shareId: item.shareId,
                });

                if (res.type === 'success') setSelected(({ [Number(idx)]: _, ...rest }) => rest);
                else failed++;
            }
            if (failed) throw new AuthenticatorError(`${failed} code(s) could not be saved. Please try again.`);
        });

    const taken = new Set(Object.values(selected));

    return (
        <>
            <SettingsPanel title="Import from Proton Authenticator">
                <p className="text-sm color-weak mt-0 mb-3">
                    Adds your codes to your logins, so they are filled in and shown here. Export
                    your codes from the settings of Proton Authenticator, with a password if it offers one. The file is read
                    on this device only. Delete it when you are done: anyone who can open it can generate your codes.
                </p>
                <p className="text-sm color-weak mt-0 mb-4">
                    Your codes will be stored, encrypted, in your Bitwarden vault next to your passwords. For your most
                    important accounts, you may prefer to keep the code in Proton Authenticator only. Always keep the code
                    of your Bitwarden account there: you need it to sign in here.
                </p>

                <label className="flex flex-column gap-2 mb-3">
                    <span className="text-semibold text-sm">Export file</span>
                    <input type="file" accept=".json,application/json" disabled={busy} onChange={onFile} />
                </label>

                {encrypted && (
                    <form className="flex flex-column gap-3 mb-3" data-protonpass-autosave-ignore onSubmit={onDecrypt}>
                        <InputField
                            as={PasswordInputTwo}
                            autoComplete="off"
                            autoFocus
                            dense
                            disabled={busy}
                            label="Password of the export file"
                            ref={password}
                            required
                        />
                        <Button pill shape="solid" color="norm" type="submit" loading={busy}>
                            Open
                        </Button>
                    </form>
                )}

                {error && (
                    <div role="alert">
                        <Card type="danger" className="text-sm">
                            {error}
                        </Card>
                    </div>
                )}
            </SettingsPanel>

            {data && (
                <SettingsPanel title={`${data.entries.length} codes found`}>
                    <p className="text-sm color-weak mt-0 mb-3">
                        Check each match. Logins which already have a code are not listed, and are never changed.
                    </p>
                    <ul className="unstyled m-0 mb-4 flex flex-column gap-3">
                        {data.entries.map((entry, idx) => (
                            <li key={idx} className="flex flex-column gap-1">
                                <label htmlFor={`code-${idx}`} className="text-ellipsis">
                                    <span className="text-semibold">{entry.service}</span>{' '}
                                    {entry.name !== entry.service && <span className="color-weak">{entry.account}</span>}
                                </label>
                                {codes.some((code) => isSameSecret(code, entry.totpUri)) ? (
                                    <span className="text-sm color-success">In your vault</span>
                                ) : (
                                    <select
                                        id={`code-${idx}`}
                                        className="field w-full p-2 rounded border bg-norm color-norm"
                                        disabled={busy}
                                        value={selected[idx] ?? ''}
                                        onChange={({ target }) =>
                                            setSelected(({ [idx]: _, ...rest }) =>
                                                target.value ? { ...rest, [idx]: target.value } : rest
                                            )
                                        }
                                    >
                                        <option value="">Do not import</option>
                                        {logins
                                            .filter(({ id }) => id === selected[idx] || !taken.has(id))
                                            .map(({ id, name, userIdentifiers }) => (
                                                <option key={id} value={id}>
                                                    {[name, userIdentifiers[0]].filter(truthy).join(' – ')}
                                                </option>
                                            ))}
                                    </select>
                                )}
                            </li>
                        ))}
                    </ul>
                    {data.skipped.length > 0 && (
                        <p className="text-sm color-weak mt-0 mb-3">
                            Not supported: {data.skipped.join(', ')}. Keep using Proton Authenticator for these.
                        </p>
                    )}
                    <Button pill shape="solid" color="norm" disabled={!taken.size} loading={busy} onClick={onSave}>
                        {taken.size ? `Add ${taken.size} code(s) to my logins` : 'Nothing selected'}
                    </Button>
                </SettingsPanel>
            )}
        </>
    );
};
