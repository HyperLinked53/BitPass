import { getErrorMessage } from '@proton/pass/utils/errors/get-error-message';

import type { AliasSettings } from '../../../lib/bitwarden/aliases';
import { generateAlias, getAliasLabel, parseAliasSettings } from '../../../lib/bitwarden/aliases';
import type { BitwardenClient } from '../../../lib/bitwarden/client';
import { WorkerMessageType } from '../../../types/messages';
import WorkerMessageBroker from '../channel';
import { onContextReady } from '../context/inject';

/** Username generator. The settings are encrypted with the vault key: nothing works while locked. */
export const createAliasService = (client: BitwardenClient) => {
    const getSettings = async (): Promise<AliasSettings | undefined> => {
        const settings = client.isUnlocked() ? await client.getSecret('generator') : undefined;
        return settings ? JSON.parse(settings) : undefined;
    };

    WorkerMessageBroker.registerMessage(
        WorkerMessageType.AUTOSUGGEST_ALIAS,
        onContextReady(async () => {
            const settings = await getSettings();
            return { generator: settings && getAliasLabel(settings) };
        })
    );

    WorkerMessageBroker.registerMessage(
        WorkerMessageType.BITWARDEN_ALIAS_GENERATE,
        onContextReady(async (_, { payload: { website } }) => {
            const settings = await getSettings();
            if (!settings) return { ok: false, error: null, setup: true };
            return generateAlias(settings, { randomWord: client.randomWord, website }).then(
                (value) => ({ ok: true as const, value }),
                (err) => ({ ok: false as const, error: getErrorMessage(err) })
            );
        })
    );

    WorkerMessageBroker.registerMessage(
        WorkerMessageType.BITWARDEN_ALIAS_SETTINGS,
        onContextReady(async (_, { payload: { settings: next } }) => {
            const prev = await getSettings();
            if (next) {
                /** The UI does not know the saved token: leaving it blank keeps it */
                const keep = next.type === 'service' && !next.token && prev?.type === 'service' && prev.service === next.service;
                const settings = parseAliasSettings(keep ? { ...next, token: prev.token } : next);
                await client.setSecret('generator', JSON.stringify(settings));
            }

            const current = await getSettings();
            return { settings: current?.type === 'service' ? { ...current, token: '', hasToken: true } : current };
        })
    );

    return {};
};

export type AliasService = ReturnType<typeof createAliasService>;
