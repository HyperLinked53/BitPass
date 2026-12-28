import { c } from 'ttag';

import browser from '@proton/pass/lib/globals/browser';
import { selectPasskeys } from '@proton/pass/store/selectors/autofill';
import { selectItem } from '@proton/pass/store/selectors/items';
import { selectOrgPasskeyDisabled } from '@proton/pass/store/selectors/organization';
import type { Maybe } from '@proton/pass/types/utils';
import type { TabId } from '@proton/pass/types/worker/runtime';
import { logger } from '@proton/pass/utils/logger';

import type { BitwardenClient } from '../../../lib/bitwarden/client';
import { credentialIdToBytes, passkeyToRust, readCounter, withBitwardenAaguid } from '../../../lib/bitwarden/passkey';
import { webauthnFetcher } from '../../../lib/utils/webauthn';
import { WorkerMessageType } from '../../../types/messages';
import WorkerMessageBroker from '../channel';
import { withContext } from '../context/inject';

class PasskeyRequestError extends Error {
    name = 'PasskeyRequestError';
    constructor(message: string) {
        super(`Invalid request: ${message}`);
    }
}

/** WebAuthn requires valid origins to have HTTPS scheme OR HTTP scheme with
 * localhost hostname only. Note: RP ID validation (domain suffix checks) is
 * handled by the rust library. This function only enforces origin requirements. */
export function assertValidPasskeyRequest(requestHostname: Maybe<string>, tabUrl: Maybe<URL>): asserts tabUrl is URL {
    if (!requestHostname) throw new PasskeyRequestError('no domain');
    if (!tabUrl) throw new PasskeyRequestError('unknown sender');

    const { hostname, protocol } = tabUrl;

    if (hostname !== requestHostname) throw new PasskeyRequestError('domain mistmatch');
    if (protocol !== 'https:' && !(hostname === 'localhost' && protocol === 'http:')) {
        throw new PasskeyRequestError('insecure protocol');
    }
}

const getTabURL = async (tabID?: TabId): Promise<Maybe<URL>> => {
    const tabUrl = tabID ? (await browser.tabs.get(tabID)).url : undefined;
    if (tabUrl) return new URL(tabUrl);
};

export const createPasskeyService = (client: BitwardenClient) => {
    const init = withContext(async (ctx) => {
        await ctx.service.core.register_webauthn_fetcher(webauthnFetcher);
        logger.info('[PasskeyService] Registered webauthn fetcher');
    });

    WorkerMessageBroker.registerMessage(
        WorkerMessageType.PASSKEY_QUERY,
        withContext(async (ctx, { payload }, { tab }) => {
            const tabUrl = await getTabURL(tab?.id);
            assertValidPasskeyRequest(payload.domain, tabUrl);

            const state = ctx.service.store.getState();
            if (selectOrgPasskeyDisabled(state)) return { passkeys: [] };

            return { passkeys: selectPasskeys(payload, tabUrl.href)(state) };
        })
    );

    WorkerMessageBroker.registerMessage(
        WorkerMessageType.PASSKEY_CREATE,
        withContext(async (ctx, { payload: { request, domain } }, { tab }) => {
            const tabUrl = await getTabURL(tab?.id);
            assertValidPasskeyRequest(domain, tabUrl);
            if (selectOrgPasskeyDisabled(ctx.service.store.getState())) return { intercept: false };

            logger.debug(`[PasskeyService] registration on ${tabUrl.origin}`);
            const response = await ctx.service.core.generate_passkey(tabUrl.origin, request, true);
            const attestation = response.credential.response;
            response.attestation_object = withBitwardenAaguid(response.attestation_object);
            attestation.attestation_object = withBitwardenAaguid(attestation.attestation_object);
            attestation.authenticator_data = withBitwardenAaguid(attestation.authenticator_data);

            return { intercept: true, response };
        })
    );

    WorkerMessageBroker.registerMessage(
        WorkerMessageType.PASSKEY_GET,
        withContext(async (ctx, { payload: { domain, passkey: selectedPasskey, request } }, { tab }) => {
            const tabUrl = await getTabURL(tab?.id);
            assertValidPasskeyRequest(domain, tabUrl);

            const state = ctx.service.store.getState();
            if (selectOrgPasskeyDisabled(state)) return { intercept: false };
            if (!selectedPasskey) throw new Error(c('Error').t`Missing passkey`);

            const { shareId, itemId, credentialId } = selectedPasskey;
            const item = selectItem<'login'>(shareId, itemId)(state);
            if (!item) throw new Error(c('Error').t`Unknown item`);

            const displayed = item.data.content.passkeys?.some((pk) => credentialId === pk.credentialId);
            if (!displayed) throw new Error(c('Error').t`Unknown passkey`);

            /** The private key is not in the store: it's only decrypted here, to sign */
            const { views } = await client.decrypt([client.getCipher(itemId)]);
            const passkey = views[0]?.login?.fido2Credentials?.find(
                (pk) => credentialIdToBytes(pk.credentialId).toBase64() === credentialId
            );
            if (!passkey) throw new Error(c('Error').t`Unknown passkey`);

            logger.debug(`[PasskeyService] authentication on ${tabUrl.origin}`);
            const content = await passkeyToRust(passkey);
            const response = await ctx.service.core.resolve_passkey_challenge(tabUrl.origin, content, request, true);

            /** Sites may refuse a counter that does not increase */
            if (Number(passkey.counter) > 0) {
                passkey.counter = String(readCounter(response.credential.response.authenticator_data));
                await client.saveCipher(views[0]);
            }

            return { intercept: true, response };
        })
    );

    return { init };
};

export type Passkeyservice = ReturnType<typeof createPasskeyService>;
