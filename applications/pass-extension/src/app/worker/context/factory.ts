import { exposeApi } from '@proton/pass/lib/api/api';
import { createAuthStore, exposeAuthStore } from '@proton/pass/lib/auth/store';
import { clientBooted, clientStatusResolved } from '@proton/pass/lib/client';
import { exposePassCrypto } from '@proton/pass/lib/crypto';
import browser from '@proton/pass/lib/globals/browser';
import { createNativeMessagingService } from '@proton/pass/lib/native-messaging/native-messaging.extension';
import { createSafariNativeMessagingService } from '@proton/pass/lib/native-messaging/native-messaging.safari';
import { QA_SERVICE } from '@proton/pass/lib/qa/service';
import { registerStoreEffect } from '@proton/pass/store/connect/effect';
import { promptsReset } from '@proton/pass/store/notifications/prompts/actions';
import { selectLockSetupRequired } from '@proton/pass/store/selectors/settings';
import { AppStatus } from '@proton/pass/types/worker/state';
import type { ExtensionStorage } from '@proton/pass/types/worker/storage';
import { coalesce } from '@proton/pass/utils/fp/control';
import { waitUntil } from '@proton/pass/utils/fp/wait-until';
import { logger } from '@proton/pass/utils/logger';
import { createMemoryStore } from '@proton/pass/utils/store';
import noop from '@proton/utils/noop';

import { createBitwardenApi } from '../../../lib/bitwarden/api';
import type { BitwardenClient, KeyValueStore } from '../../../lib/bitwarden/client';
import { createBitwardenClient } from '../../../lib/bitwarden/client';
import { createBitwardenPassCrypto } from '../../../lib/bitwarden/crypto';
import { BITWARDEN_WASM, loadSdk } from '../../../lib/bitwarden/sdk';
import { backgroundMessage } from '../../../lib/message/send-message';
import { setPopupIcon } from '../../../lib/utils/popup';
import { EXTENSION_BUILD_VERSION } from '../../../lib/utils/version';
import { WorkerMessageType } from '../../../types/messages';
import WorkerMessageBroker from '../channel';
import { createActivationService } from '../services/activation';
import { createAliasService } from '../services/alias';
import { createAuthService } from '../services/auth/auth.service';
import { createAutoFillService } from '../services/autofill';
import { createAutoSaveService } from '../services/autosave';
import { createClipboardService } from '../services/clipboard';
import { createConnectivityService } from '../services/connectivity';
import { createRustWorkerProxyService } from '../services/core';
import { createFeatureFlagService } from '../services/feature-flags';
import { createFormTrackerService } from '../services/form.tracker';
import { createI18nService } from '../services/i18n';
import { createContentScriptService } from '../services/injection';
import { createInlineService } from '../services/inline';
import { createLoggerService } from '../services/logger';
import { createMonitorService } from '../services/monitor';
import { createOTPService } from '../services/otp';
import { createPasskeyService } from '../services/passkey';
import { createSettingsService } from '../services/settings';
import { createSpotlightService } from '../services/spotlight';
import { createStorageService } from '../services/storage';
import { createStoreService } from '../services/store';
import { createVaultsService } from '../services/vaults';
import { WorkerContext, withContext } from './inject';

const intoStore = (storage: Pick<ExtensionStorage<any>, 'getItem' | 'setItem' | 'removeItem'>): KeyValueStore => ({
    get: storage.getItem,
    set: async (key, value) => storage.setItem(key, value),
    remove: async (key) => storage.removeItem(key),
});

export const createWorkerContext = () => {
    const authStore = exposeAuthStore(createAuthStore(createMemoryStore()));
    const storage = createStorageService();
    const core = createRustWorkerProxyService();

    const client: BitwardenClient = createBitwardenClient({
        getSdk: () => loadSdk(async () => (await fetch(browser.runtime.getURL(BITWARDEN_WASM))).arrayBuffer()),
        local: intoStore(storage.local),
        session: intoStore(storage.session),
        target: BUILD_TARGET,
        onSessionInvalid: () => auth.onSessionInvalid(),
        onVaultChange: (...change) => api.onVaultChange(...change),
    });

    const api = createBitwardenApi(client);
    exposeApi(api);

    const auth = createAuthService(client, api, authStore);
    const store = createStoreService();
    const nativeMessaging =
        BUILD_TARGET === 'safari' ? createSafariNativeMessagingService() : createNativeMessagingService();

    if (ENV === 'development') QA_SERVICE?.init(storage.local);
    exposePassCrypto(createBitwardenPassCrypto());

    const onStateUpdate = coalesce(
        withContext((ctx) => {
            WorkerMessageBroker.ports.broadcast(
                backgroundMessage({
                    type: WorkerMessageType.WORKER_STATE_CHANGE,
                    payload: { state: ctx.getState() },
                })
            );
        })
    );

    const context = WorkerContext.set({
        status: AppStatus.IDLE,
        booted: false,
        unlockDeclined: false,
        authStore,
        service: {
            activation: createActivationService(),
            alias: createAliasService(client),
            auth,
            autofill: createAutoFillService(),
            autosave: createAutoSaveService(),
            /** Proton's analytics, error reporting and B2B audit logs: none of it applies */
            b2bEvents: null,
            clipboard: createClipboardService(),
            core,
            connectivity: createConnectivityService(),
            featureFlags: createFeatureFlagService(),
            formTracker: createFormTrackerService(),
            inline: createInlineService(),
            i18n: createI18nService(),
            injection: createContentScriptService(),
            logger: createLoggerService(storage.local),
            monitor: createMonitorService(core, store),
            nativeMessaging,
            otp: createOTPService(),
            passkey: createPasskeyService(client),
            sentry: null,
            settings: createSettingsService(),
            spotlight: createSpotlightService(storage.local),
            storage,
            store,
            telemetry: null,
            vaults: createVaultsService(),
        },

        async ensureReady() {
            await waitUntil(() => clientStatusResolved(context.getState().status), 50);
            return context;
        },

        getState: () => {
            /** Note: A user is not considered fully authorized if lock setup is required.
             * This allows blocking other extension components (e.g., injected dropdown)
             * when the user is in this state. */
            const lockSetup = selectLockSetupRequired(store.getState());

            return {
                authorized: authStore.hasSession() && clientBooted(context.status) && !lockSetup,
                booted: context.booted,
                localID: authStore.getLocalID(),
                lockSetup,
                status: context.status,
                UID: authStore.getUID(),
                unlockDeclined: context.unlockDeclined,
            };
        },

        setStatus(status: AppStatus) {
            if (context.status !== status) {
                logger.info(`[Worker::Context] Status update : ${context.status} -> ${status}`);
                context.status = status;
                context.unlockDeclined = false;
                setPopupIcon(status);
                onStateUpdate();
            }
        },

        setBooted(booted) {
            if (context.booted !== booted) {
                context.booted = booted;
                onStateUpdate();
            }
        },

        setUnlockDeclined(declined) {
            if (context.unlockDeclined !== declined) {
                context.unlockDeclined = declined;
                onStateUpdate();
            }
        },
    });

    context.service.spotlight.init().catch(noop);
    context.service.i18n.init().catch(noop);
    context.service.auth.listen();
    context.service.passkey.init().catch(noop);

    /* Watch for `lockSetup` state changes. Notify all extension
     * components on update in order for clients' states to sync. */
    registerStoreEffect(store, selectLockSetupRequired, () => onStateUpdate());

    if (ENV === 'development') {
        WorkerMessageBroker.registerMessage(WorkerMessageType.DEBUG, ({ payload }) => {
            switch (payload.debug) {
                case 'storage_full':
                    context.service.storage.getState().storageFull = true;
                    return true;
                case 'update_trigger':
                    void context.service.activation.onUpdateAvailable({ version: EXTENSION_BUILD_VERSION });
                    return true;
                case 'reset_prompt_dismissals':
                    store.dispatch(promptsReset());
                    return true;
            }

            return false;
        });
    }

    return context;
};
