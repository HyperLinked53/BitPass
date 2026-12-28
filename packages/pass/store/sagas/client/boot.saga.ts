import type { Action } from 'redux';
import { call, put, race, select, take, takeLeading } from 'redux-saga/effects';
import { c } from 'ttag';

import { loadCryptoWorker } from '@proton/shared/lib/helpers/setupCryptoWorker';

import { api } from '../../../lib/api/api';
import { PassCrypto } from '../../../lib/crypto';
import { PassCryptoError, isPassCryptoError } from '../../../lib/crypto/utils/errors';
import { migrate } from '../../../lib/sync/migrate';
import { sync } from '../../../lib/sync/sync';
import { type SyncResult, SyncStrategy } from '../../../lib/sync/types';
import { PassFeature } from '../../../types/api/features';
import type { Maybe } from '../../../types/utils';
import { AppStatus } from '../../../types/worker/state';
import { logger } from '../../../utils/logger';
import { merge } from '../../../utils/object/merge';
import {
    bootFailure,
    bootIntent,
    bootSuccess,
    cacheConflict,
    cacheRequest,
    startEventPolling,
    stateDestroy,
    stopEventPolling,
} from '../../actions/creators/client';
import { draftsGarbageCollect } from '../../actions/creators/item';
import { passwordHistoryGarbageCollect } from '../../actions/creators/password';
import type { ProxiedSettings } from '../../reducers/settings';
import { selectProxiedSettings, selectSyncStrategy } from '../../selectors/settings';
import { selectFeatureFlag } from '../../selectors/user';
import type { RootSagaOptions } from '../../types';
import { type HydrationResult, hydrate } from './hydrate.saga';

function* bootWorker({ payload }: ReturnType<typeof bootIntent>, options: RootSagaOptions) {
    const { offline = false, reauth } = payload ?? {};

    try {
        const online = !offline;
        const authStore = options.getAuthStore();

        /** Gate on the crypto material rather than the `offlineEnabled` setting: the
         * setting is a projection of it, and reading it can fail into defaults that
         * read as "disabled" (`settings.resolve` never rejects).
         *
         * `hasOfflinePassword` and not `hasOfflineComponents`: booting offline must imply
         * holding the password-derived `offlineKD`. It proves the user knew the password
         * in this process, and the cache writer needs it to keep the `encryptedCacheKey`
         * that the next offline cold boot decrypts the cache with. Callers are expected to
         * route to the password lock instead — this is the invariant, not the UX. */
        if (offline && !authStore.hasOfflinePassword()) throw new Error('Unauthorized offline boot');

        options.setAppStatus(AppStatus.BOOTING);
        yield put(stopEventPolling());
        yield loadCryptoWorker();

        /* merge the existing cache to preserve any state that may have been
         * mutated before the boot sequence (session lock data). Hydration will
         * set the sync-strategy under the hood based on the current user state. */
        const { fromCache, version, state }: HydrationResult = yield hydrate(
            { online, merge: (existing, incoming) => merge(existing, incoming, { excludeEmpty: true }) },
            options
        );

        /** PassCrypto must be successfully hydrated during online boot. This validates
         * that crypto operations can be performed with the current session state. */
        if (online && !PassCrypto.ready) throw new PassCryptoError();

        /** By this time: hydration of an existing cache will have hydrated the sync strategy. */
        let syncResult: Maybe<SyncResult> = fromCache ? undefined : yield call(sync, state, options);

        if (fromCache && state && online) {
            /** If the feature flag has changed since this cache was created,
             * migrate the sync strategy before polling starts. On failure,
             * the old strategy remains and migration retries on next boot.
             * A V2→V1 rollback returns its V1 sync result to apply via `bootSuccess`. */
            const syncV2 = selectFeatureFlag(PassFeature.PassUserEventsV1)(state);
            const currStrategy = selectSyncStrategy(state);
            const nextStrategy = SyncStrategy[syncV2 ? 'USER_EVENTS' : 'LEGACY'];
            if (currStrategy !== nextStrategy) syncResult = yield call(migrate, nextStrategy, options);
        }

        /** Sync settings after successful hydration and synchronization.
         * This prevents offline mode from being enabled if the boot
         * sequence fails (eg: during first login) */
        const hydratedSettings = (yield select(selectProxiedSettings)) as ProxiedSettings;
        yield options.onSettingsUpdated?.(hydratedSettings);

        yield put(bootSuccess(syncResult));
        yield put(draftsGarbageCollect());
        yield put(passwordHistoryGarbageCollect());

        /** Bitwarden: the other requests made here by Pass (breaches, aliases, secure links,
         * in-app notifications, website rules..) are Proton services. They have no
         * equivalent and are never contacted. */
        if (online) yield put(startEventPolling());

        options.setAppStatus(online ? AppStatus.READY : AppStatus.OFFLINE);
        options.onBoot?.({ ok: true, fromCache, version, offline, reauth });
        yield call(options.onItemsUpdated, { report: true });
    } catch (error: unknown) {
        logger.warn('[Saga::Boot]', error);
        yield put(bootFailure(error));
        options.setAppStatus(AppStatus.ERROR);
        options.onBoot?.({ ok: false, clearCache: isPassCryptoError(error), offline });
    }
}

/** Cancel the booting task if we detect a state destruction or another tab
 * persisting a newer cache that staled this tab's hydration. The `bootWorker`
 * may have already dispatched `bootSuccess` before being cancelled, so we must
 * set the app status to `ERROR` to avoid stucking the app in a `BOOTING` state. */
export default function* watcher(options: RootSagaOptions) {
    yield takeLeading(bootIntent.match, function* (action) {
        /** Gate the API to session-resume routes for the duration of an
         * offline boot. Derived from the boot payload so a subsequent online
         * boot in the same lifecycle clears the gate. */
        api.setResumeLock(Boolean(action.payload?.offline));

        const { conflict, destroyed } = (yield race({
            booted: call(bootWorker, action, options),
            conflict: take(cacheConflict.match),
            destroyed: take(stateDestroy.match),
        })) as { conflict?: Action; destroyed?: Action };

        if (conflict || destroyed) {
            logger.warn(`[Saga::Boot] boot cancelled [conflict=${Boolean(conflict)}, destroyed=${Boolean(destroyed)}]`);
            yield put(bootFailure(new Error(c('Action').t`Please retry`)));
            options.setAppStatus(AppStatus.ERROR);
            options.onBoot?.({ ok: false, clearCache: false, offline: action.payload?.offline ?? false });
        } else yield put(cacheRequest({ throttle: true }));
    });

    yield takeLeading(bootFailure.match, function* () {
        api.setResumeLock(false);
    });
}
