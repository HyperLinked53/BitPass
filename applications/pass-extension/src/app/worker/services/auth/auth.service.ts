import { type Lock, LockMode } from '@proton/pass/lib/auth/lock/types';
import type { AuthOptions, AuthService } from '@proton/pass/lib/auth/service';
import type { AuthStore } from '@proton/pass/lib/auth/store';
import { clientBooted, clientBusy, clientPasswordLocked, clientStale } from '@proton/pass/lib/client';
import { fileStorage } from '@proton/pass/lib/file-storage/fs';
import { lockSync, unlock } from '@proton/pass/store/actions/creators/auth';
import { bootIntent, cacheCancel, stateDestroy, stopEventPolling } from '@proton/pass/store/actions/creators/client';
import { itemsUpdated } from '@proton/pass/store/actions/creators/item';
import { notification } from '@proton/pass/store/notifications/in-app/actions';
import { parseItemRevision } from '@proton/pass/lib/items/item.parser';
import { AppStatus } from '@proton/pass/types/worker/state';
import { or } from '@proton/pass/utils/fp/predicates';
import { asyncLock } from '@proton/pass/utils/fp/promises';
import { logger } from '@proton/pass/utils/logger';
import type { XorObfuscation } from '@proton/pass/utils/obfuscate/xor';
import { deobfuscate } from '@proton/pass/utils/obfuscate/xor';
import { deserialize } from '@proton/pass/utils/object/serialize';
import { getEpoch } from '@proton/pass/utils/time/epoch';
import noop from '@proton/utils/noop';

import type { BitwardenApi } from '../../../../lib/bitwarden/api';
import type { BitwardenClient, BitwardenLogin } from '../../../../lib/bitwarden/client';
import { STORAGE_KEYS } from '../../../../lib/bitwarden/client';
import { getServer } from '../../../../lib/bitwarden/servers';
import type { MessageHandlerCallback } from '../../../../lib/message/message-broker';
import { backgroundMessage } from '../../../../lib/message/send-message';
import { isPagePort, isPopupPort } from '../../../../lib/utils/port';
import type { BitwardenCredentials } from '../../../../types/messages';
import { WorkerMessageType } from '../../../../types/messages';
import WorkerMessageBroker from '../../channel';
import { withContext } from '../../context/inject';
import type { AuthAlarms } from './auth.alarms';
import { createAuthAlarms } from './auth.alarms';
import { shouldForceLock } from './auth.utils';

/** The subset of Pass' `AuthService` that makes sense for a Bitwarden account:
 * sign-in, vault locking and master password verification. */
export type ExtensionAuthService = Pick<
    AuthService,
    | 'checkLock'
    | 'confirmPassword'
    | 'createLock'
    | 'deleteLock'
    | 'init'
    | 'lock'
    | 'logout'
    | 'persistSession'
    | 'syncPersistedSession'
    | 'unlock'
> & {
    alarms: AuthAlarms;
    config: { authStore: AuthStore; onLockUpdate: (lock: Lock) => Promise<void> };
    /** Starts extension specific listeners, once the `WorkerContext` has been set up */
    listen: () => void;
    /** The server ended the session */
    onSessionInvalid: () => void;
};

type LockSettings = { mode: LockMode; ttl?: number };

const DEFAULT_LOCK: LockSettings = { mode: LockMode.PASSWORD, ttl: 15 * 60 };

/** `authStore` is mirrored to the popup & settings page, and Pass only checks that
 * these are set: they must never hold anything secret. */
const PLACEHOLDER = 'bitwarden';

const readPassword = (password: XorObfuscation) => deobfuscate(password, { zeroize: true });
const wrongPassword = () => new Error('Wrong master password');

const intoLogin = ({ server, password, ...rest }: BitwardenCredentials): BitwardenLogin => ({
    ...rest,
    server: getServer(server),
    password: readPassword(deserialize<XorObfuscation>(password)),
});

export const createAuthService = (client: BitwardenClient, api: BitwardenApi, authStore: AuthStore): ExtensionAuthService => {
    const alarms = createAuthAlarms();

    const getLock = (): Lock => ({
        locked: authStore.getLocked() ?? false,
        mode: authStore.getLockMode(),
        ttl: authStore.getLockTTL(),
    });

    /** Sets up the (non-secret) session Pass expects */
    const hydrateSession = withContext<() => Promise<void>>(async (ctx) => {
        const { email, userId } = client.getAccount()!;
        const [settings, session] = await Promise.all([
            ctx.service.storage.local.getItem('bwLock'),
            ctx.service.storage.session.getItems(['lockLastExtendTime']),
        ]);
        const { mode, ttl }: LockSettings = settings ? JSON.parse(settings) : DEFAULT_LOCK;

        authStore.setSession({
            AccessToken: PLACEHOLDER,
            RefreshToken: PLACEHOLDER,
            UID: userId,
            UserID: userId,
            keyPassword: PLACEHOLDER,
            lockLastExtendTime: session.lockLastExtendTime,
        });
        authStore.setUserEmail(email);
        authStore.setLockMode(mode);
        authStore.setLockTTL(ttl);
    });

    const extendLock = withContext<() => Promise<void>>(async (ctx) => {
        const lockLastExtendTime = getEpoch();
        authStore.setLockLastExtendTime(lockLastExtendTime);
        await ctx.service.storage.session.setItems({ lockLastExtendTime });
    });

    const onLockUpdate = withContext<(lock: Lock) => Promise<void>>(async (ctx, lock) => {
        ctx.service.store.dispatch(lockSync(lock));
        await alarms.clearAutoLock();
        /** The alarm is only set once booted: see `onBoot` */
        if (lock.mode !== LockMode.NONE && lock.ttl && clientBooted(ctx.getState().status)) {
            await alarms.setAutoLock(lock.ttl);
        }
    });

    const setLock = withContext<(lock: LockSettings) => Promise<Lock>>(async (ctx, { mode, ttl }) => {
        await ctx.service.storage.local.setItem('bwLock', JSON.stringify({ mode, ttl }));
        authStore.setLockMode(mode);
        authStore.setLockTTL(ttl);
        await extendLock();
        await onLockUpdate(getLock());
        return getLock();
    });

    const boot = withContext<() => Promise<void>>(async (ctx) => {
        authStore.setLocked(false);
        await ctx.service.storage.local.removeItem('forceLock');
        await extendLock();
        ctx.setStatus(AppStatus.AUTHORIZED);
        ctx.service.store.dispatch(bootIntent({ offline: false }));
    });

    /** Clears everything that was decrypted */
    const clearState = withContext<(status: AppStatus) => void>((ctx, status) => {
        /** Status first: active clients may be reading the store */
        ctx.setStatus(status);
        ctx.setBooted(false);
        ctx.service.store.dispatch(cacheCancel());
        ctx.service.store.dispatch(stopEventPolling());
        ctx.service.store.dispatch(stateDestroy());
        ctx.service.autofill.clear();
        ctx.service.formTracker.clear();
        api.clear();
        void alarms.clearAutoLock();
    });

    const lock = withContext<() => Promise<Lock>>(async (ctx) => {
        if (client.getAccount()) {
            await client.lock();
            authStore.setLocked(true);
            clearState(AppStatus.PASSWORD_LOCKED);
            await ctx.service.storage.local.setItem('forceLock', true);
        }
        return getLock();
    });

    const verifyPassword = async (password: XorObfuscation) => {
        if (!(await client.verifyPassword(readPassword(password)))) throw wrongPassword();
    };

    const service: ExtensionAuthService = {
        alarms,
        config: { authStore, onLockUpdate },

        init: asyncLock(
            withContext<(options: AuthOptions) => Promise<boolean>>(async (ctx, { forceLock }) => {
                if (client.isUnlocked()) {
                    /** An ongoing sign-in */
                    if (!authStore.hasSession()) return false;
                    /** Signed in, but the boot sequence failed: try it again */
                    const { status } = ctx.getState();
                    if (!forceLock && !or(clientBooted, clientBusy)(status)) await boot();
                    else if (forceLock && authStore.getLockMode() !== LockMode.NONE) await lock();
                    return client.isUnlocked();
                }

                if (!(await client.load())) {
                    ctx.setStatus(AppStatus.UNAUTHORIZED);
                    return false;
                }

                if (clientPasswordLocked(ctx.getState().status)) return false;
                await hydrateSession();

                const locked = authStore.isLockExpired() || (forceLock && authStore.getLockMode() !== LockMode.NONE);
                if (!locked && (await client.unlock())) {
                    await boot();
                    return true;
                }

                await lock();
                return false;
            })
        ),

        lock,

        unlock: async (dto) => {
            if (dto.mode !== LockMode.PASSWORD) throw new Error('Unsupported lock');
            if (!(await client.load())) throw new Error('Signed out');
            /** Password confirmation, from the settings */
            if (client.isUnlocked() && authStore.hasSession()) return verifyPassword(dto.password);
            if (!(await client.unlock(readPassword(dto.password)))) throw wrongPassword();
            await hydrateSession();
            await boot();
        },

        logout: withContext(async (ctx) => {
            await client.logout();
            authStore.clear();
            clearState(AppStatus.UNAUTHORIZED);

            ctx.service.spotlight.reset();
            void ctx.service.logger.clear().catch(noop);
            void ctx.service.settings.clear();
            void ctx.service.storage.session.clear();
            /** The device id is kept, as Bitwarden's own client does: a new
             * one would trigger a "new device" verification at each sign-in */
            void ctx.service.storage.local.clear({ preserve: [STORAGE_KEYS.device] });
            void fileStorage.clearAll();
            return true;
        }),

        checkLock: async () => {
            if (authStore.isLockExpired()) return lock();
            if (authStore.getLockMode() !== LockMode.NONE && !authStore.getLocked()) {
                await extendLock();
                await onLockUpdate(getLock());
            }
            return getLock();
        },

        createLock: async (dto) => {
            if (dto.mode !== LockMode.PASSWORD) throw new Error('Unsupported lock');
            await verifyPassword(dto.password);
            await setLock({ mode: LockMode.PASSWORD, ttl: dto.ttl });
        },

        deleteLock: async (dto) => {
            if (dto.mode !== LockMode.PASSWORD) throw new Error('Unsupported lock');
            await verifyPassword(dto.password);
            await setLock({ mode: LockMode.NONE });
        },

        confirmPassword: (password) => client.verifyPassword(password),

        /** Persisted by the Bitwarden client, encrypted */
        persistSession: async () => {},
        syncPersistedSession: async () => {},

        onSessionInvalid: withContext((ctx) => {
            void service.logout({ soft: true }).then(() =>
                ctx.service.store.dispatch(
                    notification({
                        key: 'authservice',
                        type: 'error',
                        text: 'Your Bitwarden session has ended. Please sign in again.',
                        deduplicate: true,
                    })
                )
            );
        }),

        listen: withContext((ctx) => {
            const { registerMessage } = WorkerMessageBroker;

            registerMessage(WorkerMessageType.AUTH_INIT, async ({ options }) => {
                await service.init({ ...options, forceLock: await shouldForceLock() });
                return ctx.getState();
            });

            /** Only extends the lock when at least half of its TTL has elapsed */
            registerMessage(WorkerMessageType.AUTH_CHECK, async ({ payload: { immediate } }) => {
                try {
                    const ttl = authStore.getLockTTL() ?? 0;
                    const elapsed = getEpoch() - (authStore.getLockLastExtendTime() ?? 0);
                    const check = immediate || (clientBooted(ctx.status) && elapsed > ttl * 0.5);
                    const { locked } = check ? await service.checkLock() : getLock();
                    return { ok: true, locked };
                } catch {
                    return { ok: false };
                }
            });

            registerMessage(WorkerMessageType.AUTH_CONFIRM_PASSWORD, async ({ payload }) => ({
                ok: await client.verifyPassword(readPassword(deserialize<XorObfuscation>(payload.password))),
            }));

            registerMessage(WorkerMessageType.AUTH_UNLOCK, ({ payload }) =>
                ctx.service.store
                    .dispatchAsyncRequest(unlock, payload)
                    .then((res) => (res.type === 'success' ? { ok: true } : { ok: false, error: res.error }))
            );

            const handleLogin: MessageHandlerCallback<WorkerMessageType.BITWARDEN_LOGIN> = async ({ payload }) => {
                if (await client.load()) throw new Error('Already signed in');
                const result = await client.login(intoLogin(payload)).catch(async (err) => {
                    /** May have failed after the authentication, on the first sync */
                    await client.logout();
                    throw err;
                });
                if (result.type === 'success') {
                    await hydrateSession();
                    await setLock(DEFAULT_LOCK);
                    await boot();
                }
                return { result };
            };

            registerMessage(WorkerMessageType.BITWARDEN_LOGIN, handleLogin);

            registerMessage(WorkerMessageType.BITWARDEN_SEND_CODE, async ({ payload: { type, ...credentials } }) => {
                const login = intoLogin(credentials);
                await (type === 'device-otp' ? client.sendDeviceOtp(login) : client.sendTwoFactorEmail(login));
                return true;
            });

            /** Shows the secrets of an item with "master password re-prompt" */
            registerMessage(WorkerMessageType.BITWARDEN_REVEAL, async ({ payload: { itemId, password } }) => {
                const shareId = await api.reveal(itemId, readPassword(deserialize<XorObfuscation>(password)));
                if (!shareId) return { ok: false };
                const { Item } = await api({ url: `pass/v1/share/${shareId}/item/${itemId}`, method: 'get' });
                ctx.service.store.dispatch(itemsUpdated([await parseItemRevision(shareId, Item)]));
                return { ok: true };
            });

            authStore.subscribe?.(() => {
                WorkerMessageBroker.ports.broadcast(
                    backgroundMessage({ type: WorkerMessageType.AUTH_CHANGED, payload: authStore.getSession() }),
                    or(isPopupPort, isPagePort)
                );
            });

            /** May fire while the service worker is idle */
            alarms.autoLockAlarm.listen(async () => {
                logger.info('[AuthService] auto-lock');
                await ctx.service.storage.local.setItem('forceLock', true);
                if (clientStale(ctx.getState().status)) await service.init({ forceLock: true });
                else await lock();
            });
        }),
    };

    return service;
};
