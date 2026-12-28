import { LockMode } from '@proton/pass/lib/auth/lock/types';
import { createAuthStore } from '@proton/pass/lib/auth/store';
import { AppStatus } from '@proton/pass/types/worker/state';
import { obfuscate } from '@proton/pass/utils/obfuscate/xor';
import { createMemoryStore } from '@proton/pass/utils/store';
import { getEpoch } from '@proton/pass/utils/time/epoch';

import { WorkerContext } from '../../context/inject';
import { createAuthService } from './auth.service';

vi.mock('../../channel');

const PASSWORD = 'master';

/** Only what can weaken the protection of the vault is covered here. The
 * Bitwarden client itself is tested against a server: see `server.spec.ts` */
const setup = async ({ lock }: { lock?: object } = {}) => {
    let unlocked = false;
    const client = {
        load: async () => true,
        getAccount: () => ({ email: 'me@example.com', userId: 'user' }),
        isUnlocked: () => unlocked,
        /** Without a password: from the key in `storage.session`, here present */
        unlock: vi.fn(async (password?: string) => (unlocked = password === undefined || password === PASSWORD)),
        lock: vi.fn(async () => (unlocked = false)),
        verifyPassword: async (password: string) => password === PASSWORD,
    };
    const api = { clear: vi.fn() };
    const local = new Map<string, unknown>(lock ? [['bwLock', JSON.stringify(lock)]] : []);
    const ctx = {
        status: AppStatus.IDLE,
        getState: () => ({ status: ctx.status }),
        setStatus: (status: AppStatus) => (ctx.status = status),
        setBooted: vi.fn(),
        service: {
            autofill: { clear: vi.fn() },
            formTracker: { clear: vi.fn() },
            storage: {
                local: {
                    getItem: async (key: string) => local.get(key),
                    setItem: async (key: string, value: unknown) => local.set(key, value),
                    removeItem: async (key: string) => local.delete(key),
                },
                session: { getItems: async () => ({}), setItems: async () => {} },
            },
            store: { dispatch: vi.fn() },
        },
    } as any;
    WorkerContext.set(ctx);

    const authStore = createAuthStore(createMemoryStore());
    const auth = createAuthService(client as any, api as any, authStore);
    return { api, auth, authStore, client, ctx, isUnlocked: () => unlocked };
};

const dto = (password: string) => ({ mode: LockMode.PASSWORD, password: obfuscate(password), ttl: 60 }) as any;

describe('Auth service [Bitwarden]', () => {
    afterEach(() => WorkerContext.clear());

    test('locks with the master password by default, also when its key is still in memory', async () => {
        const { auth, ctx, client } = await setup();
        expect(await auth.init({ forceLock: true })).toBe(false);
        expect(ctx.status).toBe(AppStatus.PASSWORD_LOCKED);
        expect(client.unlock).not.toHaveBeenCalled();
    });

    test('rejects a wrong master password', async () => {
        const { auth, ctx, isUnlocked } = await setup();
        await auth.init({ forceLock: true });
        await expect(auth.unlock(dto('nope'))).rejects.toThrow('Wrong master password');
        expect(isUnlocked()).toBe(false);
        expect(ctx.status).toBe(AppStatus.PASSWORD_LOCKED);
    });

    test('locking erases the key and everything that was decrypted', async () => {
        const { api, auth, client, ctx } = await setup();
        await auth.unlock(dto(PASSWORD));
        expect(ctx.status).toBe(AppStatus.AUTHORIZED);
        await auth.lock(LockMode.PASSWORD, { soft: false });
        expect(client.lock).toHaveBeenCalled();
        expect(api.clear).toHaveBeenCalled();
        expect(ctx.service.autofill.clear).toHaveBeenCalled();
        expect(ctx.status).toBe(AppStatus.PASSWORD_LOCKED);
    });

    test('an expired lock is enforced on the next check', async () => {
        const { auth, authStore, isUnlocked } = await setup();
        await auth.unlock(dto(PASSWORD));
        authStore.setLockLastExtendTime(getEpoch() - 60 * 60);
        expect((await auth.checkLock()).locked).toBe(true);
        expect(isUnlocked()).toBe(false);
    });

    test('changing or removing the lock requires the master password', async () => {
        const { auth, authStore } = await setup();
        await auth.unlock(dto(PASSWORD));
        await expect(auth.deleteLock(dto('nope'))).rejects.toThrow('Wrong master password');
        await expect(auth.createLock(dto('nope'))).rejects.toThrow('Wrong master password');
        expect(authStore.getLockMode()).toBe(LockMode.PASSWORD);
        await auth.deleteLock(dto(PASSWORD));
        expect(authStore.getLockMode()).toBe(LockMode.NONE);
    });

    test('nothing secret reaches the store shared with the other extension pages', async () => {
        const { auth, authStore } = await setup();
        await auth.unlock(dto(PASSWORD));
        expect(JSON.stringify(authStore.getSession())).not.toContain(PASSWORD);
        expect(authStore.getAccessToken()).toBe('bitwarden');
        expect(authStore.getPassword()).toBe('bitwarden');
    });
});
