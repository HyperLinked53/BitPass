import type { CipherView } from '@bitwarden/sdk-internal';
import { execFileSync } from 'child_process';
import { mkdtempSync, readFileSync, rmSync } from 'fs';
import { createRequire } from 'module';
import { tmpdir } from 'os';
import { join } from 'path';

import { decodeItemContent, encodeItemContent } from '@proton/pass/lib/items/item-proto.transformer';
import { decodeVaultContent, encodeVaultContent } from '@proton/pass/lib/vaults/vault-proto.transformer';

import type { BitwardenApi } from './api';
import { ItemFlag } from '@proton/pass/types/data/items';

import { ARCHIVE, MY_VAULT, createBitwardenApi } from './api';
import type { BitwardenClient, KeyValueStore } from './client';
import { STORAGE_KEYS, createBitwardenClient } from './client';
import type { BitwardenSdk } from './sdk';
import { loadSdk } from './sdk';
import { selfHostedServer } from './servers';

/** End-to-end against a throwaway server, and Bitwarden's own CLI:
 *
 *   docker run -d --rm -p 127.0.0.1:8087:80 -e DOMAIN=http://127.0.0.1:8087 \
 *       -e I_REALLY_WANT_VOLATILE_STORAGE=true vaultwarden/server
 *   BW_TEST_SERVER=http://127.0.0.1:8087 npx vitest run src/lib/bitwarden
 *
 * The CLI refuses plain HTTP: it needs `BW_CLI=/path/to/bw`, the same server behind a TLS
 * proxy (`BW_CLI_SERVER=https://localhost:8443`) and its certificate (`NODE_EXTRA_CA_CERTS`) */

const { BW_TEST_SERVER = '', BW_CLI = '', BW_CLI_SERVER = BW_TEST_SERVER } = process.env;
const require = createRequire(import.meta.url);
const getSdk = () => loadSdk(async () => readFileSync(require.resolve('@bitwarden/sdk-internal/bitwarden_wasm_internal_bg.wasm')));

const email = `Test-${Date.now()}@Example.com`;
const password = 'correct horse battery staple';

const memoryStore = () => {
    const data = new Map<string, string>();
    const store: KeyValueStore = {
        get: async (key) => data.get(key),
        set: async (key, value) => void data.set(key, value),
        remove: async (key) => void data.delete(key),
    };
    return { data, store };
};

const register = async ({ PureCrypto: P }: BitwardenSdk) => {
    const server = selfHostedServer(BW_TEST_SERVER);
    const encoder = new TextEncoder();
    const salt = email.toLowerCase();
    const kdf = { pBKDF2: { iterations: 600_000 } };
    const masterKey = P.derive_kdf_material(encoder.encode(password), encoder.encode(salt), kdf);
    const key = await crypto.subtle.importKey('raw', masterKey as BufferSource, 'PBKDF2', false, ['deriveBits']);
    const params = { name: 'PBKDF2', salt: encoder.encode(password), iterations: 1, hash: 'SHA-256' };
    const userKey = P.make_user_key_aes256_cbc_hmac();
    const privateKey = P.rsa_generate_keypair();

    const post = async (path: string, body: object) => {
        const headers = { 'Content-Type': 'application/json' };
        const response = await fetch(`${server.identity}${path}`, { method: 'POST', headers, body: JSON.stringify(body) });
        if (!response.ok) throw new Error(await response.text());
        return response.text();
    };

    const token = await post('/accounts/register/send-verification-email', { email: salt, name: 'T', receiveMarketingEmails: false });
    await post('/accounts/register/finish', {
        email: salt,
        emailVerificationToken: token.replaceAll('"', ''),
        masterPasswordHash: new Uint8Array(await crypto.subtle.deriveBits(params, key, 256)).toBase64(),
        masterPasswordHint: null,
        userSymmetricKey: P.encrypt_user_key_with_master_password(userKey, password, salt, kdf),
        userAsymmetricKeys: {
            publicKey: P.rsa_extract_public_key(privateKey).toBase64(),
            encryptedPrivateKey: P.wrap_decapsulation_key(privateKey, userKey),
        },
        kdf: 0,
        kdfIterations: 600_000,
    });
};

const createApp = (local = memoryStore(), session = memoryStore()) => {
    let api: BitwardenApi | undefined;
    const urls = new Set<string>();
    const onSessionInvalid = vi.fn();
    const client: BitwardenClient = createBitwardenClient({
        fetch: (url, init) => {
            urls.add(new URL(String(url)).origin);
            /** `referrerPolicy`, `cache`.. are browser-only */
            return fetch(url, init);
        },
        getSdk,
        local: local.store,
        session: session.store,
        onSessionInvalid,
        onVaultChange: (...args) => api?.onVaultChange(...args),
    });
    api = createBitwardenApi(client);
    const call = api as unknown as (options: object) => Promise<any>;
    return { api, call, client, local, session, urls, onSessionInvalid };
};

const intoContent = (item: any) => encodeItemContent(item).toBase64();
const fromContent = (item: any) => decodeItemContent(Uint8Array.fromBase64(item.Content) as any) as any;
const newLogin = (name: string) => ({
    metadata: { name, note: 'my note', itemUuid: '' },
    content: {
        content: {
            oneofKind: 'login',
            login: { itemEmail: 'me@example.com', itemUsername: '', password: 's3cret-pw', urls: ['https://example.com'], totpUri: '', passkeys: [], autofillUrls: [] },
        },
    },
    extraFields: [],
});

describe.skipIf(!BW_TEST_SERVER)('Bitwarden server', () => {
    const server = BW_TEST_SERVER ? selfHostedServer(BW_TEST_SERVER) : (undefined as any);
    let app: ReturnType<typeof createApp>;
    let itemId: string;
    let folder: string;

    const cli = (dir: string, ...args: string[]) =>
        execFileSync(BW_CLI, args, {
            encoding: 'utf8',
            env: { ...process.env, HOME: dir, BITWARDENCLI_APPDATA_DIR: dir, BW_PASSWORD: password, BW_NOINTERACTION: 'true' },
        }).trim();

    beforeAll(async () => {
        await register(await getSdk());
        app = createApp();
    });

    test('rejects a wrong password', async () => {
        await expect(app.client.login({ server, email, password: 'nope' })).rejects.toThrow(/username or password/i);
        expect(app.local.data.has(STORAGE_KEYS.account)).toBe(false);
        expect(app.session.data.size).toBe(0);
    });

    test('signs in', async () => {
        expect(await app.client.login({ server, email, password })).toEqual({ type: 'success' });
        const { Shares } = await app.call({ url: 'pass/v1/share' });
        expect(Shares.map((s: any) => s.ShareID)).toEqual([MY_VAULT]);
    });

    test('creates a folder and an item', async () => {
        const Content = encodeVaultContent({ name: 'Work', description: '', display: {} } as any).toBase64();
        const { Share } = await app.call({ method: 'post', url: 'pass/v1/vault', data: { Content } });
        folder = Share.ShareID;
        expect(folder).toMatch(/^f\./);
        expect(decodeVaultContent(Uint8Array.fromBase64(Share.Content) as any).name).toBe('Work');

        const { Item } = await app.call({ method: 'post', url: `pass/v1/share/${folder}/item`, data: { Content: intoContent(newLogin('Example')) } });
        itemId = Item.ItemID;
        expect(fromContent(Item).content.content.login).toMatchObject({ itemEmail: 'me@example.com', password: 's3cret-pw' });
    });

    test('edits, and refuses to overwrite a newer version', async () => {
        const url = `pass/v1/share/${folder}/item/${itemId}`;
        const { Item } = await app.call({ url });
        const next = fromContent(Item);
        next.content.content.login.password = 'n3w-pw';
        const data = { Content: intoContent(next), LastRevision: Item.Revision };
        const { Item: updated } = await app.call({ method: 'put', url, data });
        expect(fromContent(updated).content.content.login.password).toBe('n3w-pw');
        await expect(app.call({ method: 'put', url, data })).rejects.toThrow(/changed somewhere else/);

        const { Revisions } = await app.call({ url: `${url}/revision` });
        expect(Revisions.RevisionsData.map((r: any) => fromContent(r).content.content.login.password)).toEqual(['n3w-pw', 's3cret-pw']);
    });

    test('nothing readable is written to disk', async () => {
        const disk = JSON.stringify([...app.local.data]);
        const [key] = app.session.data.values();
        expect([...app.session.data.keys()]).toEqual([STORAGE_KEYS.key]);
        /** `eyJ` starts every access token */
        [password, key, 's3cret-pw', 'n3w-pw', 'me@example.com', 'my note', 'Work', 'https://example.com', 'eyJ'].forEach((secret) =>
            expect(disk).not.toContain(secret)
        );
    });

    test('unlocks from disk with the password or the in-memory key only', async () => {
        const restarted = createApp(app.local, app.session);
        expect(await restarted.client.unlock()).toBe(true);
        expect((await restarted.call({ url: `pass/v1/share/${folder}/item` })).Items.Total).toBe(1);

        const closed = createApp(app.local);
        expect(await closed.client.unlock()).toBe(false);
        expect(await closed.client.unlock('nope')).toBe(false);
        expect(() => closed.client.getVault()).toThrow(/locked/);
        await expect(closed.call({ url: 'pass/v1/share' })).rejects.toThrow(/locked/);
        expect(await closed.client.unlock(password)).toBe(true);
        expect(closed.urls.size).toBe(0);

        await closed.client.lock();
        expect(closed.session.data.size).toBe(0);
        expect(() => closed.client.getVault()).toThrow(/locked/);
    });

    test('gets changes made on another device', async () => {
        const url = `pass/v1/share/${folder}/event`;
        const { EventID } = await app.call({ url });
        const other = createApp();
        await other.client.login({ server, email, password });
        const [view] = (await other.client.decrypt([other.client.getCipher(itemId)])).views;
        await other.client.saveCipher({ ...view, name: 'Renamed' } as CipherView);
        await app.client.sync();

        const { Events } = await app.call({ url: `${url}/${EventID}` });
        expect(Events.UpdatedItems.map((i: any) => fromContent(i).metadata.name)).toEqual(['Renamed']);
        expect(Events.LatestEventID).not.toBe(EventID);
        expect((await app.call({ url: `${url}/${Events.LatestEventID}` })).Events.UpdatedItems).toEqual([]);
    });

    test('hides the secrets of re-prompt items until the password is verified', async () => {
        const [view] = (await app.client.decrypt([app.client.getCipher(itemId)])).views;
        await app.client.saveCipher({ ...view, reprompt: 1 } as CipherView);
        const url = `pass/v1/share/${folder}/item/${itemId}`;

        const { Item: masked } = await app.call({ url });
        expect(masked.Flags).toBe(ItemFlag.Reprompt | ItemFlag.Masked);
        expect(fromContent(masked).content.content.login.password).toBe('');
        const data = { Content: masked.Content, LastRevision: masked.Revision };
        await expect(app.call({ method: 'put', url, data })).rejects.toThrow(/master password/);

        expect(await app.api.reveal(itemId, 'nope')).toBeUndefined();
        expect(await app.api.reveal(itemId, password)).toBe(folder);
        const { Item } = await app.call({ url });
        expect(Item.Flags).toBe(ItemFlag.Reprompt);
        expect(fromContent(Item).content.content.login.password).toBe('n3w-pw');
        /** an edit started before the reveal has no secrets: it must still be refused */
        await expect(app.call({ method: 'put', url, data })).rejects.toThrow();
        await app.client.saveCipher({ ...view, reprompt: 0, revisionDate: app.client.getCipher(itemId).revisionDate } as CipherView);
    });

    test('pins, moves, trashes, restores and deletes', async () => {
        const url = `pass/v1/share/${folder}/item`;
        expect((await app.call({ method: 'post', url: `${url}/${itemId}/pin` })).Item.Pinned).toBe(true);

        const Items = [{ ItemID: itemId }];
        await app.call({ method: 'put', url: `${url}/share`, data: { ShareID: MY_VAULT, Items } });
        expect((await app.call({ url: `pass/v1/share/${MY_VAULT}/item` })).Items.Total).toBe(1);

        await expect(app.call({ method: 'delete', url: `pass/v1/share/${MY_VAULT}/item`, data: { Items } })).rejects.toThrow(/trash/);
        const trashed = await app.call({ method: 'post', url: `pass/v1/share/${MY_VAULT}/item/trash`, data: { Items } });
        expect(trashed.Items[0].State).toBe(2);
        const restored = await app.call({ method: 'post', url: `pass/v1/share/${MY_VAULT}/item/untrash`, data: { Items } });
        expect(restored.Items[0].State).toBe(1);

        await app.call({ method: 'post', url: `pass/v1/share/${MY_VAULT}/item`, data: { Content: intoContent(newLogin('Other')) } });
        await app.call({ method: 'delete', url: `pass/v1/vault/${folder}` });
        expect((await app.call({ url: 'pass/v1/share' })).Shares.map((s: any) => s.ShareID)).not.toContain(folder);
        expect((await app.call({ url: `pass/v1/share/${MY_VAULT}/item` })).Items.Total).toBe(2);
    });

    test('archives', async () => {
        const Items = [{ ItemID: itemId }];
        await app.call({ method: 'put', url: `pass/v1/share/${MY_VAULT}/item/share`, data: { ShareID: ARCHIVE, Items } });
        expect((await app.call({ url: `pass/v1/share/${ARCHIVE}/item` })).Items.Total).toBe(1);
        await app.call({ method: 'put', url: `pass/v1/share/${ARCHIVE}/item/share`, data: { ShareID: MY_VAULT, Items } });
        expect((await app.call({ url: `pass/v1/share/${MY_VAULT}/item` })).Items.Total).toBe(2);
    });

    test('unknown routes never reach the network', async () => {
        await expect(app.call({ url: 'pass/v1/breach' })).rejects.toThrow(/Not available/);
        expect([...app.urls]).toEqual([BW_TEST_SERVER]);
    });

    test.skipIf(!BW_CLI)("Bitwarden's own CLI reads our items, and we read its items", { timeout: 60_000 }, async () => {
        const dir = mkdtempSync(join(tmpdir(), 'bw-'));
        try {
            cli(dir, 'config', 'server', BW_CLI_SERVER);
            const key = cli(dir, 'login', email.toLowerCase(), '--passwordenv', 'BW_PASSWORD', '--raw');
            const items = JSON.parse(cli(dir, 'list', 'items', '--session', key));
            expect(items.find(({ id }: any) => id === itemId)).toMatchObject({
                name: 'Renamed',
                notes: 'my note',
                login: { username: 'me@example.com', password: 'n3w-pw' },
                passwordHistory: [{ password: 's3cret-pw' }],
            });

            const card = {
                type: 3,
                name: 'From the CLI',
                card: { cardholderName: 'Me', number: '4242424242424242', expMonth: '4', expYear: '2031', code: '123' },
                fields: [{ name: 'extra', value: 'hidden value', type: 1 }],
            };
            cli(dir, 'create', 'item', Buffer.from(JSON.stringify(card)).toString('base64'), '--session', key);
            await app.client.sync();
            const { Items } = await app.call({ url: `pass/v1/share/${MY_VAULT}/item` });
            const item = Items.RevisionsData.map(fromContent).find((i: any) => i.metadata.name === 'From the CLI');
            expect(item.content.content.creditCard).toMatchObject({ number: '4242424242424242', verificationNumber: '123', expirationDate: '2031-04' });
            expect(item.extraFields[0].fieldName).toBe('extra');
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    });

    test('signing out removes the account', async () => {
        await app.client.logout();
        expect([...app.local.data.keys()]).toEqual([STORAGE_KEYS.device]);
        expect(app.session.data.size).toBe(0);
    });
});
