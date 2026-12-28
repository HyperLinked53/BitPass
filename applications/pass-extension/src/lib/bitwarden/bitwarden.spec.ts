import * as rust from '@protontech/pass-rust-core/worker/proton_pass_web_bg.js';
import { readFileSync } from 'fs';
import { createRequire } from 'module';

import { decodeItemContent, encodeItemContent } from '@proton/pass/lib/items/item-proto.transformer';
import type { SafeProtobufItem } from '@proton/pass/types/protobuf';
import { AutofillMode } from '@proton/pass/types/protobuf';

import { createBitwardenClient, parseKdf } from './client';
import { applyPassItem, cipherToPass, maskCipher, passToCipher } from './mapper';
import { passkeyFromPass, passkeyToPass, passkeyToRust, readCounter, withBitwardenAaguid } from './passkey';
import { loadSdk } from './sdk';
import { getServer, selfHostedServer } from './servers';

const require = createRequire(import.meta.url);
const now = '2026-01-02T03:04:05.000Z';
const importSshKey = (privateKey: string) => ({ privateKey, publicKey: 'ssh-ed25519 AAA', fingerprint: 'SHA256:new' });
const options = { importSshKey, now };

const base = {
    id: '5b1f7e0a-6d4e-4d0e-8a0b-2f6f0c0a1b2c',
    name: 'Item',
    collectionIds: [],
    favorite: true,
    reprompt: 0,
    organizationUseTotp: false,
    edit: true,
    viewPassword: true,
    creationDate: now,
    revisionDate: now,
    notes: 'a note',
    attachments: [{ id: 'file', fileName: 'a.pdf', size: '10' }],
};

const login = {
    ...base,
    type: 1,
    login: {
        username: 'alice@example.com',
        password: 'hunter2',
        passwordRevisionDate: '2025-01-01T00:00:00.000Z',
        totp: 'JBSWY3DPEHPK3PXP',
        autofillOnPageLoad: true,
        uris: [
            { uri: 'example.com' },
            { uri: 'https://host.example.com:8443', match: 1, uriChecksum: 'sum' },
            { uri: 'androidapp://com.example' },
            { uri: '^https://.*\\.example\\.org', match: 4 },
        ],
        fido2Credentials: [
            {
                credentialId: 'd548826e-79b4-4b40-a3d8-11116f7e8349',
                keyType: 'public-key',
                keyAlgorithm: 'ECDSA',
                keyCurve: 'P-256',
                keyValue: 'AAAA',
                rpId: 'example.com',
                counter: '0',
                discoverable: 'true',
                creationDate: now,
            },
        ],
    },
    fields: [
        { name: 'plain', value: 'text', type: 0 },
        { name: 'linked', type: 3, linkedId: 100 },
        { name: 'secret', value: 'hidden', type: 1 },
        { name: 'flag', value: 'true', type: 2 },
        { name: undefined, value: 'unnamed', type: 0 },
    ],
    passwordHistory: [{ password: 'older', lastUsedDate: '2024-01-01T00:00:00.000Z' }],
};

const others = {
    note: { ...base, type: 2, secureNote: { type: 0 }, fields: [{ name: 'k', value: 'v', type: 0 }] },
    card: {
        ...base,
        type: 3,
        card: { cardholderName: 'A', number: '4242424242424242', brand: 'Visa', expMonth: '1', expYear: '30', code: '123' },
        fields: [{ name: 'PIN', value: '0000', type: 1 }],
    },
    identity: {
        ...base,
        type: 4,
        identity: { title: 'Dr', firstName: 'Ada', middleName: 'K', lastName: 'L', address1: '1', address2: '2', address3: '3', username: 'ada', ssn: '1' },
        fields: [
            { name: 'Birthdate', value: '1990-01-01', type: 0 },
            { name: 'x', value: 'y', type: 1 },
        ],
    },
    ssh: { ...base, type: 5, sshKey: { privateKey: 'pk', publicKey: 'pub', fingerprint: 'SHA256:old' } },
};

/** What goes through Pass: protobuf encoding, and back */
const show = (view: any) => decodeItemContent(encodeItemContent(cipherToPass(view)));
const edit = (view: any, update: (item: SafeProtobufItem<any>) => void) => {
    const item = show(view) as SafeProtobufItem<any>;
    update(item);
    return applyPassItem(view, item, options);
};

describe('mapper', () => {
    test.each(Object.entries({ login, ...others }))('saving an unchanged %s changes nothing', async (_, view) => {
        expect(await edit(view, () => {})).toEqual(view);
    });

    test.each(Object.entries({ login, ...others }))('renaming a %s only changes its name', async (_, view) => {
        expect(await edit(view, (item) => (item.metadata.name = 'New'))).toEqual({ ...view, name: 'New' });
    });

    test('shows a login', () => {
        const { content, extraFields } = show(login) as SafeProtobufItem<'login'>;
        expect(content.content.login.autofillUrls).toEqual([
            { url: 'https://example.com', mode: AutofillMode.Default },
            { url: 'https://host.example.com:8443', mode: AutofillMode.Exact },
            { url: '^https://.*\\.example\\.org', mode: AutofillMode.RegularExpression },
        ]);
        expect(content.content.login.totpUri).toMatch(/^otpauth:\/\/totp\/.*secret=JBSWY3DPEHPK3PXP/);
        expect(extraFields.map(({ fieldName }) => fieldName)).toEqual(['plain', 'secret', 'flag', 'Text']);
        /** private keys are not handed to the UI */
        expect(content.content.login.passkeys[0].content.length).toBe(0);
    });

    test('changing the password and a hidden field keeps their history', async () => {
        const next = await edit(login, (item) => {
            item.content.content.login.password = 'new';
            item.extraFields.splice(1, 1);
        });
        expect(next.login?.password).toBe('new');
        expect(next.login?.passwordRevisionDate).toBe(now);
        expect(next.passwordHistory).toEqual([
            { password: 'hunter2', lastUsedDate: now },
            { password: 'secret: hidden', lastUsedDate: now },
            ...login.passwordHistory,
        ]);
        expect(next.login?.fido2Credentials).toEqual(login.login.fido2Credentials);
        expect(next.fields).toEqual(login.fields.filter(({ name }) => name !== 'secret'));
    });

    test('removing and adding URLs keeps the hidden ones', async () => {
        const next = await edit(login, (item) => {
            item.content.content.login.autofillUrls = [{ url: 'https://new.com', mode: AutofillMode.Never }];
        });
        expect(next.login?.uris).toEqual([{ uri: 'https://new.com', match: 5 }, { uri: 'androidapp://com.example' }]);
    });

    test('unsupported TOTP formats are kept', async () => {
        const steam = { ...login, login: { ...login.login, totp: 'steam://ABC' } };
        expect((show(steam) as any).content.content.login.totpUri).toBe('');
        expect((await edit(steam, (item) => (item.metadata.note = ''))).login?.totp).toBe('steam://ABC');

        const next = await edit(steam, (item) => (item.content.content.login.totpUri = 'otpauth://totp/a?secret=GEZDGNBV'));
        expect(next.login?.totp).toBe('otpauth://totp/a?secret=GEZDGNBV');
        expect(next.fields).toContainEqual({ name: 'Previous authenticator key', value: 'steam://ABC', type: 1 });
    });

    test('card and identity edits', async () => {
        const card = await edit(others.card, (item) => {
            Object.assign(item.content.content.creditCard, { number: '5555555555554444', expirationDate: '2031-12', pin: '1' });
        });
        expect(card.card).toMatchObject({ number: '5555555555554444', brand: 'Mastercard', expMonth: '12', expYear: '2031' });
        expect(card.fields).toEqual([{ name: 'PIN', value: '1', type: 1 }]);

        const identity = await edit(others.identity, (item) => {
            Object.assign(item.content.content.identity, { fullName: 'Grace B M Hopper', jobTitle: 'Admiral' });
        });
        expect(identity.identity).toMatchObject({ title: 'Dr', firstName: 'Grace', middleName: 'B M', lastName: 'Hopper', address3: '3' });
        expect(identity.fields).toContainEqual({ name: 'Job title', value: 'Admiral', type: 0 });
    });

    test('masking removes every secret', () => {
        const all = JSON.stringify([login, others.card, others.identity, others.ssh].map((v: any) => cipherToPass(maskCipher(v))));
        ['hunter2', 'JBSWY3', 'hidden"}', '4242', '123', 'a note', '"pk"', '1990'].forEach((s) => expect(all).not.toContain(s));
        expect(all).toContain('alice@example.com');
    });

    test('creates a login', async () => {
        const item = show(login) as SafeProtobufItem<'login'>;
        item.content.content.login.passkeys = [];
        item.content.content.login.itemUsername = 'alice';
        const created = await passToCipher(item, options);
        expect(created).toMatchObject({ type: 1, name: 'Item', login: { username: 'alice', password: 'hunter2' } });
        expect(created.fields).toContainEqual({ name: 'Email', value: 'alice@example.com', type: 0 });
        expect(created.passwordHistory).toBeUndefined();
    });
});

describe('passkeys', () => {
    const bytes = (value: string) => [...new TextEncoder().encode(value)];
    const origin = 'https://example.com';

    beforeAll(async () => {
        const wasm = readFileSync(require.resolve('@protontech/pass-rust-core/worker/proton_pass_web_bg.wasm'));
        const { instance } = await WebAssembly.instantiate(wasm, { './proton_pass_web_bg.js': rust as any });
        (rust as any).__wbg_set_wasm(instance.exports);
    });

    test('created by Pass, stored as Bitwarden, still signs in', async () => {
        const created = await rust.generate_passkey(
            origin,
            JSON.stringify({
                rp: { id: 'example.com', name: 'Example' },
                user: { id: bytes('user-1'), name: 'alice', displayName: 'Alice' },
                challenge: bytes('challenge'),
                pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
            }),
            true
        );

        const credential = await passkeyFromPass({
            keyId: created.key_id,
            content: new Uint8Array(created.passkey),
            domain: created.domain,
            rpId: created.rp_id!,
            rpName: created.rp_name,
            userName: created.user_name,
            userDisplayName: created.user_display_name,
            userId: new Uint8Array(created.user_id),
            createTime: 1,
            note: '',
            credentialId: new Uint8Array(created.credential_id),
            userHandle: new Uint8Array(created.user_handle ?? []),
        });
        expect(credential).toMatchObject({ rpId: 'example.com', userName: 'alice', keyCurve: 'P-256', counter: '0' });
        expect([...passkeyToPass(credential).credentialId]).toEqual([...created.credential_id]);

        const signIn = async (counter: string, page = origin) => {
            const content = await passkeyToRust({ ...credential, counter });
            const request = JSON.stringify({ challenge: bytes('challenge'), rpId: 'example.com', allowCredentials: [] });
            return (await rust.resolve_passkey_challenge(page, content, request, true)) as any;
        };

        const { response: root, credential: nested } = await signIn('0');
        const assertion = nested?.response ?? root;
        const spki = new Uint8Array(created.credential.response.public_key!);
        const publicKey = await crypto.subtle.importKey('spki', spki, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
        const clientDataHash = new Uint8Array(await crypto.subtle.digest('SHA-256', new Uint8Array(assertion.client_data_json)));
        const signed = new Uint8Array([...assertion.authenticator_data, ...clientDataHash]);

        /** DER -> raw signature */
        const der: number[] = [...assertion.signature];
        const rLen = der[3];
        const int = (at: number, len: number) => [...Array(32).fill(0), ...der.slice(at, at + len)].slice(-32);
        const raw = new Uint8Array([...int(4, rLen), ...int(6 + rLen, der[5 + rLen])]);
        expect(await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, publicKey, raw, signed)).toBe(true);
        expect(readCounter(assertion.authenticator_data)).toBe(0);

        const counted = await signIn('7');
        expect(readCounter((counted.credential?.response ?? counted.response).authenticator_data)).toBe(8);

        /** a passkey must never answer to another site */
        await expect(signIn('0', 'https://evil.com')).rejects.toBeDefined();

        const patched = withBitwardenAaguid([...created.credential.response.attestation_object]);
        expect(patched.length).toBe(created.credential.response.attestation_object.length);
        expect(new Uint8Array(patched).toHex()).toContain('d548826e79b4db40a3d811116f7e8349');
    });
});

describe('server trust', () => {
    test('refuses weak key derivation settings', () => {
        expect(parseKdf({ kdfType: 0, iterations: 600_000 })).toEqual({ pBKDF2: { iterations: 600_000 } });
        expect(parseKdf({ kdf: 1, kdfIterations: 3, kdfMemory: 64, kdfParallelism: 4 })).toEqual({
            argon2id: { iterations: 3, memory: 64, parallelism: 4 },
        });
        expect(() => parseKdf({ kdfType: 0, iterations: 1 })).toThrow();
        expect(() => parseKdf({ kdfType: 1, iterations: 3, memory: 1, parallelism: 1 })).toThrow();
        expect(() => parseKdf({})).toThrow();
    });

    test('refuses plain HTTP servers', () => {
        expect(() => selfHostedServer('http://vault.example.com')).toThrow();
        expect(selfHostedServer('https://vault.example.com/').api).toBe('https://vault.example.com/api');
    });
});

describe('second factor', () => {
    const login = async (body: object, code?: string) => {
        const store = { get: async () => undefined, set: async () => {}, remove: async () => {} };
        const requests: URLSearchParams[] = [];
        const client = createBitwardenClient({
            fetch: (async (url: string, init: RequestInit) => {
                if (url.includes('/prelogin')) return Response.json({ kdf: 0, kdfIterations: 600_000, salt: null });
                requests.push(new URLSearchParams(String(init.body)));
                return Response.json(body, { status: 400 });
            }) as typeof fetch,
            getSdk: () => loadSdk(async () => readFileSync(require.resolve('@bitwarden/sdk-internal/bitwarden_wasm_internal_bg.wasm'))),
            local: store,
            session: store,
            onSessionInvalid: () => {},
            onVaultChange: () => {},
        });
        const twoFactor = code ? { provider: 0, token: code, remember: false } : undefined;
        const result = client.login({ server: getServer('us'), email: 'me@example.com', password: 'pw', twoFactor });
        return { requests, result: await result.catch((err) => err.message) };
    };

    /** An authenticator app has no details: `null` */
    const required = { TwoFactorProviders: null, TwoFactorProviders2: { '0': null, '1': { Email: 'm***@example.com' } } };

    test('offers the authenticator app and email', async () => {
        const { result } = await login(required);
        expect(result).toEqual({ type: 'two-factor', providers: [0, 1], email: 'm***@example.com' });
        expect((await login({ TwoFactorProviders2: { '0': null } })).result.providers).toEqual([0]);
    });

    test('sends the code, and reports a wrong one', async () => {
        const { requests, result } = await login(required, ' 123456 ');
        expect(result).toMatch('Invalid or expired verification code');
        expect(requests[0].get('twoFactorToken')).toBe('123456');
        expect(requests[0].get('twoFactorProvider')).toBe('0');
    });

    test('asks for the code sent to a new device', async () => {
        const { result } = await login({ error: 'device_error', ErrorModel: { Message: 'New device verification required' } });
        expect(result).toEqual({ type: 'device-otp' });
    });
});
