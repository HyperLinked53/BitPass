import type {
    Cipher,
    CipherView,
    Collection,
    EncryptionContext,
    Folder,
    InitUserCryptoMethod,
    Kdf,
    PasswordManagerClient,
    WrappedAccountCryptographicState,
} from '@bitwarden/sdk-internal';

import type { BitwardenSdk } from './sdk';
import type { BitwardenServer } from './servers';

/** Bitwarden account client: talks to the server, keeps the vault, and delegates every
 * cryptographic operation to Bitwarden's official SDK.
 *
 * Where secrets live:
 * - disk (`local`): the vault as sent by the server (ciphertext), the master-password
 *   protected user key, and the session tokens encrypted with the user key.
 * - memory (`session`, never written to disk): the user key while unlocked.
 * - the master password is only used to derive keys and is never stored. */

const CLIENT_VERSION = '2026.11.2';
const DEVICE_TYPES: Record<string, [number, string]> = { chrome: [2, 'chrome'], firefox: [3, 'firefox'], safari: [20, 'safari'] };
const REQUEST_TIMEOUT = 30_000;
const POLL_THROTTLE = 15_000;
const DECRYPT_BATCH = 250;

export type RawCipher = Record<string, any> & { id: string; type: number };
type RawFolder = { id: string; name: string; revisionDate: string };
type RawCollection = {
    id: string;
    organizationId: string;
    name: string;
    readOnly: boolean;
    hidePasswords: boolean;
    manage: boolean;
    type?: number;
};
type RawOrganization = { id: string; name: string; key?: string };

export type BitwardenAccount = {
    email: string;
    flags: Record<string, boolean>;
    kdf: Kdf;
    keys: WrappedAccountCryptographicState;
    name?: string;
    salt: string;
    server: BitwardenServer;
    tokens: string /** encrypted with the user key */;
    userId: string;
    wrappedUserKey: string;
};

export type BitwardenVault = {
    ciphers: Record<string, RawCipher>;
    collections: RawCollection[];
    folders: RawFolder[];
    organizations: RawOrganization[];
    /** Server's account revision at the last sync */
    revision: number;
    securityStamp?: string;
};

type Tokens = { access: string; refresh: string; expiresAt: number };
type Device = { id: string; remembered: Record<string, string> };

export interface KeyValueStore {
    get: (key: string) => Promise<string | null | undefined>;
    set: (key: string, value: string) => Promise<void>;
    remove: (key: string) => Promise<void>;
}

export type BitwardenLogin = {
    server: BitwardenServer;
    email: string;
    password: string;
    twoFactor?: { provider: number; token: string; remember: boolean };
    deviceOtp?: string;
};

export type BitwardenLoginResult =
    | { type: 'success' }
    | { type: 'two-factor'; providers: number[]; email?: string }
    | { type: 'device-otp' };

export enum TwoFactorProvider {
    Authenticator = 0,
    Email = 1,
    Duo = 2,
    Yubikey = 3,
    Remember = 5,
    OrganizationDuo = 6,
    WebAuthn = 7,
}

export class BitwardenError extends Error {
    name = 'BitwardenError';
    /** Shape read by Pass' `getApiErrorMessage` */
    data: { Code: number; Error: string };

    constructor(
        message: string,
        public status = 0,
        public body: any = {}
    ) {
        super(message);
        this.data = { Code: status, Error: message };
    }
}

export const STORAGE_KEYS = { account: 'bwAccount', device: 'bwDevice', generator: 'bwGenerator', key: 'bwUserKey', vault: 'bwVault' } as const;

const encoder = new TextEncoder();

/** Responses mix `PascalCase` and `camelCase`, and use `null` for missing values. Except in the
 * list of two-step login methods: `{ "0": null }` means that an authenticator app is set up */
const normalize = (value: any): any => {
    if (Array.isArray(value)) return value.map(normalize);
    if (value === null || typeof value !== 'object') return value;
    return Object.fromEntries(
        Object.entries(value)
            .filter(([k, v]) => v !== null || /^\d+$/.test(k))
            .map(([k, v]) => [k.charAt(0).toLowerCase() + k.slice(1), normalize(v)])
    );
};

const parseErrorMessage = (body: any, status: number): string => {
    const validation = Object.values(body?.validationErrors ?? body?.errorModel?.validationErrors ?? {})[0];
    const detail = Array.isArray(validation) ? validation[0] : undefined;
    return detail || body?.errorModel?.message || body?.message || body?.error_description || `Bitwarden server error (${status})`;
};

/** A malicious or compromised server could ask for weak parameters in order to
 * brute-force the master password: same minimums as the official client. */
export const parseKdf = (raw: any): Kdf => {
    const { kdfType = raw.kdf, iterations = raw.kdfIterations } = raw;
    const { memory = raw.kdfMemory, parallelism = raw.kdfParallelism } = raw;
    if (kdfType === 0 && iterations >= 5_000) return { pBKDF2: { iterations } };
    if (kdfType === 1 && iterations >= 2 && memory >= 16 && parallelism >= 1) {
        return { argon2id: { iterations, memory, parallelism } };
    }
    throw new BitwardenError('Sign-in stopped: the server sent unsafe key derivation settings.');
};

const parseClaims = (jwt: string): Record<string, any> =>
    JSON.parse(new TextDecoder().decode(Uint8Array.fromBase64(jwt.split('.')[1], { alphabet: 'base64url' })));

const parseAccountKeys = ({ accountKeys, privateKey }: any): WrappedAccountCryptographicState => {
    const pair = accountKeys?.publicKeyEncryptionKeyPair;
    const signature = accountKeys?.signatureKeyPair;
    const state = accountKeys?.securityState;
    if (Boolean(signature) !== Boolean(state)) throw new BitwardenError('The server sent incomplete account keys.');
    if (!signature) return { V1: { private_key: pair?.wrappedPrivateKey ?? privateKey } };
    return {
        V2: {
            private_key: pair.wrappedPrivateKey,
            signed_public_key: pair.signedPublicKey,
            signing_key: signature.wrappedSigningKey,
            security_state: state.securityState,
        },
    };
};

const DETAILS = ['login', 'identity', 'card', 'secureNote', 'bankAccount', 'driversLicense', 'passport'] as const;

const toSdkCipher = ({ sshKey, data, attachments, ...raw }: RawCipher): Cipher =>
    ({
        ...raw,
        collectionIds: raw.collectionIds ?? [],
        favorite: raw.favorite ?? false,
        reprompt: raw.reprompt ?? 0,
        organizationUseTotp: raw.organizationUseTotp ?? false,
        edit: raw.edit ?? true,
        viewPassword: raw.viewPassword ?? true,
        attachments: attachments?.map((file: any) => ({ ...file, size: file.size === undefined ? undefined : String(file.size) })),
        /** Some servers send a legacy object: only the string form belongs to the format */
        data: typeof data === 'string' ? data : undefined,
        sshKey: sshKey && { privateKey: sshKey.privateKey, publicKey: sshKey.publicKey, fingerprint: sshKey.keyFingerprint },
    }) as unknown as Cipher;

const toCipherRequest = ({ cipher, encryptedFor, encryptedByKeyId }: EncryptionContext) => {
    const { attachments = [], sshKey, revisionDate } = cipher;
    return {
        type: cipher.type,
        encryptedFor,
        encryptedByKeyId,
        folderId: cipher.folderId,
        organizationId: cipher.organizationId,
        name: cipher.name,
        notes: cipher.notes,
        favorite: cipher.favorite,
        reprompt: cipher.reprompt,
        key: cipher.key,
        data: cipher.data,
        archivedDate: cipher.archivedDate,
        /** The server refuses the write if the item changed in the meantime */
        lastKnownRevisionDate: cipher.id ? revisionDate : undefined,
        ...Object.fromEntries(DETAILS.map((key) => [key, cipher[key]])),
        sshKey: sshKey && { privateKey: sshKey.privateKey, publicKey: sshKey.publicKey, keyFingerprint: sshKey.fingerprint },
        fields: cipher.fields,
        passwordHistory: cipher.passwordHistory,
        attachments: Object.fromEntries(attachments.map(({ id, fileName }) => [id, fileName])),
        attachments2: Object.fromEntries(
            attachments.map(({ id, fileName, key }) => [id, { fileName, key, lastKnownRevisionDate: revisionDate }])
        ),
    };
};

export type BitwardenClientOptions = {
    fetch?: typeof fetch;
    getSdk: () => Promise<BitwardenSdk>;
    local: KeyValueStore;
    session: KeyValueStore;
    target?: string;
    /** The server ended the session (password change, revoked device..) */
    onSessionInvalid?: () => void;
    onVaultChange?: (prev: BitwardenVault | undefined, next: BitwardenVault) => void;
};

export type BitwardenClient = ReturnType<typeof createBitwardenClient>;

export const createBitwardenClient = (options: BitwardenClientOptions) => {
    const { local, session, getSdk } = options;
    const [deviceType, deviceName] = DEVICE_TYPES[options.target ?? 'chrome'] ?? DEVICE_TYPES.chrome;

    let account: BitwardenAccount | undefined;
    let vault: BitwardenVault | undefined;
    let sdk: BitwardenSdk | undefined;
    let client: PasswordManagerClient | undefined;
    let userKey: string | undefined;
    let tokens: Tokens | undefined;
    let lastPoll = 0;

    /** Vault updates run one after the other: a slow sync must not overwrite a newer edit */
    let queue: Promise<unknown> = Promise.resolve();
    const exclusive = <T>(job: () => Promise<T>): Promise<T> => {
        const run = queue.then(job, job);
        queue = run.catch(() => {});
        return run;
    };

    const readJSON = async <T>(key: string): Promise<T | undefined> => {
        try {
            const value = await local.get(key);
            return value ? (JSON.parse(value) as T) : undefined;
        } catch {
            return undefined;
        }
    };

    const getDevice = async (): Promise<Device> => {
        const device = await readJSON<Device>(STORAGE_KEYS.device);
        if (device?.id) return device;
        const created = { id: crypto.randomUUID(), remembered: {} };
        await local.set(STORAGE_KEYS.device, JSON.stringify(created));
        return created;
    };

    /* -------------------------------------------------------------- HTTP */

    const send = async (url: string, init: RequestInit): Promise<any> => {
        let response: Response;
        try {
            response = await (options.fetch ?? fetch)(url, {
                ...init,
                cache: 'no-store',
                credentials: 'omit',
                redirect: 'error',
                referrerPolicy: 'no-referrer',
                signal: AbortSignal.timeout(REQUEST_TIMEOUT),
                headers: {
                    Accept: 'application/json',
                    'Device-Type': String(deviceType),
                    'Bitwarden-Client-Name': 'browser',
                    'Bitwarden-Client-Version': CLIENT_VERSION,
                    ...init.headers,
                },
            });
        } catch {
            throw new BitwardenError('Bitwarden could not be reached. Check your connection.');
        }

        const text = await response.text();
        const body = (() => {
            try {
                return text ? normalize(JSON.parse(text)) : undefined;
            } catch {
                return undefined;
            }
        })();

        if (!response.ok) throw new BitwardenError(parseErrorMessage(body, response.status), response.status, body);
        return body;
    };

    const postJSON = (url: string, body: unknown, headers = {}) =>
        send(url, { method: 'POST', body: JSON.stringify(body), headers: { 'Content-Type': 'application/json', ...headers } });

    const postForm = (server: BitwardenServer, form: Record<string, string>) =>
        send(`${server.identity}/connect/token`, { method: 'POST', body: new URLSearchParams(form) });

    const saveAccount = async () => {
        if (!account || !tokens || !userKey || !sdk) return;
        account.tokens = sdk.PureCrypto.symmetric_encrypt_string(JSON.stringify(tokens), Uint8Array.fromBase64(userKey));
        await local.set(STORAGE_KEYS.account, JSON.stringify(account));
    };

    const intoTokens = (response: any): Tokens => ({
        access: response.access_token,
        refresh: response.refresh_token ?? tokens?.refresh,
        expiresAt: Date.now() + response.expires_in * 1000,
    });

    let refreshing: Promise<void> | undefined;
    const refresh = () =>
        (refreshing ??= (async () => {
            if (!account || !tokens) throw new BitwardenError('The vault is locked.');
            try {
                const { client_id = 'browser' } = parseClaims(tokens.access);
                tokens = intoTokens(
                    await postForm(account.server, { grant_type: 'refresh_token', client_id, refresh_token: tokens.refresh })
                );
                await saveAccount();
            } catch (err) {
                if (err instanceof BitwardenError && [400, 401, 403].includes(err.status)) {
                    options.onSessionInvalid?.();
                    throw new BitwardenError('Your Bitwarden session has ended. Please sign in again.', 401);
                }
                throw err;
            }
        })().finally(() => (refreshing = undefined)));

    const getAccessToken = async () => {
        if (tokens && tokens.expiresAt - Date.now() < 60_000) await refresh();
        if (!tokens) throw new BitwardenError('The vault is locked.');
        return tokens.access;
    };

    const request = async <T = any>(method: string, path: string, data?: unknown): Promise<T> => {
        const run = async () =>
            send(`${account!.server.api}${path}`, {
                method,
                body: data === undefined ? undefined : JSON.stringify(data),
                headers: {
                    Authorization: `Bearer ${await getAccessToken()}`,
                    ...(data === undefined ? {} : { 'Content-Type': 'application/json' }),
                },
            });

        try {
            return await run();
        } catch (err) {
            if (!(err instanceof BitwardenError && err.status === 401) || !tokens) throw err;
            await refresh();
            return run();
        }
    };

    /* -------------------------------------------------------------- keys */

    const getClient = () => {
        if (!client) throw new BitwardenError('The vault is locked.');
        return client;
    };

    const loadOrganizationKeys = async (organizations: RawOrganization[]) => {
        const organizationKeys = new Map(organizations.filter(({ key }) => key).map(({ id, key }) => [id, key!]));
        await getClient()
            .crypto()
            .initialize_org_crypto({ organizationKeys } as any);
    };

    /** Unwraps the account keys. The SDK throws when the master password is wrong. */
    const openAccount = async (target: BitwardenAccount, method: InitUserCryptoMethod) => {
        sdk ??= await getSdk();
        const { email, flags, kdf, keys, server, userId } = target;

        const opened = new sdk.PasswordManagerClient(
            { get_access_token: async () => tokens?.access },
            {
                apiUrl: server.api,
                identityUrl: server.identity,
                bitwardenClientVersion: CLIENT_VERSION,
                userAgent: 'Bitwarden_Browser',
            } as any,
            new sdk.ManagedSettingsClient()
        );

        try {
            await opened.platform().load_flags(new Map(Object.entries(flags)) as any);
            await opened
                .crypto()
                .initialize_user_crypto({ userId, email, kdfParams: kdf, accountCryptographicState: keys, method } as any);
            return { opened, key: await opened.crypto().get_user_encryption_key() };
        } catch (err) {
            opened.free();
            throw err;
        }
    };

    const unlockMethod = (password: string, { kdf, salt, wrappedUserKey }: BitwardenAccount): InitUserCryptoMethod =>
        ({
            masterPasswordUnlock: {
                password,
                master_password_unlock: { kdf, masterKeyWrappedUserKey: wrappedUserKey, salt },
            },
        }) as InitUserCryptoMethod;

    const setUnlocked = async (opened: PasswordManagerClient, key: string) => {
        client?.free();
        client = opened;
        userKey = key;
        await session.set(STORAGE_KEYS.key, key);
    };

    /* -------------------------------------------------------------- vault */

    const commit = async (next: BitwardenVault) => {
        const prev = vault;
        vault = next;
        options.onVaultChange?.(prev, next);
        await local.set(STORAGE_KEYS.vault, JSON.stringify(next));
    };

    const getRevision = async () => Number(await request('GET', '/accounts/revision-date'));

    const syncNow = async () => {
        /** Read before the vault: a change made in between is then caught by the next poll */
        const revision = await getRevision();
        const { profile, ciphers = [], collections = [], folders = [] } = await request('GET', '/sync?excludeDomains=true');
        const { securityStamp, organizations = [] } = profile;

        if (vault?.securityStamp && securityStamp && vault.securityStamp !== securityStamp) {
            options.onSessionInvalid?.();
            throw new BitwardenError('Your Bitwarden account keys changed. Please sign in again.', 401);
        }

        const orgs: RawOrganization[] = organizations.map(({ id, name, key }: any) => ({ id, name, key }));
        await loadOrganizationKeys(orgs);
        await commit({
            ciphers: Object.fromEntries(ciphers.map((cipher: RawCipher) => [cipher.id, cipher])),
            collections,
            folders,
            organizations: orgs,
            revision,
            securityStamp,
        });
    };

    const getVault = () => {
        if (!vault || !client) throw new BitwardenError('The vault is locked.');
        return vault;
    };

    const getCipher = (id: string): RawCipher => {
        const cipher = getVault().ciphers[id];
        if (!cipher) throw new BitwardenError('This item no longer exists.', 404);
        return cipher;
    };

    /** Fields that some write responses leave out */
    const mergeResponse = (response: RawCipher, prev?: RawCipher): RawCipher => ({
        ...response,
        collectionIds: response.collectionIds ?? prev?.collectionIds,
        organizationUseTotp: response.organizationUseTotp ?? prev?.organizationUseTotp,
        edit: response.edit ?? prev?.edit,
        viewPassword: response.viewPassword ?? prev?.viewPassword,
        permissions: response.permissions ?? prev?.permissions,
    });

    const store = async (response: RawCipher) => {
        const current = getVault();
        const cipher = mergeResponse(response, current.ciphers[response.id]);
        await commit({ ...current, ciphers: { ...current.ciphers, [cipher.id]: cipher } });
        return cipher;
    };

    const hashPassword = async (password: string, salt: string, kdf: Kdf) => {
        sdk ??= await getSdk();
        const masterKey = sdk.PureCrypto.derive_kdf_material(encoder.encode(password), encoder.encode(salt), kdf);
        const key = await crypto.subtle.importKey('raw', masterKey as BufferSource, 'PBKDF2', false, ['deriveBits']);
        const params = { name: 'PBKDF2', hash: 'SHA-256', salt: encoder.encode(password), iterations: 1 };
        masterKey.fill(0);
        return new Uint8Array(await crypto.subtle.deriveBits(params, key, 256)).toBase64();
    };

    const authenticate = async (server: BitwardenServer, rawEmail: string, password: string) => {
        const email = rawEmail.trim().toLowerCase();
        const prelogin = await postJSON(`${server.identity}/accounts/prelogin/password`, { email }).catch((err) => {
            /** older self-hosted servers */
            if (err.status === 404) return postJSON(`${server.identity}/accounts/prelogin`, { email });
            throw err;
        });

        const kdf = parseKdf(prelogin.kdfSettings ?? prelogin);
        const salt: string = prelogin.salt ?? email;
        return { email, kdf, salt, hash: await hashPassword(password, salt, kdf) };
    };

    const clear = async () => {
        client?.free();
        client = undefined;
        userKey = undefined;
        tokens = undefined;
        vault = undefined;
        lastPoll = 0;
        await session.remove(STORAGE_KEYS.key);
    };

    return {
        getAccount: () => account,
        getVault,
        getCipher,
        isUnlocked: () => client !== undefined,

        /** Reads the signed-in account from disk */
        async load(): Promise<BitwardenAccount | undefined> {
            return (account ??= await readJSON<BitwardenAccount>(STORAGE_KEYS.account));
        },

        async login({ server, password, twoFactor, deviceOtp, ...rest }: BitwardenLogin): Promise<BitwardenLoginResult> {
            const { email, kdf, salt, hash } = await authenticate(server, rest.email, password);
            const device = await getDevice();
            const remembered = device.remembered[email];

            const response = await postForm(server, {
                scope: 'api offline_access',
                client_id: 'browser',
                grant_type: 'password',
                username: email,
                password: hash,
                deviceType: String(deviceType),
                deviceIdentifier: device.id,
                deviceName,
                ...(twoFactor
                    ? {
                          twoFactorToken: twoFactor.token.trim(),
                          twoFactorProvider: String(twoFactor.provider),
                          twoFactorRemember: twoFactor.remember ? '1' : '0',
                      }
                    : remembered
                      ? {
                            twoFactorToken: remembered,
                            twoFactorProvider: String(TwoFactorProvider.Remember),
                            twoFactorRemember: '0',
                        }
                      : {}),
                ...(deviceOtp ? { newDeviceOtp: deviceOtp.trim() } : {}),
            }).catch((err): BitwardenLoginResult => {
                if (!(err instanceof BitwardenError) || err.status !== 400) throw err;
                const providers = err.body?.twoFactorProviders2;
                /** A wrong code gets the same response as a missing one */
                if (providers && twoFactor) throw new BitwardenError('Invalid or expired verification code.', 400);
                if (providers) {
                    return { type: 'two-factor', providers: Object.keys(providers).map(Number), email: providers[1]?.email };
                }
                if (/new device verification required/i.test(err.message)) return { type: 'device-otp' };
                if (err.body?.ssoOrganizationIdentifier) {
                    throw new BitwardenError('Your organization requires single sign-on, which is not supported here.', 400);
                }
                throw err;
            });

            if ('type' in response) return response;

            const unlock = response.userDecryptionOptions?.masterPasswordUnlock;
            const wrappedUserKey = unlock?.masterKeyWrappedUserKey ?? unlock?.masterKeyEncryptedUserKey ?? response.key;
            if (!wrappedUserKey) throw new BitwardenError('Accounts without a master password are not supported.');
            if (response.forcePasswordReset) {
                throw new BitwardenError('Bitwarden requires you to change your master password in the web vault first.');
            }

            const config = await send(`${server.api}/config`, { method: 'GET' });
            const flags = Object.entries(config?.featureStates ?? {}).filter(([, value]) => typeof value === 'boolean');

            const next: BitwardenAccount = {
                email,
                flags: Object.fromEntries(flags) as Record<string, boolean>,
                kdf: unlock?.kdf ? parseKdf(unlock.kdf) : kdf,
                keys: parseAccountKeys(response),
                salt: unlock?.salt ?? salt,
                server,
                tokens: '',
                userId: parseClaims(response.access_token).sub,
                wrappedUserKey,
            };

            const { opened, key } = await openAccount(next, unlockMethod(password, next));
            await clear();
            account = next;
            tokens = intoTokens(response);
            await setUnlocked(opened, key);
            await saveAccount();

            if (response.twoFactorToken) {
                device.remembered[email] = response.twoFactorToken;
                await local.set(STORAGE_KEYS.device, JSON.stringify(device));
            }

            await exclusive(syncNow);
            return { type: 'success' };
        },

        async sendTwoFactorEmail({ server, email: rawEmail, password }: BitwardenLogin) {
            const { email, hash } = await authenticate(server, rawEmail, password);
            const { id } = await getDevice();
            await postJSON(`${server.api}/two-factor/send-email-login`, { email, masterPasswordHash: hash, deviceIdentifier: id });
        },

        async sendDeviceOtp({ server, email: rawEmail, password }: BitwardenLogin) {
            const { email, hash } = await authenticate(server, rawEmail, password);
            await postJSON(`${server.api}/accounts/resend-new-device-otp`, { email, masterPasswordHash: hash });
        },

        /** Unlocks from disk, without network: with the master password, or
         * with the in-memory key when the service worker was restarted. */
        async unlock(password?: string): Promise<boolean> {
            const target = await this.load();
            if (!target) return false;

            const memoryKey = password === undefined ? await session.get(STORAGE_KEYS.key) : undefined;
            if (password === undefined && !memoryKey) return false;

            const method =
                password === undefined
                    ? ({ decryptedKey: { decrypted_user_key: memoryKey! } } as InitUserCryptoMethod)
                    : unlockMethod(password, target);

            const result = await openAccount(target, method).catch(() => undefined);
            if (!result) return false;

            await setUnlocked(result.opened, result.key);
            tokens = JSON.parse(sdk!.PureCrypto.symmetric_decrypt_string(target.tokens, Uint8Array.fromBase64(result.key)));
            vault = await readJSON<BitwardenVault>(STORAGE_KEYS.vault);
            if (vault) await loadOrganizationKeys(vault.organizations);
            else await exclusive(syncNow);
            return true;
        },

        lock: clear,

        async logout() {
            await clear();
            account = undefined;
            await Promise.all([STORAGE_KEYS.account, STORAGE_KEYS.vault, STORAGE_KEYS.generator].map(local.remove));
        },

        /** Local settings with a secret: encrypted with the user key, removed on sign-out */
        async getSecret(name: 'generator'): Promise<string | undefined> {
            const secret = await local.get(STORAGE_KEYS[name]);
            if (!secret) return;
            if (!sdk || !userKey) throw new BitwardenError('The vault is locked.');
            return sdk.PureCrypto.symmetric_decrypt_string(secret, Uint8Array.fromBase64(userKey));
        },

        async setSecret(name: 'generator', value: string) {
            if (!sdk || !userKey) throw new BitwardenError('The vault is locked.');
            await local.set(STORAGE_KEYS[name], sdk.PureCrypto.symmetric_encrypt_string(value, Uint8Array.fromBase64(userKey)));
        },

        /** Such as `gumdrop4821` */
        randomWord(): string {
            const generator = getClient().generator();
            const options = { numWords: 3, wordSeparator: '-', capitalize: false, includeNumber: false };
            const digits = { lowercase: false, uppercase: false, numbers: true, special: false, length: 5, avoidAmbiguous: false };
            return generator.passphrase(options).split('-')[0] + generator.password(digits as any);
        },

        async verifyPassword(password: string): Promise<boolean> {
            if (!account || !sdk || !userKey) return false;
            try {
                const { kdf, salt, wrappedUserKey } = account;
                const key = sdk.PureCrypto.decrypt_user_key_with_master_password(wrappedUserKey, password, salt, kdf);
                return key.toBase64() === userKey;
            } catch {
                return false;
            }
        },

        sync: () => exclusive(syncNow),

        /** Pulls the vault if it changed on the server. Being offline is not an error. */
        poll: () =>
            exclusive(async () => {
                if (Date.now() - lastPoll < POLL_THROTTLE) return;
                lastPoll = Date.now();
                try {
                    if ((await getRevision()) !== getVault().revision) await syncNow();
                } catch (err) {
                    if (err instanceof BitwardenError && err.status === 401) throw err;
                }
            }),

        /** Items that cannot be decrypted are returned apart: they must be visible, and never overwritten */
        async decrypt(ciphers: RawCipher[]): Promise<{ views: CipherView[]; failures: RawCipher[] }> {
            const views: CipherView[] = [];
            const failed = new Set<string>();
            for (let i = 0; i < ciphers.length; i += DECRYPT_BATCH) {
                const batch = ciphers.slice(i, i + DECRYPT_BATCH).map(toSdkCipher);
                const result = await getClient().vault().ciphers().decrypt_list_full_with_failures(batch);
                views.push(...result.successes);
                result.failures.forEach(({ id }) => failed.add(id as unknown as string));
            }
            return { views, failures: ciphers.filter(({ id }) => failed.has(id)) };
        },

        saveCipher: (view: CipherView): Promise<RawCipher> =>
            exclusive(async () => {
                const context = await getClient().vault().ciphers().encrypt(view);
                if (String(context.encryptedFor) !== account?.userId) throw new BitwardenError('Account mismatch.');
                const cipher = toCipherRequest(context);
                const { collectionIds } = view;

                if (view.id) return store(await request('PUT', `/ciphers/${view.id}`, cipher));
                if (view.organizationId) return store(await request('POST', '/ciphers/create', { cipher, collectionIds }));
                return store(await request('POST', '/ciphers', cipher));
            }),

        /** Folder and favorite are per-user: they don't need re-encryption nor edit rights */
        setPartial: (id: string, update: { folderId?: string; favorite?: boolean }): Promise<RawCipher> =>
            exclusive(async () => {
                const { folderId, favorite } = { ...getCipher(id), ...update };
                return store(await request('PUT', `/ciphers/${id}/partial`, { folderId: folderId ?? null, favorite: Boolean(favorite) }));
            }),

        bulk: (action: 'trash' | 'restore' | 'delete' | 'archive' | 'unarchive', ids: string[]) =>
            exclusive(async () => {
                if (action === 'delete') await request('DELETE', '/ciphers', { ids });
                else await request('PUT', `/ciphers/${action === 'trash' ? 'delete' : action}`, { ids });
                await syncNow();
            }),

        saveFolder: (name: string, id?: string): Promise<string> =>
            exclusive(async () => {
                const revisionDate = new Date().toISOString();
                const folder = getClient()
                    .vault()
                    .folders()
                    .encrypt({ id: undefined, name, revisionDate } as any);
                const response = await request(id ? 'PUT' : 'POST', `/folders${id ? `/${id}` : ''}`, { name: folder.name });
                await syncNow();
                return response.id;
            }),

        deleteFolder: (id: string) =>
            exclusive(async () => {
                await request('DELETE', `/folders/${id}`);
                await syncNow();
            }),

        folderNames(): Map<string, string> {
            const { folders } = getVault();
            const client = getClient().vault().folders();
            return new Map(
                folders.map((folder) => {
                    try {
                        return [folder.id, client.decrypt(folder as unknown as Folder).name];
                    } catch {
                        return [folder.id, '[error: cannot decrypt]'];
                    }
                })
            );
        },

        collectionNames(): Map<string, string> {
            const client = getClient().collections();
            return new Map(
                getVault().collections.map((collection) => {
                    try {
                        const { type = 0 } = collection;
                        return [collection.id, client.decrypt({ ...collection, type } as unknown as Collection).name];
                    } catch {
                        return [collection.id, '[error: cannot decrypt]'];
                    }
                })
            );
        },

        importSshKey: (key: string) => sdk!.import_ssh_key(key),
    };
};
