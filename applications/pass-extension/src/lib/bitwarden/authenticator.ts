import { getOTPSecret, parseOTPValue } from '@proton/pass/lib/otp/otp';
import { parseUrl } from '@proton/pass/lib/urls/utils/parser';
import type { Maybe } from '@proton/pass/types/utils';

/** Reads the export files of Proton Authenticator, on this device only. The format is defined in
 * https://github.com/protonpass/proton-pass-common/tree/main/proton-authenticator/src/entry */

export type AuthenticatorEntry = { account: string; name: string; service: string; totpUri: string };
export type AuthenticatorExport = { entries: AuthenticatorEntry[]; skipped: string[] };
export type LoginCandidate = { id: string; name: string; urls: string[]; userIdentifiers: string[] };

export class AuthenticatorError extends Error {}

type ComputeHash = typeof import('argon2id/lib/setup.js').default extends (...args: any[]) => Promise<infer T> ? T : never;

const EXPORT_AAD = new TextEncoder().encode('proton.authenticator.export.v1');

const loadArgon2id = async (): Promise<ComputeHash> =>
    (await import(/* webpackChunkName: "argon2" */ '../../../vendor/argon2id.loader')).default();

const parseJSON = (value: string) => {
    const data = JSON.parse(value);
    if (data?.version !== 1) throw new Error('Unsupported version');
    return data;
};

const tryParse = (value: string) => {
    try {
        return parseJSON(value);
    } catch {
        throw new AuthenticatorError('This is not a Proton Authenticator export file.');
    }
};

export const isEncryptedExport = (file: string): boolean => typeof tryParse(file).salt === 'string';

export const decryptExport = async (file: string, password: string, load = loadArgon2id): Promise<string> => {
    const { salt, content } = tryParse(file);
    const argon2id = await load();
    try {
        const data = Uint8Array.fromBase64(content);
        const hash = argon2id({
            password: new TextEncoder().encode(password),
            salt: Uint8Array.fromBase64(salt),
            memorySize: 19 * 1024,
            passes: 2,
            parallelism: 1,
            tagLength: 32,
        });
        const key = await crypto.subtle.importKey('raw', new Uint8Array(hash), 'AES-GCM', false, ['decrypt']);
        const params = { name: 'AES-GCM', iv: data.subarray(0, 12), additionalData: EXPORT_AAD };
        return new TextDecoder().decode(await crypto.subtle.decrypt(params, key, data.subarray(12)));
    } catch {
        throw new AuthenticatorError('Wrong password, or damaged file.');
    }
};

const parseEntry = (entry: any): Maybe<AuthenticatorEntry> => {
    const content = entry?.content;
    if (content?.entry_type !== 'Totp' || !/^otpauth:\/\/totp\//i.test(content.uri)) return;
    /** Proton encodes the spaces of the query as `+` */
    const uri = content.uri.replaceAll('+', '%20');
    const totpUri = parseOTPValue(uri);
    if (!totpUri) return;

    const name = String(content.name ?? '').trim();
    const issuer = new URL(uri).searchParams.get('issuer')?.trim();
    /** `account`, or `service:account` */
    const [account, prefix] = name.split(':').reverse();
    return { name, service: issuer || prefix?.trim() || name, account: account.trim(), totpUri };
};

export const parseExport = (file: string): AuthenticatorExport => {
    const { entries } = tryParse(file);
    if (!Array.isArray(entries)) throw new AuthenticatorError('This is not a Proton Authenticator export file.');

    const result: AuthenticatorExport = { entries: [], skipped: [] };
    entries.forEach((entry) => {
        const parsed = parseEntry(entry);
        if (parsed) result.entries.push(parsed);
        else result.skipped.push(String(entry?.content?.name || entry?.content?.entry_type || 'Unnamed'));
    });
    return result;
};

export const isSameSecret = (a: string, b: string) => getOTPSecret(a).toUpperCase() === getOTPSecret(b).toUpperCase();

const normalize = (value: string) => value.toLowerCase().replace(/[^\p{L}\p{N}]/gu, '');

/** Only suggests a login when there is no doubt: a code on the wrong login is worse than none */
export const suggestLogin = ({ account, service }: AuthenticatorEntry, logins: LoginCandidate[]): Maybe<LoginCandidate> => {
    const target = normalize(service);
    if (!target) return;

    const sameService = logins.filter(({ name, urls }) =>
        [name, ...urls.flatMap((url) => {
            const domain = parseUrl(url).domain ?? '';
            return [domain, domain.split('.')[0]];
        })].some((value) => normalize(value) === target)
    );

    const id = account.toLowerCase();
    const sameAccount = sameService.filter(({ userIdentifiers }) => userIdentifiers.some((value) => value.toLowerCase() === id));
    if (sameAccount.length) return sameAccount.length === 1 ? sameAccount[0] : undefined;

    const [only, ...others] = sameService;
    const accountUnknown = !account || normalize(account) === target || !only?.userIdentifiers.length;
    return accountUnknown && !others.length ? only : undefined;
};
