/** Username generator. Same requests as Bitwarden's own clients, see
 * https://github.com/bitwarden/clients/tree/main/libs/tools/generator/core/src/integration
 *
 * No import here: `webpack.config.ts` builds the CSP from `ALIAS_SERVICES`. */

export type AliasServiceId = 'duckduckgo' | 'simplelogin' | 'addy' | 'firefox' | 'fastmail' | 'forwardemail';

export type AliasSettings =
    | { type: 'service'; service: AliasServiceId; token: string; domain?: string }
    | { type: 'plus'; email: string }
    | { type: 'catchall'; domain: string }
    | { type: 'word' };

/** What the UI gets: tokens never leave the service worker */
export type AliasSettingsView = AliasSettings & { hasToken?: boolean };

type AliasRequest = { url: string; headers: Record<string, string>; body?: unknown };
type AliasContext = { domain: string; note: string; token: string; website: string; send: (request: AliasRequest) => Promise<any> };

type AliasService = {
    label: string;
    /** Only these URLs are reachable (a trailing `/` allows what is below) */
    connect: string;
    /** Where to get the token */
    help: string;
    url: string;
    domain?: string /** placeholder, when a domain is required */;
    create: (context: AliasContext) => Promise<string | undefined>;
};

const bearer = (token: string) => ({ Authorization: `Bearer ${token}` });
const MASKED_EMAIL = 'https://www.fastmail.com/dev/maskedemail';

export const DUCKDUCKGO_API = 'https://quack.duckduckgo.com/api/email/addresses';

export const ALIAS_SERVICES: Record<AliasServiceId, AliasService> = {
    duckduckgo: {
        label: 'DuckDuckGo',
        connect: DUCKDUCKGO_API,
        help: 'The easiest way is the "Connect DuckDuckGo" button.',
        url: 'https://duckduckgo.com/email/settings/autofill',
        create: async ({ send, token }) => {
            const { address } = await send({ url: DUCKDUCKGO_API, headers: bearer(token) });
            return address && `${address}@duck.com`;
        },
    },
    simplelogin: {
        label: 'SimpleLogin (Proton)',
        connect: 'https://app.simplelogin.io/api/alias/random/new',
        help: 'Create an API key in your SimpleLogin account.',
        url: 'https://app.simplelogin.io/dashboard/api_key',
        create: async ({ note, send, token, website }) => {
            const query = website ? `?hostname=${encodeURIComponent(website)}` : '';
            const url = `https://app.simplelogin.io/api/alias/random/new${query}`;
            return (await send({ url, headers: { Authentication: token }, body: { note } })).alias;
        },
    },
    addy: {
        label: 'addy.io',
        connect: 'https://app.addy.io/api/v1/aliases',
        help: 'Create an API key in the settings of your addy.io account.',
        url: 'https://app.addy.io/settings/api',
        domain: 'anonaddy.me',
        create: async ({ domain, note, send, token }) => {
            const headers = { ...bearer(token), 'X-Requested-With': 'XMLHttpRequest' };
            const body = { domain, description: note };
            return (await send({ url: 'https://app.addy.io/api/v1/aliases', headers, body })).data?.email;
        },
    },
    firefox: {
        label: 'Firefox Relay',
        connect: 'https://relay.firefox.com/api/v1/relayaddresses/',
        help: 'Copy the API key from the settings of your Firefox Relay account.',
        url: 'https://relay.firefox.com/accounts/settings/',
        create: async ({ note, send, token, website }) => {
            const body = { enabled: true, generated_for: website, description: note.slice(0, 64) };
            const url = 'https://relay.firefox.com/api/v1/relayaddresses/';
            return (await send({ url, headers: { Authorization: `Token ${token}` }, body })).full_address;
        },
    },
    fastmail: {
        label: 'Fastmail',
        connect: 'https://api.fastmail.com/jmap/',
        help: 'In Privacy & Security → Manage API tokens, create a token with only "Masked Email", and without "Read-only access".',
        url: 'https://app.fastmail.com/settings/security/tokens',
        create: async ({ send, token, website }) => {
            const headers = bearer(token);
            const session = await send({ url: 'https://api.fastmail.com/jmap/session', headers });
            const accountId = session.primaryAccounts?.[MASKED_EMAIL];
            if (!accountId) throw new Error('This Fastmail token does not have access to "Masked Email".');

            const alias = { state: 'enabled', description: website, forDomain: website && `https://${website}`, emailPrefix: '' };
            const body = {
                using: [MASKED_EMAIL, 'urn:ietf:params:jmap:core'],
                methodCalls: [['MaskedEmail/set', { accountId, create: { alias } }, '0']],
            };
            const [, result] = (await send({ url: 'https://api.fastmail.com/jmap/api/', headers, body })).methodResponses?.[0] ?? [];
            const error = result?.notCreated?.alias?.description ?? result?.description;
            if (error) throw new Error(`Fastmail: ${error}`);
            return result?.created?.alias?.email;
        },
    },
    forwardemail: {
        label: 'Forward Email',
        connect: 'https://api.forwardemail.net/v1/domains/',
        help: 'Copy the API token from My Account → Security.',
        url: 'https://forwardemail.net/my-account/security',
        domain: 'hideaddress.net',
        create: async ({ domain, note, send, token, website }) => {
            const url = `https://api.forwardemail.net/v1/domains/${encodeURIComponent(domain)}/aliases`;
            const headers = { Authorization: `Basic ${btoa(`${token}:`)}` };
            const { name } = await send({ url, headers, body: { labels: website, description: note } });
            return name && `${name}@${domain}`;
        },
    },
};

export const ALIAS_LABELS: Record<Exclude<AliasSettings['type'], 'service'>, string> = {
    plus: 'Plus addressing',
    catchall: 'Catch-all address',
    word: 'Random username',
};

export const getAliasLabel = (settings: AliasSettings): string =>
    settings.type === 'service' ? ALIAS_SERVICES[settings.service].label : ALIAS_LABELS[settings.type];

const isEmail = (value: unknown): value is string => typeof value === 'string' && /^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/.test(value);

/** Tolerates a copied header: `authorization: Bearer abc` */
export const parseToken = (value: string) => value.trim().replace(/^(authorization:)?\s*(bearer|token)\s+/i, '');

const parseDomain = (value: string | undefined) => {
    const domain = (value ?? '').trim().replace(/^@/, '').toLowerCase();
    if (!/^([a-z0-9-]+\.)+[a-z0-9-]{2,}$/.test(domain)) throw new Error('Enter a valid domain, such as example.com.');
    return domain;
};

/** Throws a message for the user when something is missing */
export const parseAliasSettings = (settings: AliasSettings): AliasSettings => {
    switch (settings.type) {
        case 'service': {
            const service = Object.hasOwn(ALIAS_SERVICES, settings.service) && ALIAS_SERVICES[settings.service];
            if (!service) throw new Error('Unknown service.');
            const token = parseToken(settings.token);
            /** Anything else is not valid in a header */
            if (!/^[\x21-\x7e]+$/.test(token)) throw new Error('Enter a valid API token.');
            const domain = service.domain ? parseDomain(settings.domain) : undefined;
            return { type: 'service', service: settings.service, token, domain };
        }
        case 'plus': {
            const email = settings.email.trim();
            if (!isEmail(email)) throw new Error('Enter a valid email address.');
            return { type: 'plus', email };
        }
        case 'catchall':
            return { type: 'catchall', domain: parseDomain(settings.domain) };
        case 'word':
            return { type: 'word' };
    }
};

/** 32 characters: `& 31` is not biased */
const randomChars = (length: number) =>
    [...crypto.getRandomValues(new Uint8Array(length))].map((byte) => 'abcdefghijkmnpqrstuvwxyz23456789'[byte & 31]).join('');

const parseHostname = (website = '') => {
    try {
        return new URL(website.includes('://') ? website : `https://${website}`).hostname;
    } catch {
        return '';
    }
};

const createSend =
    (label: string, fetcher: typeof fetch): AliasContext['send'] =>
    async ({ url, headers, body }) => {
        const response = await fetcher(url, {
            method: url.endsWith('/session') ? 'GET' : 'POST',
            body: body ? JSON.stringify(body) : undefined,
            cache: 'no-store',
            credentials: 'omit',
            headers: { Accept: 'application/json', ...(body ? { 'Content-Type': 'application/json' } : {}), ...headers },
            redirect: 'error',
            referrerPolicy: 'no-referrer',
            signal: AbortSignal.timeout(20_000),
        }).catch(() => {
            throw new Error(`${label} could not be reached. Check your connection.`);
        });

        const data = await response.json().catch(() => undefined);
        if (response.ok && data) return data;

        const detail = [data?.error, data?.message, data?.detail].find((value) => typeof value === 'string');
        if (response.status === 401 || (response.status === 403 && !detail)) throw new Error(`${label} did not accept your API token.`);
        throw new Error(`${label}: ${(detail ?? `error ${response.status}`).slice(0, 200)}`);
    };

export const generateAlias = async (
    settings: AliasSettings,
    { fetcher = fetch, randomWord, website: url }: { fetcher?: typeof fetch; randomWord: () => string; website?: string }
): Promise<string> => {
    switch (settings.type) {
        case 'service': {
            const { create, label } = ALIAS_SERVICES[settings.service];
            const { domain = '', token } = settings;
            const website = parseHostname(url);
            const note = `${website ? `Website: ${website}. ` : ''}Generated by BitPass.`;
            const alias = await create({ domain, note, send: createSend(label, fetcher), token, website });
            if (!isEmail(alias)) throw new Error(`${label} sent an unexpected answer.`);
            return alias;
        }
        case 'plus': {
            const at = settings.email.lastIndexOf('@');
            const user = settings.email.slice(0, at);
            return `${user}${user.includes('+') ? '' : '+'}${randomChars(8)}${settings.email.slice(at)}`;
        }
        case 'catchall':
            return `${randomChars(8)}@${settings.domain}`;
        case 'word':
            return randomWord();
    }
};
