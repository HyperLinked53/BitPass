import type { AliasServiceId, AliasSettings } from './aliases';
import { ALIAS_SERVICES, generateAlias, parseAliasSettings } from './aliases';
import { readDuckDuckGoToken } from './duckduckgo';

const randomWord = () => 'word12345';

/** `answers`: status and body of each request */
const generate = async (settings: AliasSettings, answers: [number, unknown][] = [], website = 'https://shop.example.com/signup?x=1') => {
    const requests: { url: string; method: string; headers: Headers; body: any }[] = [];
    const fetcher = (async (url: string, { method, headers, body }: any) => {
        requests.push({ url, method, headers: new Headers(headers), body: body && JSON.parse(body) });
        const [status, data] = answers[requests.length - 1];
        return typeof data === 'string' ? new Response(data, { status }) : Response.json(data, { status });
    }) as typeof fetch;
    const result = await generateAlias(parseAliasSettings(settings), { fetcher, randomWord, website }).catch((err) => err.message);
    return { requests, result };
};
const service = (id: AliasServiceId, token = 'tok', domain?: string): AliasSettings => ({ type: 'service', service: id, token, domain });

/** The CSP rule for paths */
const isAllowed = (url: string) => {
    const { origin, pathname } = new URL(url);
    return Object.values(ALIAS_SERVICES).some(({ connect }) =>
        connect.endsWith('/') ? `${origin}${pathname}`.startsWith(connect) : `${origin}${pathname}` === connect
    );
};

describe('email alias services', () => {
    test('DuckDuckGo', async () => {
        const { requests, result } = await generate(service('duckduckgo', ' authorization: Bearer abc-123 '), [[201, { address: 'x7y8z9' }]]);
        expect(result).toBe('x7y8z9@duck.com');
        expect(requests).toEqual([
            { url: 'https://quack.duckduckgo.com/api/email/addresses', method: 'POST', headers: expect.any(Headers), body: undefined },
        ]);
        expect(requests[0].headers.get('Authorization')).toBe('Bearer abc-123');
        /** Nothing about the website */
        expect(JSON.stringify([requests, [...requests[0].headers]])).not.toContain('example.com');
    });

    test.each<[AliasServiceId, string | undefined, [number, unknown][], string, string]>([
        ['simplelogin', undefined, [[201, { alias: 'a.b@slmail.me' }]], 'a.b@slmail.me', 'tok'],
        ['addy', '@AnonAddy.me', [[201, { data: { email: 'q@anonaddy.me' } }]], 'q@anonaddy.me', 'Bearer tok'],
        ['firefox', undefined, [[201, { full_address: 'z@mozmail.com' }]], 'z@mozmail.com', 'Token tok'],
        ['forwardemail', 'hideaddress.net', [[200, { name: 'n1' }]], 'n1@hideaddress.net', `Basic ${btoa('tok:')}`],
        [
            'fastmail',
            undefined,
            [
                [200, { primaryAccounts: { 'https://www.fastmail.com/dev/maskedemail': 'u1' } }],
                [200, { methodResponses: [['MaskedEmail/set', { created: { alias: { email: 'm@fastmail.com' } } }, '0']] }],
            ],
            'm@fastmail.com',
            'Bearer tok',
        ],
    ])('%s', async (id, domain, answers, expected, auth) => {
        const { requests, result } = await generate(service(id, 'tok', domain), answers);
        expect(result).toBe(expected);
        requests.forEach(({ headers, url }) => {
            expect(headers.get('Authorization') ?? headers.get('Authentication')).toBe(auth);
            expect(isAllowed(url)).toBe(true);
        });
        /** The site's name only: not the page which was visited */
        expect(JSON.stringify(requests)).toContain('shop.example.com');
        expect(JSON.stringify(requests)).not.toContain('signup');
    });

    test('failures are explained, and never fill in a wrong address', async () => {
        const duck = service('duckduckgo');
        expect((await generate(duck, [[401, {}]])).result).toBe('DuckDuckGo did not accept your API token.');
        expect((await generate(duck, [[403, '']])).result).toBe('DuckDuckGo did not accept your API token.');
        expect((await generate(duck, [[201, {}]])).result).toBe('DuckDuckGo sent an unexpected answer.');
        expect((await generate(duck, [[201, '<html>']])).result).toBe('DuckDuckGo: error 201');
        expect((await generate(duck, [[201, { address: 'a b' }]])).result).toBe('DuckDuckGo sent an unexpected answer.');
        expect((await generate(service('simplelogin'), [[400, { error: 'Limit reached' }]])).result).toBe('SimpleLogin (Proton): Limit reached');
        expect((await generate(service('fastmail'), [[200, {}]])).result).toMatch('Masked Email');
    });

    test('without a service', async () => {
        expect((await generate({ type: 'plus', email: 'me@example.com' })).result).toMatch(/^me\+[a-z2-9]{8}@example\.com$/);
        expect((await generate({ type: 'plus', email: 'me+a@example.com' })).result).toMatch(/^me\+a[a-z2-9]{8}@example\.com$/);
        expect((await generate({ type: 'catchall', domain: 'example.com' })).result).toMatch(/^[a-z2-9]{8}@example\.com$/);
        expect((await generate({ type: 'word' })).result).toBe('word12345');
    });

    test('refuses invalid settings', () => {
        const invalid: any[] = [
            service('duckduckgo', ''),
            service('duckduckgo', 'a\nb'),
            service('addy', 'tok', 'not a domain'),
            service('forwardemail', 'tok', '../evil.com'),
            service('constructor' as any),
            { type: 'plus', email: 'me' },
            { type: 'catchall', domain: '' },
        ];
        invalid.forEach((settings) => expect(() => parseAliasSettings(settings)).toThrow());
    });

    test('only DuckDuckGo itself can provide the token', () => {
        const requestHeaders = [{ name: 'Authorization', value: 'Bearer abc' }];
        expect(readDuckDuckGoToken({ initiator: 'https://duckduckgo.com', requestHeaders })).toBe('abc');
        expect(readDuckDuckGoToken({ initiator: 'https://evil.com', requestHeaders })).toBeUndefined();
        expect(readDuckDuckGoToken({ requestHeaders })).toBeUndefined();
        expect(readDuckDuckGoToken({ initiator: 'https://duckduckgo.com', requestHeaders: [] })).toBeUndefined();
    });
});
