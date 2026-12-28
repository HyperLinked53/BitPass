import setupWasm from 'argon2id/lib/setup.js';
import { readFileSync } from 'fs';
import { createRequire } from 'module';

import { decryptExport, isEncryptedExport, parseExport, suggestLogin } from './authenticator';

/** Written by Proton's own code (`export_entries_with_password`), with made-up secrets */
const PASSWORD = 'Exp0rt pässword';
const ENCRYPTED =
    '{"version":1,"salt":"EgEhDTZuKg2WbN9IEdXKEg==","content":"371ZXJJGCEPfpBYymg73JSOYWOPX9UJ3ciaHqLP7dWRS50Yw6AeuRjoZc8XHwomuoMwltNNh/BGP5ZOQW9HefzzKuMnZVPQig6WKx296meP/1AFesPBjKwlNruQxwHVF1SW8uNi7UWVP37itr2I2c2WUVbC2/X0zZ+fO5RiEcG3zHfw2mOOw2BopjtI+HYdbybW81wJfD68DOhjAU1b7ozJVPVwAStKD4IKirCTUA2XnA2uatNfoeLvoGnQrKh7XkAhstKVK9KS4ai5n0pT9ElTxjEpQkWP8I7eEDG8z9J7RrCDxqNgE5YjsedVAY+kHxPmW74PRDcAPo3xnRMhI04NWV4DOrLo3htRL6IG5zQFAgOSBsn+vjlf8IUt7OOzUVXW1DJ/xmqzoCWlE0v3spMLIbAajHb1m6qLcg8OHTCv0a4888Lhlyz5kV2aanUoJrOQvVp2gWz0AwtjRLxdvjlrMcnxsKz1ZWATzmDL9XBoSGz7s5PQSv2I02kzxZwBDHkzetSKd9vpZnVBxParnrMTY2W3K1Em/NnTj0aWXi784L4ygPPS2qTjSQazgB+rRtxZdI/mpW2yuzkk93hk1ILdOc0L1jg4SGQGrWDPtO4E4nTSc/+A5H+Ay6w02m7qUi++0SMzN6vlbhrWS+gIk3D8yqcxRzeegxrNTRWHTDv76u+PzmecAdjq9tq6UJHPzdczyaTPNQJRXl69/ZmKtu5/nvt1vckPtZ0zQvHJwtOHE4HtaorbmrTcuLNAQfLvxKl1QSNl+y7VZPBp58f4+qdlmzAtEo8rzNZlnJR2cJq9WTsxytp/0eFYfgnK4/7c9nFx4JIDsIpZIDIAxXtNL4kqAO1JPyWwcBN40btyj2eLbzRM+jHdPbdNmUty3yZndFT7FCCsXZp+qr3vMNpLB5pJFpsTD415QCqF51atxnyVa2xAdr7fdjfMOZvCxqfqQ4PxMjLYjdWFMSNXi5zY/YDqBdYDWPvSLl78GUZ1IDmhtUsUusabpXHXrB9RTXY9hzUjc6yzlD7VNzfrQKYsgWWRRA6Vr6AgX8xlMO1MloD/qJBqDKSmdzUm8GDRxkOSFBRaOdPVCAeGCO0g7sEbZioBW0rvtpe9kZiGsx5pYnJIDHeAAQGf44svxsubiuZGerX8bCQ=="}';

const wasm = (name: string) => (imports: WebAssembly.Imports) =>
    WebAssembly.instantiate(readFileSync(createRequire(import.meta.url).resolve(`argon2id/dist/${name}`)), imports) as any;
const load = () => setupWasm(wasm('simd.wasm'), wasm('no-simd.wasm'));

describe('Proton Authenticator export', () => {
    test('reads an encrypted export', async () => {
        expect(isEncryptedExport(ENCRYPTED)).toBe(true);
        const file = await decryptExport(ENCRYPTED, PASSWORD, load);
        expect(isEncryptedExport(file)).toBe(false);

        const { entries, skipped } = parseExport(file);
        expect(skipped).toEqual(['Steam']);
        expect(entries.map(({ service, account }) => [service, account])).toEqual([
            ['GitHub', 'alice-dev'],
            ['Test Site', 'me@example.com'],
            ['Unknown + Co', 'nobody'],
        ]);
        expect(entries[0].totpUri).toContain('secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
        expect(entries[1].totpUri).toMatch(/algorithm=SHA256&digits=8&period=60/);
    });

    test('rejects a wrong password and other files', async () => {
        await expect(decryptExport(ENCRYPTED, 'nope', load)).rejects.toThrow('Wrong password');
        ['', 'null', '[]', '{}', '{"version":1}', '{"version":2,"entries":[]}'].forEach((file) =>
            expect(() => parseExport(file)).toThrow('not a Proton Authenticator export')
        );
    });

    test('skips what cannot be a TOTP code', () => {
        const uris = ['otpauth://hotp/a?secret=GEZDGNBV&counter=1', 'https://example.com', 'otpauth://totp/a?secret=', undefined];
        const entries = [null, {}, ...uris.map((uri) => ({ content: { uri, entry_type: 'Totp', name: 'a' } }))];
        const result = parseExport(JSON.stringify({ version: 1, entries }));
        expect(result.entries).toEqual([]);
        expect(result.skipped.length).toBe(entries.length);
    });

    test('only suggests a login when there is no doubt', () => {
        const login = (id: string, name: string, url: string, ...userIdentifiers: string[]) => ({ id, name, urls: [url], userIdentifiers });
        const suggest = (service: string, account: string, ...logins: ReturnType<typeof login>[]) =>
            suggestLogin({ service, account, name: '', totpUri: '' }, logins)?.id;

        const alice = login('1', 'Work', 'https://github.com/login', 'alice');
        const bob = login('2', 'GitHub', 'https://github.com', 'bob');
        const anonymous = login('3', 'GitHub', 'https://github.com');

        expect(suggest('GitHub', 'Alice', alice, bob)).toBe('1');
        expect(suggest('github.com', 'bob', alice, bob)).toBe('2');
        expect(suggest('GitHub', 'someone@else.com', alice)).toBeUndefined();
        expect(suggest('GitHub', 'GitHub', alice, bob)).toBeUndefined();
        expect(suggest('GitHub', 'GitHub', alice)).toBe('1');
        expect(suggest('GitHub', 'someone@else.com', anonymous)).toBe('3');
        expect(suggest('GitHub', 'alice', alice, { ...alice, id: '4' })).toBeUndefined();
        expect(suggest('Hub', 'alice', alice)).toBeUndefined();
    });
});
