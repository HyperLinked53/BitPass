import type { Fido2CredentialFullView, Fido2CredentialView } from '@bitwarden/sdk-internal';

import type { Passkey } from '@proton/pass/types/protobuf/item-v1';

/** Converts passkeys between Bitwarden's format (base64url PKCS#8 + metadata) and the
 * MessagePack structure Pass' Rust core signs with. Reusing the Rust core keeps its
 * RP ID / origin validation instead of re-implementing WebAuthn here. */

const b64u = { alphabet: 'base64url', omitPadding: true } as const;
const toB64u = (bytes: Uint8Array) => bytes.toBase64(b64u);
const fromB64u = (value: string) => Uint8Array.fromBase64(value, { alphabet: 'base64url' }) as Uint8Array<ArrayBuffer>;

type Pack = null | number | string | Pack[] | { [key: string]: Pack };

const pack = (value: Pack): number[] => {
    const size = (length: number, fix: number, fixMax: number, wide: number) =>
        length <= fixMax ? [fix | length] : [wide, length >> 8, length & 0xff];

    if (value === null) return [0xc0];
    if (typeof value === 'number') {
        if (value < 0) return [value & 0xff];
        if (value < 0x80) return [value];
        if (value < 0x100) return [0xcc, value];
        return [0xce, (value >>> 24) & 0xff, (value >>> 16) & 0xff, (value >>> 8) & 0xff, value & 0xff];
    }
    if (typeof value === 'string') {
        const bytes = new TextEncoder().encode(value);
        return [...size(bytes.length, 0xa0, 31, 0xda), ...bytes];
    }
    if (Array.isArray(value)) return [...size(value.length, 0x90, 15, 0xdc), ...value.flatMap(pack)];
    const entries = Object.entries(value);
    return [...size(entries.length, 0x80, 15, 0xde), ...entries.flatMap(([k, v]) => [...pack(k), ...pack(v)])];
};

const unpack = (bytes: Uint8Array): any => {
    let at = 0;
    const uint = (n: number) => {
        let out = 0;
        while (n--) out = out * 256 + bytes[at++];
        return out;
    };
    const str = (n: number) => new TextDecoder().decode(bytes.slice(at, (at += n)));
    const arr = (n: number) => Array.from({ length: n }, read);
    const map = (n: number) => Object.fromEntries(Array.from({ length: n }, () => [read(), read()]));

    function read(): any {
        const tag = uint(1);
        if (tag < 0x80) return tag;
        if (tag < 0x90) return map(tag & 0x0f);
        if (tag < 0xa0) return arr(tag & 0x0f);
        if (tag < 0xc0) return str(tag & 0x1f);
        if (tag >= 0xe0) return tag - 0x100;
        switch (tag) {
            case 0xc0:
                return null;
            case 0xc2:
                return false;
            case 0xc3:
                return true;
            case 0xcc:
                return uint(1);
            case 0xcd:
                return uint(2);
            case 0xce:
                return uint(4);
            case 0xd0:
                return (uint(1) << 24) >> 24;
            case 0xd9:
                return str(uint(1));
            case 0xda:
                return str(uint(2));
            case 0xdc:
                return arr(uint(2));
            case 0xdd:
                return arr(uint(4));
            case 0xde:
                return map(uint(2));
            default:
                throw new Error(`Unsupported passkey encoding (0x${tag.toString(16)})`);
        }
    }

    return read();
};

const ES256 = { name: 'ECDSA', namedCurve: 'P-256' } as const;
/** `iana::EllipticCurve::P_256` as the little-endian i128 the Rust core serializes */
const P256_CURVE = [1, ...Array(15).fill(0)];
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Bitwarden stores 16 byte credential IDs as GUIDs, and any other as `b64.<base64url>` */
export const credentialIdToBytes = (id: string): Uint8Array<ArrayBuffer> => {
    if (id.startsWith('b64.')) return fromB64u(id.slice(4));
    if (!UUID.test(id)) throw new Error('Invalid passkey credential ID');
    return Uint8Array.fromHex(id.replaceAll('-', '')) as Uint8Array<ArrayBuffer>;
};

export const bytesToCredentialId = (bytes: Uint8Array): string =>
    bytes.length === 16
        ? bytes.toHex().replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, '$1-$2-$3-$4-$5')
        : `b64.${toB64u(bytes)}`;

/** Display form: deliberately without `content`, so that private keys are not
 * copied to the store and to every popup. They are resolved on sign-in only. */
export const passkeyToPass = (key: Fido2CredentialView): Passkey => {
    const handle = key.userHandle ? fromB64u(key.userHandle) : new Uint8Array();
    return {
        keyId: key.credentialId,
        content: new Uint8Array(),
        domain: key.rpId,
        rpId: key.rpId,
        rpName: key.rpName ?? key.rpId,
        userName: key.userName ?? '',
        userDisplayName: key.userDisplayName ?? '',
        userId: handle,
        userHandle: handle,
        createTime: Math.floor(Date.parse(key.creationDate) / 1000) || 0,
        note: '',
        credentialId: credentialIdToBytes(key.credentialId),
    };
};

/** Signing material for the Rust core */
export const passkeyToRust = async (key: Fido2CredentialView): Promise<Uint8Array<ArrayBuffer>> => {
    if (key.keyCurve !== ES256.namedCurve) throw new Error(`Unsupported passkey curve ${key.keyCurve}`);

    const privateKey = await crypto.subtle.importKey('pkcs8', fromB64u(key.keyValue), ES256, true, ['sign']);
    const { x, y, d } = await crypto.subtle.exportKey('jwk', privateKey);
    const int = (c: number) => ({ t: 'int', c });
    const param = (id: number, value: string) => [int(id), { t: 'bytes', c: [...fromB64u(value)] }];

    const content = pack({
        key: {
            kty: { t: 'assign', c: 'EC2' },
            kid: [],
            alg: { t: 'assign', c: 'ES256' },
            kops: [],
            biv: [],
            par: [[int(-1), { t: 'int', c: { inner: P256_CURVE } }], param(-2, x!), param(-3, y!), param(-4, d!)],
        },
        cid: [...credentialIdToBytes(key.credentialId)],
        rid: key.rpId,
        uhd: key.userHandle ? [...fromB64u(key.userHandle)] : null,
        cnt: Number(key.counter) || null,
        ext: { hmac_secret: null },
        udn: key.userDisplayName ?? null,
        un: key.userName ?? null,
    });

    return new Uint8Array(pack({ c: content, v: 1 }));
};

/** Converts a passkey freshly generated by the Rust core */
export const passkeyFromPass = async (passkey: Passkey): Promise<Fido2CredentialFullView> => {
    const { key } = unpack(new Uint8Array(unpack(passkey.content).c));
    const param = (id: number) => toB64u(new Uint8Array(key.par.find(([k]: any) => k.c === id)[1].c));
    const jwk = { kty: 'EC', crv: 'P-256', x: param(-2), y: param(-3), d: param(-4), ext: true };
    const privateKey = await crypto.subtle.importKey('jwk', jwk, ES256, true, ['sign']);
    const handle = passkey.userHandle.length ? passkey.userHandle : passkey.userId;

    return {
        credentialId: bytesToCredentialId(passkey.credentialId),
        keyType: 'public-key',
        keyAlgorithm: ES256.name,
        keyCurve: ES256.namedCurve,
        keyValue: toB64u(new Uint8Array(await crypto.subtle.exportKey('pkcs8', privateKey))),
        rpId: passkey.rpId || passkey.domain,
        rpName: passkey.rpName,
        userHandle: toB64u(handle),
        userName: passkey.userName,
        userDisplayName: passkey.userDisplayName,
        counter: '0',
        discoverable: 'true',
        creationDate: new Date(passkey.createTime * 1000).toISOString(),
    };
};

const PROTON_AAGUID = [...new TextEncoder().encode('ProtonPassProton')];
const BITWARDEN_AAGUID = [...Uint8Array.fromHex('d548826e79b4db40a3d811116f7e8349')];

/** Sites show the authenticator's name from its AAGUID. The attestation format is `none`,
 * so nothing signs these bytes: name Bitwarden, which is where the passkey is stored. */
export const withBitwardenAaguid = (data: number[]): number[] => {
    const at = data.findIndex((_, i) => PROTON_AAGUID.every((byte, j) => data[i + j] === byte));
    return at < 0 ? data : [...data.slice(0, at), ...BITWARDEN_AAGUID, ...data.slice(at + 16)];
};

/** Signature counter of a WebAuthn authenticator data buffer */
export const readCounter = (authenticatorData: number[]): number =>
    new DataView(new Uint8Array(authenticatorData).buffer).getUint32(33);
