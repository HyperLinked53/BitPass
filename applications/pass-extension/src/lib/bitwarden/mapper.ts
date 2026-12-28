import type { CipherView, FieldView, IdentityView, LoginUriView, LoginView, SshKeyView } from '@bitwarden/sdk-internal';

import { parseOTPValue } from '@proton/pass/lib/otp/otp';
import type { ItemType, SafeProtobufExtraField, SafeProtobufItem } from '@proton/pass/types/protobuf';
import { AutofillMode } from '@proton/pass/types/protobuf';
import { Timestamp } from '@proton/pass/types/protobuf/google/protobuf/timestamp';
import type { AutofillUrl, ItemIdentity } from '@proton/pass/types/protobuf/item-v1';
import { validateEmailAddress } from '@proton/shared/lib/helpers/email';

import { bytesToCredentialId, passkeyFromPass, passkeyToPass } from './passkey';

/** Maps decrypted Bitwarden ciphers to Pass items and back.
 *
 * `applyPassItem` never rebuilds a cipher from a Pass item: it compares the edited item with
 * what was shown, and only writes what the user changed. Anything Pass cannot represent
 * (linked fields, app URIs, attachments, re-prompt, other passkeys..) is left as it was. */

/** Mirrors of the SDK enums: importing them would pull the SDK's runtime */
export const CipherType = { Login: 1, SecureNote: 2, Card: 3, Identity: 4, SshKey: 5 } as const;
export const FieldType = { Text: 0, Hidden: 1, Boolean: 2, Linked: 3 } as const;
export const UriMatch = { Domain: 0, Host: 1, StartsWith: 2, Exact: 3, RegularExpression: 4, Never: 5 } as const;

const MAX_HISTORY = 5;

export class UnsupportedItemError extends Error {
    name = 'UnsupportedItemError';
}

type Extra = SafeProtobufExtraField;

const text = (fieldName: string, content = ''): Extra => ({
    fieldName,
    content: { oneofKind: 'text', text: { content } },
});

const hidden = (fieldName: string, content = ''): Extra => ({
    fieldName,
    content: { oneofKind: 'hidden', hidden: { content } },
});

/* ------------------------------------------------------------------ custom fields */

const extraValue = ({ content }: Extra): string => {
    switch (content.oneofKind) {
        case 'text':
            return content.text.content;
        case 'hidden':
            return content.hidden.content;
        case 'totp':
            return content.totp.totpUri;
        case 'timestamp':
            const { timestamp } = content.timestamp;
            return timestamp ? Timestamp.toDate(timestamp).toISOString().split('T')[0] : '';
    }
};

const fieldToExtra = ({ name, value, type }: FieldView): Extra | null => {
    switch (type) {
        case FieldType.Text:
            return text(name || 'Text', value);
        case FieldType.Boolean:
            return text(name || 'Checkbox', value ?? 'false');
        case FieldType.Hidden:
            return value?.startsWith('otpauth://')
                ? { fieldName: name || 'TOTP', content: { oneofKind: 'totp', totp: { totpUri: value } } }
                : hidden(name || 'Hidden', value);
        default:
            return null; /* linked fields hold no value of their own */
    }
};

const isSecretExtra = ({ content }: Extra) => content.oneofKind === 'hidden' || content.oneofKind === 'totp';
const sameExtra = (a: Extra, b: Extra) =>
    a.fieldName === b.fieldName && isSecretExtra(a) === isSecretExtra(b) && extraValue(a) === extraValue(b);

const patchFields = (fields: FieldView[] = [], next: Extra[]): FieldView[] | undefined => {
    const shown = fields.map(fieldToExtra);
    const used = new Set<number>();

    const claim = (predicate: (extra: Extra) => boolean) => {
        const idx = shown.findIndex((extra, i) => extra && !used.has(i) && predicate(extra));
        if (idx >= 0) used.add(idx);
        return idx >= 0 ? fields[idx] : undefined;
    };

    /** Unchanged fields are claimed first and kept verbatim */
    const unchanged = next.map((extra) => claim((other) => sameExtra(other, extra)));

    const patched = next.map((extra, i): FieldView => {
        if (unchanged[i]) return unchanged[i];
        const original = claim(({ fieldName }) => fieldName === extra.fieldName);
        const value = extraValue(extra);
        const isBoolean = original?.type === FieldType.Boolean && /^(true|false)$/.test(value);

        return {
            name: original ? original.name : extra.fieldName,
            value,
            type: isSecretExtra(extra) ? FieldType.Hidden : isBoolean ? FieldType.Boolean : FieldType.Text,
        } as FieldView;
    });

    fields.forEach((field, i) => {
        if (field.type === FieldType.Linked) patched.splice(Math.min(i, patched.length), 0, field);
    });

    return patched.length > 0 || fields.length > 0 ? patched : undefined;
};

/* ------------------------------------------------------------------ login */

const SCHEME = /^[a-z][a-z\d+.-]*:\/\//i;

const MATCH_TO_MODE: Record<number, AutofillMode> = {
    [UriMatch.Domain]: AutofillMode.Default,
    [UriMatch.Host]: AutofillMode.Exact,
    [UriMatch.StartsWith]: AutofillMode.StartWith,
    [UriMatch.Exact]: AutofillMode.ExactPath,
    [UriMatch.RegularExpression]: AutofillMode.RegularExpression,
    [UriMatch.Never]: AutofillMode.Never,
};

const uriToPass = ({ uri, match }: LoginUriView): AutofillUrl | null => {
    if (!uri) return null;
    const mode = MATCH_TO_MODE[match ?? UriMatch.Domain] ?? AutofillMode.Never;
    if (mode === AutofillMode.RegularExpression) return { url: uri, mode };
    if (!SCHEME.test(uri)) return { url: `https://${uri}`, mode };
    /** `androidapp://` & co. mean nothing to a browser: kept, not shown */
    return /^https?:/i.test(uri) ? { url: uri, mode } : null;
};

const modeToMatch = (mode: AutofillMode): LoginUriView['match'] => {
    if (mode === AutofillMode.Default) return undefined;
    const match = Object.entries(MATCH_TO_MODE).find(([, value]) => value === mode)?.[0];
    if (match === undefined) throw new UnsupportedItemError('Bitwarden has no wildcard URL matching: use a regular expression.');
    return Number(match);
};

const patchUris = (uris: LoginUriView[] = [], next: AutofillUrl[]): LoginUriView[] => {
    const shown = uris.map(uriToPass);
    if (JSON.stringify(shown.filter(Boolean)) === JSON.stringify(next)) return uris;

    const used = new Set<number>();
    const patched = next.map(({ url, mode }): LoginUriView => {
        const idx = shown.findIndex((u, i) => u && !used.has(i) && u.url === url && u.mode === mode);
        if (idx < 0) return { uri: url, match: modeToMatch(mode) };
        used.add(idx);
        return uris[idx];
    });

    return patched.concat(uris.filter((_, i) => !shown[i]));
};

const totpToPass = ({ totp }: LoginView, name: string): string =>
    /** `steam://` is not supported by Pass: kept, not shown */
    !totp || totp.startsWith('steam://') ? '' : parseOTPValue(totp, { label: name || undefined });

/* ------------------------------------------------------------------ card */

const CARD_PIN = 'PIN';
const isCardPin = ({ name, type }: FieldView) => type === FieldType.Hidden && name === CARD_PIN;

const expiryToPass = (month?: string, year?: string) =>
    month && year ? `${year.length === 2 ? `20${year}` : year}-${month.padStart(2, '0')}` : '';

/** Same patterns as Bitwarden's `CardView.getCardBrandByPatterns` */
export const getCardBrand = (number: string): string | undefined => {
    if (/^4/.test(number)) return 'Visa';
    if (/^(5[1-5]\d{14}|2(22[1-9]\d{12}|2[3-9]\d{13}|[3-6]\d{14}|7[01]\d{13}|720\d{12}))$/.test(number)) return 'Mastercard';
    if (/^3[47]/.test(number)) return 'Amex';
    if (/^(6011|622(12[6-9]|1[3-9]\d|[2-8]\d{2}|9[01]\d|92[0-5]|64[4-9])|65)/.test(number)) return 'Discover';
    if (/^(36|30[0-5])/.test(number)) return 'Diners Club';
    if (/^35(2[89]|[3-8]\d)/.test(number)) return 'JCB';
};

/* ------------------------------------------------------------------ identity */

type StringKeys<T> = { [K in keyof T]-?: T[K] extends string | undefined ? K : never }[keyof T];

const IDENTITY_FIELDS: Partial<Record<StringKeys<ItemIdentity>, StringKeys<IdentityView>>> = {
    firstName: 'firstName',
    middleName: 'middleName',
    lastName: 'lastName',
    streetAddress: 'address1',
    floor: 'address2',
    city: 'city',
    stateOrProvince: 'state',
    zipOrPostalCode: 'postalCode',
    countryOrRegion: 'country',
    company: 'company',
    email: 'email',
    phoneNumber: 'phone',
    socialSecurityNumber: 'ssn',
    passportNumber: 'passportNumber',
    licenseNumber: 'licenseNumber',
};

/** Bitwarden fields without a Pass counterpart: shown as extra rows */
const IDENTITY_ROWS = [
    { label: 'Title', key: 'title', section: 'extraPersonalDetails' },
    { label: 'Username', key: 'username', section: 'extraPersonalDetails' },
    { label: 'Address line 3', key: 'address3', section: 'extraAddressDetails' },
] as const;

/** Pass fields without a Bitwarden counterpart: saved as custom text fields */
const IDENTITY_CUSTOM: Partial<Record<StringKeys<ItemIdentity>, string>> = {
    birthdate: 'Birthdate',
    gender: 'Gender',
    organization: 'Organization',
    county: 'County',
    website: 'Website',
    xHandle: 'X handle',
    secondPhoneNumber: 'Second phone number',
    linkedin: 'LinkedIn',
    reddit: 'Reddit',
    facebook: 'Facebook',
    yahoo: 'Yahoo',
    instagram: 'Instagram',
    jobTitle: 'Job title',
    personalWebsite: 'Personal website',
    workPhoneNumber: 'Work phone number',
    workEmail: 'Work email',
};

const keysOf = <T extends object>(obj: T) => Object.keys(obj) as (keyof T)[];

const identityToPass = (identity: IdentityView, fields: FieldView[]): ItemIdentity => {
    const out: any = { fullName: [identity.firstName, identity.middleName, identity.lastName].filter(Boolean).join(' ') };
    keysOf(IDENTITY_FIELDS).forEach((key) => (out[key] = identity[IDENTITY_FIELDS[key]!] ?? ''));

    const rest = [...fields];
    keysOf(IDENTITY_CUSTOM).forEach((key) => {
        const idx = rest.findIndex(({ type, name }) => type === FieldType.Text && name === IDENTITY_CUSTOM[key]);
        out[key] = idx < 0 ? '' : (rest.splice(idx, 1)[0].value ?? '');
    });

    const rows = (section: string) =>
        IDENTITY_ROWS.filter((row) => row.section === section && identity[row.key]).map(({ label, key }) =>
            text(label, identity[key])
        );

    const sectionFields = rest.map(fieldToExtra).filter((extra) => extra !== null);

    return {
        ...out,
        extraPersonalDetails: rows('extraPersonalDetails'),
        extraAddressDetails: rows('extraAddressDetails'),
        extraContactDetails: [],
        extraWorkDetails: [],
        extraSections: sectionFields.length ? [{ sectionName: 'Custom fields', sectionFields }] : [],
    };
};

/** ponytail: names of user-made identity sections are dropped, their fields are kept.
 * Bitwarden has a flat list of custom fields and nowhere to put them. */
const identityExtras = (identity: ItemIdentity) =>
    [
        ...identity.extraPersonalDetails,
        ...identity.extraAddressDetails,
        ...identity.extraContactDetails,
        ...identity.extraWorkDetails,
        ...identity.extraSections.flatMap((section) => section.sectionFields),
    ] as Extra[];

const patchIdentity = (base: CipherView, prev: ItemIdentity, next: ItemIdentity) => {
    const identity: IdentityView = { ...base.identity };
    keysOf(IDENTITY_FIELDS).forEach((key) => {
        if (prev[key] !== next[key]) identity[IDENTITY_FIELDS[key]!] = next[key] || undefined;
    });

    /** `fullName` is derived for display: only split it if it's the only name edited */
    const namesEdited = (['firstName', 'middleName', 'lastName'] as const).some((key) => prev[key] !== next[key]);
    if (prev.fullName !== next.fullName && !namesEdited) {
        const [first, ...others] = next.fullName.trim().split(/\s+/);
        identity.firstName = first || undefined;
        identity.lastName = others.pop();
        identity.middleName = others.join(' ') || undefined;
    }

    const extras = identityExtras(next);
    IDENTITY_ROWS.forEach(({ label, key }) => {
        const idx = extras.findIndex((extra) => extra.content.oneofKind === 'text' && extra.fieldName === label);
        identity[key] = idx < 0 ? undefined : extraValue(extras.splice(idx, 1)[0]) || undefined;
    });

    const custom = keysOf(IDENTITY_CUSTOM)
        .filter((key) => next[key])
        .map((key) => text(IDENTITY_CUSTOM[key]!, next[key]));

    return { identity, fields: patchFields(base.fields, [...custom, ...extras]) };
};

/* ------------------------------------------------------------------ cipher -> item */

const SSH_SECTION = 'Key details';

/** Read-only rendering of the cipher types that Pass has no form for */
const OTHER_TYPES = { bankAccount: 'Bank account', driversLicense: "Driver's license", passport: 'Passport' } as const;
const SENSITIVE = /number|pin|iban|swift/i;
const humanize = (key: string) => key.replace(/([A-Z])/g, ' $1').replace(/^./, (chr) => chr.toUpperCase());

const contentToPass = (view: CipherView): SafeProtobufItem['content']['content'] => {
    switch (view.type) {
        case CipherType.Login: {
            const login = view.login ?? {};
            const username = login.username ?? '';
            const isEmail = validateEmailAddress(username);
            return {
                oneofKind: 'login',
                login: {
                    itemEmail: isEmail ? username : '',
                    itemUsername: isEmail ? '' : username,
                    password: login.password ?? '',
                    urls: [],
                    autofillUrls: (login.uris ?? []).map(uriToPass).filter((url) => url !== null),
                    totpUri: totpToPass(login, view.name),
                    passkeys: (login.fido2Credentials ?? []).map(passkeyToPass),
                },
            };
        }
        case CipherType.SecureNote:
            return { oneofKind: 'note', note: {} };
        case CipherType.Card: {
            const card = view.card ?? {};
            return {
                oneofKind: 'creditCard',
                creditCard: {
                    cardholderName: card.cardholderName ?? '',
                    cardType: 0,
                    number: card.number ?? '',
                    verificationNumber: card.code ?? '',
                    expirationDate: expiryToPass(card.expMonth, card.expYear),
                    pin: view.fields?.find(isCardPin)?.value ?? '',
                },
            };
        }
        case CipherType.Identity:
            return { oneofKind: 'identity', identity: identityToPass(view.identity ?? {}, view.fields ?? []) };
        case CipherType.SshKey: {
            const { privateKey = '', publicKey = '', fingerprint } = view.sshKey ?? {};
            const sections = fingerprint
                ? [{ sectionName: SSH_SECTION, sectionFields: [text('Fingerprint', fingerprint)] }]
                : [];
            return { oneofKind: 'sshKey', sshKey: { privateKey, publicKey, sections } };
        }
        default:
            const sections = keysOf(OTHER_TYPES)
                .filter((key) => view[key])
                .map((key) => ({
                    sectionName: OTHER_TYPES[key],
                    sectionFields: Object.entries(view[key]!)
                        .filter(([, value]) => value)
                        .map(([name, value]) => (SENSITIVE.test(name) ? hidden : text)(humanize(name), String(value))),
                }));
            return { oneofKind: 'custom', custom: { sections } };
    }
};

export const cipherToPass = (view: CipherView): SafeProtobufItem => {
    const fields = (view.fields ?? []).filter((field) => !(view.type === CipherType.Card && isCardPin(field)));
    return {
        metadata: { name: view.name, note: view.notes ?? '', itemUuid: String(view.id ?? '') },
        content: { content: contentToPass(view) },
        extraFields:
            view.type === CipherType.Identity ? [] : fields.map(fieldToExtra).filter((extra) => extra !== null),
    };
};

/** Removes every secret from an item, for "master password re-prompt" items
 * that were not confirmed, and for collections which hide passwords. */
export const maskCipher = (view: CipherView): CipherView => {
    const { id, name, type, login, card, identity, creationDate, revisionDate, ...rest } = view;
    const { firstName, lastName, middleName } = identity ?? {};
    return {
        id,
        name,
        type,
        creationDate,
        revisionDate,
        organizationId: rest.organizationId,
        folderId: rest.folderId,
        collectionIds: rest.collectionIds,
        favorite: rest.favorite,
        reprompt: rest.reprompt,
        organizationUseTotp: rest.organizationUseTotp,
        edit: rest.edit,
        viewPassword: rest.viewPassword,
        deletedDate: rest.deletedDate,
        archivedDate: rest.archivedDate,
        ...(login ? { login: { username: login.username, uris: login.uris } } : {}),
        ...(card ? { card: { cardholderName: card.cardholderName, brand: card.brand } } : {}),
        ...(identity ? { identity: { firstName, middleName, lastName } } : {}),
    };
};

/* ------------------------------------------------------------------ item -> cipher */

const TYPE_BY_KIND: Partial<Record<ItemType, number>> = {
    login: CipherType.Login,
    note: CipherType.SecureNote,
    creditCard: CipherType.Card,
    identity: CipherType.Identity,
    sshKey: CipherType.SshKey,
};

/** Same rules as the official client: replaced passwords and
 * hidden fields go to the history, which keeps 5 entries. */
const patchHistory = (base: CipherView, next: CipherView, now: string) => {
    const added: string[] = [];
    if (base.login?.password && base.login.password !== next.login?.password) added.push(base.login.password);

    base.fields?.forEach(({ type, name, value }) => {
        if (type !== FieldType.Hidden || !name || !value) return;
        const kept = next.fields?.some((f) => f.type === FieldType.Hidden && f.name === name && f.value === value);
        if (!kept) added.push(`${name}: ${value}`);
    });

    return added.length
        ? [...added.map((password) => ({ password, lastUsedDate: now })), ...(base.passwordHistory ?? [])].slice(0, MAX_HISTORY)
        : base.passwordHistory;
};

export type MapperOptions = { importSshKey: (key: string) => SshKeyView; now?: string };

export const applyPassItem = async (
    base: CipherView,
    item: SafeProtobufItem,
    { importSshKey, now = new Date().toISOString() }: MapperOptions
): Promise<CipherView> => {
    const shown = cipherToPass(base);
    const content = item.content.content;
    const prev = shown.content.content;
    if (content.oneofKind !== prev.oneofKind || TYPE_BY_KIND[content.oneofKind] !== base.type) {
        throw new UnsupportedItemError('This item type can only be edited in Bitwarden.');
    }

    const next: CipherView = {
        ...base,
        name: item.metadata.name,
        notes: item.metadata.note === shown.metadata.note ? base.notes : item.metadata.note || undefined,
    };

    let extras = item.extraFields;

    switch (content.oneofKind) {
        case 'login': {
            const { login: edited } = content;
            const login: LoginView = { ...base.login };
            const username = edited.itemUsername || edited.itemEmail;
            if (username !== (base.login?.username ?? '')) login.username = username || undefined;
            /** Bitwarden has one identifier per login: keep the email next to the username */
            if (edited.itemUsername && edited.itemEmail) extras = [...extras, text('Email', edited.itemEmail)];

            if (edited.password !== (base.login?.password ?? '')) {
                login.password = edited.password || undefined;
                if (base.login?.password) login.passwordRevisionDate = now;
            }

            const totp = totpToPass(base.login ?? {}, base.name);
            if (edited.totpUri !== totp) {
                /** The user could not see that there already is a key: do not lose it */
                if (base.login?.totp && !totp) extras = [...extras, hidden('Previous authenticator key', base.login.totp)];
                login.totp = edited.totpUri || undefined;
            }
            login.uris = patchUris(base.login?.uris, edited.autofillUrls);

            const passkeys = new Map((base.login?.fido2Credentials ?? []).map((key) => [key.credentialId.toLowerCase(), key]));
            const credentials = await Promise.all(
                edited.passkeys.map(
                    (passkey) => passkeys.get(bytesToCredentialId(passkey.credentialId).toLowerCase()) ?? passkeyFromPass(passkey)
                )
            );
            login.fido2Credentials = credentials.length ? credentials : undefined;
            next.login = login;
            break;
        }

        case 'creditCard': {
            const { creditCard: edited } = content;
            const card = { ...base.card };
            const { creditCard } = prev as typeof content;
            if (edited.cardholderName !== creditCard.cardholderName) card.cardholderName = edited.cardholderName || undefined;
            if (edited.verificationNumber !== creditCard.verificationNumber) card.code = edited.verificationNumber || undefined;
            if (edited.number !== creditCard.number) {
                card.number = edited.number || undefined;
                card.brand = getCardBrand(edited.number);
            }
            if (edited.expirationDate !== creditCard.expirationDate) {
                const [year, month] = edited.expirationDate.split('-');
                card.expYear = year || undefined;
                card.expMonth = month ? String(Number(month)) : undefined;
            }
            if (edited.pin) extras = [...extras, hidden(CARD_PIN, edited.pin)];
            next.card = card;
            break;
        }

        case 'sshKey': {
            const { sshKey: edited } = content;
            const { privateKey = '', fingerprint } = base.sshKey ?? {};
            if (edited.privateKey !== privateKey) {
                try {
                    next.sshKey = importSshKey(edited.privateKey);
                } catch {
                    throw new UnsupportedItemError('Bitwarden needs a valid, unencrypted Ed25519 or RSA private key.');
                }
            }
            extras = [
                ...extras,
                ...(edited.sections.flatMap((section) => section.sectionFields) as Extra[]).filter(
                    (extra) => extra.fieldName !== 'Fingerprint' || extraValue(extra) !== fingerprint
                ),
            ];
            break;
        }

        case 'identity': {
            const { identity } = prev as typeof content;
            Object.assign(next, patchIdentity(base, identity, content.identity));
            break;
        }
    }

    if (content.oneofKind !== 'identity') next.fields = patchFields(base.fields, extras);
    next.passwordHistory = patchHistory(base, next, now);

    return next;
};

export const passToCipher = (item: SafeProtobufItem, options: MapperOptions): Promise<CipherView> => {
    const type = TYPE_BY_KIND[item.content.content.oneofKind];
    if (!type) throw new UnsupportedItemError('Bitwarden does not support this item type.');
    const now = options.now ?? new Date().toISOString();

    return applyPassItem(
        {
            collectionIds: [],
            name: '',
            type,
            favorite: false,
            reprompt: 0,
            organizationUseTotp: false,
            edit: true,
            viewPassword: true,
            creationDate: now,
            revisionDate: now,
            ...(type === CipherType.SecureNote ? { secureNote: { type: 0 } } : {}),
        } as CipherView,
        item,
        options
    );
};
