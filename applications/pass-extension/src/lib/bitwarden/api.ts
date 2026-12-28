import type { CipherView } from '@bitwarden/sdk-internal';

import { PassErrorCode } from '@proton/pass/lib/api/errors';
import { decodeItemContent, encodeItemContent } from '@proton/pass/lib/items/item-proto.transformer';
import { decodeVaultContent, encodeVaultContent } from '@proton/pass/lib/vaults/vault-proto.transformer';
import type { Api, ApiOptions, ApiState, ApiSubscriptionEvent } from '@proton/pass/types/api/api';
import { PassFeature } from '@proton/pass/types/api/features';
import type { ItemRevisionContentsResponse, ShareGetResponse } from '@proton/pass/types/api/pass';
import { PlanType } from '@proton/pass/types/api/pass';
import { ItemFlag } from '@proton/pass/types/data/items';
import { ShareFlags, ShareRole, ShareType } from '@proton/pass/types/data/shares';
import { createPubSub } from '@proton/pass/utils/pubsub/factory';

import type { BitwardenClient, BitwardenVault, RawCipher } from './client';
import { BitwardenError } from './client';
import { FieldType, UnsupportedItemError, applyPassItem, cipherToPass, maskCipher, passToCipher } from './mapper';

/** Answers Pass' API calls from the Bitwarden vault, inside the extension.
 *
 * Pass' sagas, store and UI are left as they are: they still "call the API", but no
 * request leaves through here. Unknown routes throw, so nothing can reach Proton.
 *
 * Vaults: personal items are in "My Vault", each Bitwarden folder and each
 * organization collection is shown as a vault, as well as the archive. */

export const MY_VAULT = 'personal';
export const ARCHIVE = 'archive';

const REVEAL_TIMEOUT = 5 * 60_000;

const ENABLED_FEATURES: PassFeature[] = [
    PassFeature.PassAutofillUrlAdvancedModes,
    PassFeature.PassAutofillUrlRegex,
    PassFeature.PassAutosaveSiteName,
    PassFeature.PassContextMenu,
    PassFeature.PassCreditCardWebAutofill,
    PassFeature.PassCustomTypeV1,
    PassFeature.PassItemCloning,
];

const epoch = (date?: string) => (date ? Math.floor(Date.parse(date) / 1000) : 0);
const hash = (id: string) => [...id].reduce((acc, chr) => (acc * 31 + chr.charCodeAt(0)) >>> 0, 7);

const notFound = () => {
    const error = new BitwardenError('This vault no longer exists.');
    error.data.Code = PassErrorCode.NOT_EXIST_SHARE;
    return error;
};

const collectionShare = (id: string) => `c.${id}`;
const folderShare = (id: string) => `f.${id}`;
const orgShare = (id: string) => `o.${id}`;
const parseShare = (shareId: string) => ({ kind: shareId.split('.')[0], id: shareId.slice(2) });

/** ponytail: an item in several collections is listed in one of them, writable ones first */
export const shareOf = (cipher: RawCipher, { folders, collections }: BitwardenVault): string => {
    if (cipher.archivedDate && !cipher.deletedDate) return ARCHIVE;
    if (cipher.organizationId) {
        const candidates = collections.filter(({ id }) => cipher.collectionIds?.includes(id as any));
        const collection = candidates.find((c) => !c.readOnly && !c.hidePasswords) ?? candidates[0];
        return collection ? collectionShare(collection.id) : orgShare(String(cipher.organizationId));
    }
    const folderId = String(cipher.folderId ?? '');
    return folders.some(({ id }) => id === folderId) ? folderShare(folderId) : MY_VAULT;
};

type Change = { version: number; shareId: string; itemId: string; removed: boolean };
type Params = { [key: string]: string };
type Handler = (params: Params, options: ApiOptions) => unknown;

export type BitwardenApi = Api & {
    reveal: (itemId: string, password: string) => Promise<string | undefined>;
    onVaultChange: (prev: BitwardenVault | undefined, next: BitwardenVault) => void;
    /** Forgets everything derived from the vault */
    clear: () => void;
    publish: (event: ApiSubscriptionEvent) => void;
};

export const createBitwardenApi = (client: BitwardenClient): BitwardenApi => {
    const pubsub = createPubSub<ApiSubscriptionEvent>();
    const session = crypto.randomUUID();
    const revealed = new Map<string, number>();
    let changes = new Map<string, Change>();
    let version = 0;
    /** The first listing after an unlock uses the vault on disk, without waiting for the network */
    let booting = true;
    let shares: { vault: BitwardenVault; list: ShareGetResponse[] } | undefined;

    const eventId = () => `${session}:${version}`;

    const track = (shareId: string, itemId: string, removed: boolean) =>
        changes.set(`${shareId}/${itemId}`, { version, shareId, itemId, removed });

    const onVaultChange: BitwardenApi['onVaultChange'] = (prev, next) => {
        if (!prev) return;
        version++;
        Object.values(prev.ciphers).forEach((cipher) => {
            const shareId = shareOf(cipher, prev);
            const current = next.ciphers[cipher.id];
            if (!current || shareOf(current, next) !== shareId) track(shareId, cipher.id, true);
        });
        Object.values(next.ciphers).forEach((cipher) => {
            const old = prev.ciphers[cipher.id];
            const shareId = shareOf(cipher, next);
            const same = old && shareOf(old, prev) === shareId && JSON.stringify(old) === JSON.stringify(cipher);
            if (!same) track(shareId, cipher.id, false);
        });
        /** Renamed folders and collections */
        const names = new Map([...prev.folders, ...prev.collections].map(({ id, name }) => [id, name]));
        next.folders.forEach(({ id, name }) => names.get(id) !== name && track(folderShare(id), '', false));
        next.collections.forEach(({ id, name }) => names.get(id) !== name && track(collectionShare(id), '', false));
    };

    /* ---------------------------------------------------------- items */

    const trackCipher = (id: string) => {
        version++;
        track(shareOf(client.getCipher(id), client.getVault()), id, false);
    };

    /** Hands out the masked version again once the reveal has expired */
    const remaskExpired = () =>
        [...revealed].forEach(([id, until]) => {
            if (until > Date.now()) return;
            revealed.delete(id);
            if (client.getVault().ciphers[id]) trackCipher(id);
        });

    const isRevealed = (id: string) => (revealed.get(id) ?? 0) > Date.now();
    const needsMask = (cipher: RawCipher) =>
        cipher.viewPassword === false || (cipher.reprompt === 1 && !isRevealed(cipher.id));

    /** The low bit tells if the revision was masked, so that an
     * edit made from an item without its secrets can be refused. */
    const revisionOf = (cipher: RawCipher) => Date.parse(String(cipher.revisionDate)) * 2 + Number(needsMask(cipher));

    const intoRevision = (cipher: RawCipher, item: ReturnType<typeof cipherToPass>): ItemRevisionContentsResponse =>
        ({
            ItemID: cipher.id,
            Revision: revisionOf(cipher),
            ContentFormatVersion: 8,
            Flags: (cipher.reprompt === 1 ? ItemFlag.Reprompt : 0) | (needsMask(cipher) ? ItemFlag.Masked : 0),
            KeyRotation: 1,
            Content: encodeItemContent(item).toBase64(),
            ItemKey: null,
            State: cipher.deletedDate ? 2 : 1,
            Pinned: Boolean(cipher.favorite),
            PinTime: cipher.favorite ? epoch(String(cipher.revisionDate)) : null,
            ShareCount: 0,
            FolderID: null,
            AliasEmail: null,
            CreateTime: epoch(String(cipher.creationDate)),
            ModifyTime: epoch(String(cipher.revisionDate)),
            LastUseTime: 0,
            RevisionTime: epoch(String(cipher.revisionDate)),
        }) as ItemRevisionContentsResponse;

    const display = (view: CipherView, cipher: RawCipher) => cipherToPass(needsMask(cipher) ? maskCipher(view) : view);

    const intoItems = async (ciphers: RawCipher[]): Promise<ItemRevisionContentsResponse[]> => {
        const { views, failures } = await client.decrypt(ciphers);
        const byId = new Map(ciphers.map((cipher) => [String(cipher.id), cipher]));
        return [
            ...views.map((view) => {
                const cipher = byId.get(String(view.id))!;
                return intoRevision(cipher, display(view, cipher));
            }),
            ...failures.map((cipher) =>
                intoRevision(cipher, {
                    metadata: { name: '[error: cannot decrypt]', note: '', itemUuid: cipher.id },
                    content: { content: { oneofKind: 'note', note: {} } },
                    extraFields: [],
                })
            ),
        ];
    };

    const intoItem = async (cipher: RawCipher) => (await intoItems([cipher]))[0];

    const viewOf = async (cipher: RawCipher): Promise<CipherView> => {
        const { views } = await client.decrypt([cipher]);
        if (!views[0]) throw new BitwardenError('This item cannot be decrypted.');
        return views[0];
    };

    const ciphersOf = (shareId: string) => {
        const vault = client.getVault();
        return Object.values(vault.ciphers).filter((cipher) => shareOf(cipher, vault) === shareId);
    };

    const mapper = { importSshKey: client.importSshKey };
    const decode = (content: string) => decodeItemContent(Uint8Array.fromBase64(content) as Uint8Array<ArrayBuffer>);

    /** Only edits made from the current and complete version are accepted:
     * anything else would write back stale or missing values. */
    const assertEditable = (cipher: RawCipher, lastRevision: number) => {
        if (cipher.edit === false) throw new BitwardenError('You do not have permission to edit this item.');
        if (cipher.viewPassword === false) throw new BitwardenError('This item hides its password: edit it in Bitwarden.');
        if (needsMask(cipher) || lastRevision % 2 === 1) {
            throw new BitwardenError('Enter your master password to edit this item.');
        }
        if (revisionOf(cipher) !== lastRevision) {
            throw new BitwardenError('This item was changed somewhere else. Reopen it and try again.');
        }
    };

    /* ---------------------------------------------------------- shares */

    const intoShare = (id: string, name: string, options: Partial<ShareGetResponse> = {}): ShareGetResponse => ({
        ShareID: id,
        VaultID: id,
        AddressID: 'bitwarden',
        Primary: false,
        Owner: true,
        TargetType: ShareType.Vault,
        TargetID: id,
        TargetMembers: 1,
        TargetMaxMembers: 1,
        Shared: false,
        PendingInvites: 0,
        NewUserInvitesReady: 0,
        Permission: 1,
        CanAutoFill: true,
        ShareRoleID: ShareRole.MANAGER,
        Content: encodeVaultContent({
            name,
            description: '',
            display: id === MY_VAULT ? { icon: 2, color: 3 } : { icon: 2 + (hash(id) % 30), color: 3 + (hash(id) % 10) },
        }).toBase64(),
        ContentKeyRotation: 1,
        ContentFormatVersion: 1,
        GroupID: null,
        ExpireTime: null,
        CreateTime: id === MY_VAULT ? 1 : 2,
        Flags: 0,
        ...options,
    });

    const getShares = (): ShareGetResponse[] => {
        const vault = client.getVault();
        if (shares?.vault === vault) return shares.list;
        const shared = { Owner: false, Shared: true };
        const used = new Set(Object.values(vault.ciphers).map((cipher) => shareOf(cipher, vault)));
        const folderNames = client.folderNames();
        const collectionNames = client.collectionNames();

        const list = [
            intoShare(MY_VAULT, 'My Vault'),
            ...vault.folders.map(({ id }) => intoShare(folderShare(id), folderNames.get(id)!)),
            ...vault.collections.map(({ id, readOnly, hidePasswords }) =>
                intoShare(collectionShare(id), collectionNames.get(id)!, {
                    ...shared,
                    ShareRoleID: readOnly || hidePasswords ? ShareRole.READ : ShareRole.WRITE,
                    Flags: hidePasswords ? ShareFlags.HIDE_SENSITIVE_CONTENT : 0,
                })
            ),
            ...vault.organizations
                .filter(({ id }) => used.has(orgShare(id)))
                .map(({ id, name }) => intoShare(orgShare(id), name, { ...shared, ShareRoleID: ShareRole.READ })),
            ...(used.has(ARCHIVE) ? [intoShare(ARCHIVE, 'Archive', { CanAutoFill: false })] : []),
        ];
        shares = { vault, list };
        return list;
    };

    const getShare = (shareId: string) => {
        const share = getShares().find(({ ShareID }) => ShareID === shareId);
        if (!share) throw notFound();
        return share;
    };

    const parseVaultName = (options: ApiOptions) => {
        const { name } = decodeVaultContent(Uint8Array.fromBase64(options.data.Content) as Uint8Array<ArrayBuffer>);
        if (!name.trim()) throw new BitwardenError('The name cannot be empty.');
        return name.trim();
    };

    const getEvents = async ({ shareId, event }: Params) => {
        await client.poll();
        getShare(shareId);
        remaskExpired();

        const [origin, since] = event.split(':');
        const pending = [...changes.values()].filter((c) => c.shareId === shareId && c.version > Number(since));
        const { ciphers } = client.getVault();
        const updated = pending.filter(({ itemId, removed }) => itemId && !removed && ciphers[itemId]);

        return {
            Events: {
                UpdatedShare: pending.some(({ itemId }) => !itemId) ? getShare(shareId) : null,
                UpdatedItems: await intoItems(updated.map(({ itemId }) => ciphers[itemId])),
                DeletedItemIDs: pending.filter(({ removed }) => removed).map(({ itemId }) => itemId),
                AliasNoteChangedItemsIDs: [],
                LastUseItems: [],
                NewKeyRotation: null,
                LatestEventID: eventId(),
                EventsPending: false,
                FullRefresh: origin !== session,
            },
        };
    };

    /* ---------------------------------------------------------- moves */

    const move = async (itemId: string, from: string, to: string) => {
        if (from === to) return;
        const target = parseShare(to);
        const source = parseShare(from);
        const supported = [MY_VAULT, ARCHIVE, 'f'];
        if (!supported.includes(target.kind) || !supported.includes(source.kind)) {
            throw new BitwardenError('Items cannot be moved in or out of an organization here: use Bitwarden.');
        }
        if (to === ARCHIVE) return client.bulk('archive', [itemId]);
        if (from === ARCHIVE) await client.bulk('unarchive', [itemId]);
        await client.setPartial(itemId, { folderId: target.kind === 'f' ? target.id : undefined });
    };

    const bulk =
        (action: 'trash' | 'restore' | 'delete'): Handler =>
        async (_, { data }) => {
            const ids: string[] = data.Items.map(({ ItemID }: { ItemID: string }) => ItemID);
            /** `delete` is permanent: only ever for items that are already in the trash */
            if (action === 'delete' && ids.some((id) => !client.getCipher(id).deletedDate)) {
                throw new BitwardenError('Only items in the trash can be permanently deleted.');
            }
            await client.bulk(action, ids);
            if (action === 'delete') return {};

            const { ciphers } = client.getVault();
            return {
                Items: ids
                    .filter((id) => ciphers[id])
                    .map((id) => ({
                        ItemID: id,
                        Revision: revisionOf(ciphers[id]),
                        State: ciphers[id].deletedDate ? 2 : 1,
                        Flags: 0,
                        ModifyTime: epoch(String(ciphers[id].revisionDate)),
                        RevisionTime: epoch(String(ciphers[id].revisionDate)),
                    })),
            };
        };

    const setFavorite =
        (favorite: boolean): Handler =>
        async ({ itemId }) => ({ Item: await intoItem(await client.setPartial(itemId, { favorite })) });

    /** Bitwarden keeps previous passwords, not previous versions of
     * an item: show them as versions which differ by their password. */
    const getRevisions = async (itemId: string) => {
        const cipher = client.getCipher(itemId);
        const view = await viewOf(cipher);
        const current = intoRevision(cipher, display(view, cipher));
        if (needsMask(cipher) || !view.login) return [current];

        const hiddenFields = (view.fields ?? []).filter(({ type, name }) => type === FieldType.Hidden && name);
        const history = (view.passwordHistory ?? []).filter(
            ({ password }) => !hiddenFields.some(({ name }) => password.startsWith(`${name}: `))
        );

        return [
            current,
            ...history.map(({ password, lastUsedDate }, idx) => ({
                ...intoRevision(cipher, cipherToPass({ ...view, login: { ...view.login, password } })),
                Revision: current.Revision - 2 * (idx + 1),
                ModifyTime: epoch(lastUsedDate),
                RevisionTime: epoch(lastUsedDate),
            })),
        ];
    };

    /* ---------------------------------------------------------- routes */

    const getUser = () => {
        const { email = '', userId = '' } = client.getAccount() ?? {};
        return {
            ID: userId,
            Name: email,
            DisplayName: email,
            Email: email,
            Keys: [],
            Type: 1,
            Role: 0,
            Subscribed: 0,
            Services: 0,
            Delinquent: 0,
            Private: 1,
            ToMigrate: 0,
            MnemonicStatus: 0,
            CreateTime: 0,
            Flags: {},
            AccountRecovery: null,
        };
    };

    const Monitor = { ProtonAddress: false, Aliases: false };
    const access = () => ({
        Access: {
            Plan: {
                Type: PlanType.PLUS,
                InternalName: 'bitwarden',
                DisplayName: 'Bitwarden',
                ManageSubscription: false,
                SubscriptionRenewal: false,
                HideUpgrade: true,
                TrialEnd: null,
                VaultLimit: null,
                AliasLimit: 0,
                TotpLimit: null,
                ManageAlias: false,
                StorageAllowed: false,
                StorageMaxFileSize: 0,
                StorageUsed: 0,
                StorageQuota: 0,
                CliAllowed: false,
                FolderAllowed: false,
            },
            Monitor,
            PendingInvites: 0,
            WaitingNewUserInvites: 0,
            UserData: { DefaultShareID: null, AliasSyncEnabled: false, PendingAliasToSync: 0 },
        },
    });

    const item = 'pass/v1/share/:shareId/item/:itemId';
    const Key = { Key: '', KeyRotation: 1 };

    const routes: [method: string, path: string, handler: Handler][] = [
        ['get', 'pass/v1/share', async () => {
            if (!booting) await client.poll();
            booting = false;
            return { Shares: getShares() };
        }],
        ['put', 'pass/v1/share/hide', () => ({ Shares: [] })],
        ['get', 'pass/v1/share/:shareId', ({ shareId }) => ({ Share: getShare(shareId) })],
        ['get', 'pass/v1/share/:shareId/key', () => ({ ShareKeys: { Keys: [], Total: 0 } })],
        ['get', 'pass/v1/share/:shareId/event', () => ({ EventID: eventId() })],
        ['get', 'pass/v1/share/:shareId/event/:event', getEvents],
        ['get', 'pass/v1/share/:shareId/folder', () => ({ Folders: { Folders: [], LastToken: null } })],

        ['post', 'pass/v1/vault', async (_, options) => {
            const id = await client.saveFolder(parseVaultName(options));
            return { Share: getShare(folderShare(id)) };
        }],
        ['put', 'pass/v1/vault/:shareId', async ({ shareId }, options) => {
            const { kind, id } = parseShare(shareId);
            if (kind !== 'f') throw new BitwardenError('Only folders can be renamed.');
            await client.saveFolder(parseVaultName(options), id);
            return { Share: getShare(shareId) };
        }],
        ['delete', 'pass/v1/vault/:shareId', async ({ shareId }) => {
            const { kind, id } = parseShare(shareId);
            if (kind !== 'f') throw new BitwardenError('Only folders can be deleted.');
            await client.deleteFolder(id);
            return {};
        }],

        ['get', 'pass/v1/share/:shareId/item', async ({ shareId }) => {
            getShare(shareId);
            const RevisionsData = await intoItems(ciphersOf(shareId));
            return { Items: { RevisionsData, Total: RevisionsData.length, LastToken: null } };
        }],
        ['post', 'pass/v1/share/:shareId/item', async ({ shareId }, { data }) => {
            const { ShareRoleID } = getShare(shareId);
            const { kind, id } = parseShare(shareId);
            if (ShareRoleID === ShareRole.READ || shareId === ARCHIVE) {
                throw new BitwardenError('Items cannot be created in this vault.');
            }
            const view = await passToCipher(decode(data.Content), mapper);
            const collection = client.getVault().collections.find((c) => kind === 'c' && c.id === id);
            const target = collection
                ? { organizationId: collection.organizationId, collectionIds: [collection.id] }
                : { folderId: kind === 'f' ? id : undefined };
            return { Item: await intoItem(await client.saveCipher({ ...view, ...target } as CipherView)) };
        }],
        ['delete', 'pass/v1/share/:shareId/item', bulk('delete')],
        ['post', 'pass/v1/share/:shareId/item/trash', bulk('trash')],
        ['post', 'pass/v1/share/:shareId/item/untrash', bulk('restore')],
        ['put', 'pass/v1/share/:shareId/item/share', async ({ shareId }, { data }) => {
            const ids: string[] = data.Items.map(({ ItemID }: { ItemID: string }) => ItemID);
            for (const id of ids) await move(id, shareId, data.ShareID);
            return { Items: await intoItems(ids.map(client.getCipher)) };
        }],

        ['get', item, async ({ itemId }) => ({ Item: await intoItem(client.getCipher(itemId)) })],
        ['put', item, async ({ itemId }, { data }) => {
            const cipher = client.getCipher(itemId);
            assertEditable(cipher, data.LastRevision);
            const next = await applyPassItem(await viewOf(cipher), decode(data.Content), mapper);
            return { Item: await intoItem(await client.saveCipher(next)) };
        }],
        ['get', `${item}/key`, () => ({ Keys: { Keys: [Key] } })],
        ['get', `${item}/key/latest`, () => ({ Key })],
        ['put', `${item}/lastuse`, async ({ itemId }) => ({ Revision: await intoItem(client.getCipher(itemId)) })],
        ['post', `${item}/pin`, setFavorite(true)],
        ['delete', `${item}/pin`, setFavorite(false)],
        ['get', `${item}/revision`, async ({ itemId }) => {
            const RevisionsData = await getRevisions(itemId);
            return { Revisions: { RevisionsData, Total: RevisionsData.length, LastToken: null } };
        }],

        ['get', 'pass/v1/user/access', access],
        ['get', 'pass/v1/invite', () => ({ Invites: [] })],
        ['get', 'pass/v1/notification', () => ({ Notifications: { Notifications: [], Total: 0, LastID: null } })],
        ['get', 'feature/v2/frontend', () => ({
            toggles: ENABLED_FEATURES.map((name) => ({ name, enabled: true, variant: { enabled: false, name: '' } })),
        })],
        ['get', 'core/v4/users', () => ({ User: getUser() })],
        ['get', 'core/v4/settings', () => ({
            UserSettings: {
                Email: { Status: 1 },
                HighSecurity: { Eligible: 0, Value: 0 },
                Locale: undefined,
                DateFormat: 0,
                TimeFormat: 0,
                WeekStart: 0,
                News: 0,
                Password: { Mode: 1 },
                Telemetry: 0,
                CrashReports: 0,
            },
        })],
        ['get', 'core/v4/addresses', () => ({ Addresses: [], Total: 0 })],
        ['get', 'core/:version/events/:event', () => ({ EventID: 'bitwarden', More: 0, Refresh: 0 })],
        ['get', 'tests/ping', () => ({})],
    ];

    const compiled = routes.map(([method, path, handler]) => ({
        method,
        handler,
        pattern: new RegExp(`^${path.replace(/:(\w+)/g, '(?<$1>[^/]+)')}$`),
        /** literal segments win over parameters: `item/trash` before `item/:itemId` */
        weight: (path.match(/:/g) ?? []).length,
    })).sort((a, b) => a.weight - b.weight);

    const state: ApiState = {
        appVersionBad: false,
        failureCount: 0,
        online: true,
        pendingCount: 0,
        queued: [],
        refreshing: false,
        resumeLocked: false,
        serverTime: undefined,
        sessionInactive: false,
        sessionLocked: false,
        ticksUntilOnline: 0,
        unreachable: false,
    };

    const call = async (options: ApiOptions) => {
        const method = (options.method ?? 'get').toLowerCase();
        const url = (options.url ?? '').replace(/^\//, '');

        for (const route of compiled) {
            const match = route.method === method ? route.pattern.exec(url) : null;
            if (!match) continue;
            state.pendingCount++;
            try {
                return await route.handler({ ...match.groups }, options);
            } catch (error) {
                if (error instanceof UnsupportedItemError) throw new BitwardenError(error.message);
                throw error;
            } finally {
                state.pendingCount--;
            }
        }

        throw new BitwardenError(`Not available with Bitwarden (${method} ${url.replace(/[\w-]{20,}/g, ':id')})`);
    };

    return Object.assign(call as unknown as Api, {
        getState: () => ({ ...state }),
        idle: async () => {},
        reset: async () => {},
        setResumeLock: () => {},
        subscribe: pubsub.subscribe,
        unsubscribe: pubsub.unsubscribe,
        publish: pubsub.publish,
        onVaultChange,
        clear: () => {
            revealed.clear();
            changes = new Map();
            shares = undefined;
            booting = true;
        },
        /** Shows the secrets of a re-prompt item for a few minutes. Returns its share. */
        async reveal(itemId: string, password: string) {
            const cipher = client.getCipher(itemId);
            if (!(await client.verifyPassword(password))) return;
            revealed.set(itemId, Date.now() + REVEAL_TIMEOUT);
            trackCipher(itemId);
            return shareOf(cipher, client.getVault());
        },
    });
};
