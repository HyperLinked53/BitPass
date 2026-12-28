import type { ShareGetResponse } from '@proton/pass/types/api/pass';
import type { PassCryptoWorker } from '@proton/pass/types/crypto/pass-crypto';
import type { OpenedItem } from '@proton/pass/types/crypto/pass-types';
import type { ShareRole } from '@proton/pass/types/data/shares';
import { ShareType } from '@proton/pass/types/data/shares';

/** Pass encrypts items for Proton's API. Here the "API" is `createBitwardenApi`, in the
 * same process, and encryption is done by the Bitwarden SDK right before items leave for
 * the Bitwarden server. This is only the encoding of the messages between the two. */

const decode = (value: string) => Uint8Array.fromBase64(value) as Uint8Array<ArrayBuffer>;
const KEY = { key: undefined as unknown as CryptoKey, raw: new Uint8Array(), rotation: 1 };

export const createBitwardenPassCrypto = (): PassCryptoWorker => {
    const shares = new Set<string>();
    let ready = false;

    const worker: Partial<PassCryptoWorker> = {
        get ready() {
            return ready;
        },
        hydrate: async ({ clear }) => {
            if (clear) shares.clear();
            ready = true;
        },
        clear: () => {
            shares.clear();
            ready = false;
        },
        setGroup: () => {},
        canOpenShare: (shareId) => shares.has(shareId),
        removeShare: (shareId) => void shares.delete(shareId),
        updateShareKeys: async () => {},
        removeFolderKeys: () => {},
        openShare: async ({ encryptedShare: share }: { encryptedShare: ShareGetResponse }) => {
            shares.add(share.ShareID);
            return {
                addressId: share.AddressID,
                canAutofill: share.CanAutoFill,
                content: decode(share.Content!),
                contentFormatVersion: 1,
                contentKeyRotation: 1,
                createTime: share.CreateTime,
                expireTime: null,
                flags: share.Flags,
                groupId: null,
                newUserInvitesReady: 0,
                owner: share.Owner,
                permission: share.Permission,
                shared: share.Shared,
                shareId: share.ShareID,
                shareRoleId: share.ShareRoleID as ShareRole,
                targetId: share.TargetID,
                targetMaxMembers: share.TargetMaxMembers,
                targetMembers: share.TargetMembers,
                targetType: share.TargetType,
                vaultId: share.VaultID,
            } as any;
        },
        openItem: async ({ encryptedItem: item }): Promise<OpenedItem> => ({
            aliasEmail: null,
            content: decode(item.Content),
            contentFormatVersion: item.ContentFormatVersion,
            createTime: item.CreateTime,
            flags: item.Flags,
            folderId: null,
            itemId: item.ItemID,
            lastUseTime: item.LastUseTime || null,
            modifyTime: item.ModifyTime,
            pinned: item.Pinned,
            revision: item.Revision,
            revisionTime: item.RevisionTime,
            shareCount: 0,
            state: item.State,
        }),
        openItemKey: async () => KEY,
        getShareManager: () => ({ getType: () => ShareType.Vault }) as any,
        createItem: async ({ content }) => ({ Content: content.toBase64() }) as any,
        updateItem: async ({ content, lastRevision }) =>
            ({ Content: content.toBase64(), LastRevision: lastRevision }) as any,
        moveItem: async ({ itemId }) => ({ ItemID: itemId, ItemKeys: [] }) as any,
        createVault: async (content) => ({ Content: content.toBase64() }) as any,
        updateVault: async ({ content }) => ({ Content: content.toBase64() }) as any,
        serialize: () => ({ shareManagers: [], folderKeys: [] }) as any,
    };

    return new Proxy(worker as PassCryptoWorker, {
        get(target, key) {
            if (key in target) return Reflect.get(target, key);
            if (typeof key === 'symbol' || key === 'then' || key === 'toJSON') return undefined;
            return () => {
                throw new Error(`Not available with Bitwarden [${key}]`);
            };
        },
    });
};
