import { put, select, takeEvery } from 'redux-saga/effects';

import { PassCrypto } from '../../../lib/crypto';
import { requestItemsForShareId } from '../../../lib/items/item.requests';
import { deleteVault } from '../../../lib/vaults/vault.requests';
import type { ItemRevision } from '../../../types/data/items';
import type { Maybe } from '../../../types/utils';
import { itemsUpdated } from '../../actions/creators/item';
import { getUserAccessIntent } from '../../actions/creators/user';
import { lockShare, unlockShare, vaultDeleteFailure, vaultDeleteIntent, vaultDeleteSuccess } from '../../actions/creators/vault';
import { withRevalidate } from '../../request/enhancers';
import { isShareLocked } from '../../selectors/shares';
import { selectUserDefaultShareID } from '../../selectors/user';
import type { RootSagaOptions } from '../../types';

function* deleteVaultWorker(
    { getAuthStore }: RootSagaOptions,
    { payload: { shareId, content }, meta }: ReturnType<typeof vaultDeleteIntent>
) {
    try {
        const shareLocked: boolean = yield select(isShareLocked(shareId));
        if (shareLocked) throw new Error();

        yield put(lockShare(shareId));
        yield deleteVault(shareId);
        PassCrypto.removeShare(shareId);

        /* Handle edge case when the alias sync vault is deleted:
         * we check the new alias sync vault from BE in the user access route */
        const userID = getAuthStore().getUserID();
        const aliasSyncShareId: Maybe<string> = yield select(selectUserDefaultShareID);
        if (shareId === aliasSyncShareId) yield put(withRevalidate(getUserAccessIntent(userID!)));

        /** Bitwarden keeps the items of a deleted folder: they are now in "My Vault" */
        const kept: ItemRevision[] = EXTENSION_BUILD ? yield requestItemsForShareId('personal') : [];

        yield put(vaultDeleteSuccess(meta.request.id, { shareId, content }));
        if (kept.length > 0) yield put(itemsUpdated(kept));
    } catch (e) {
        yield put(vaultDeleteFailure(meta.request.id, { shareId, content }, e));
    } finally {
        yield put(unlockShare(shareId));
    }
}

export default function* watcher(options: RootSagaOptions) {
    yield takeEvery(vaultDeleteIntent.match, deleteVaultWorker, options);
}
