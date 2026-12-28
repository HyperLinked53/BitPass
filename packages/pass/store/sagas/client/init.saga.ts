import { fork, put, select, takeEvery } from 'redux-saga/effects';

import { clientBooted } from '../../../lib/client';
import { filterDeletedTabIds } from '../../../lib/extension/utils/tabs';
import type { TabId } from '../../../types/worker/runtime';
import { clientInit, stateHydrate } from '../../actions/creators/client';
import { garbageCollectTabState } from '../../actions/creators/filters';
import { passwordHistoryGarbageCollect } from '../../actions/creators/password';
import type { WithReceiverAction } from '../../actions/enhancers/endpoint';
import { selectTabIDs } from '../../selectors/filters';
import type { RootSagaOptions, State } from '../../types';

function* clientInitWorker(
    { getAuthStore: getAuth }: RootSagaOptions,
    { payload: { status }, meta }: WithReceiverAction<ReturnType<typeof clientInit.intent>>
) {
    const { tabId, endpoint } = meta.receiver;
    const loggedIn = getAuth().hasSession();
    const userId = getAuth().getUserID();

    if (endpoint === 'popup' || endpoint === 'page') {
        const state: State = yield select();
        yield put(stateHydrate(state, { endpoint, tabId }));
    }

    if (loggedIn && userId && clientBooted(status)) {
        /* garbage collect any stale popup tab
         * state on each popup wakeup call */
        if (endpoint === 'popup') {
            yield put(passwordHistoryGarbageCollect());

            yield fork(function* () {
                const tabIds: TabId[] = yield select(selectTabIDs);
                const deletedTabIds: TabId[] = yield filterDeletedTabIds(tabIds);
                yield put(garbageCollectTabState({ tabIds: deletedTabIds }));
            });
        }
    }

    yield put(clientInit.success(meta.request.id, { endpoint, tabId }));
}

export default function* watcher(options: RootSagaOptions): Generator {
    yield takeEvery(clientInit.intent.match, clientInitWorker, options);
}
