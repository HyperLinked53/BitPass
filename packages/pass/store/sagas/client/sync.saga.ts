import { call, put, race, select, take } from 'redux-saga/effects';

import { wait } from '@proton/shared/lib/helpers/promise';
import type { User } from '@proton/shared/lib/interfaces/User';

import { sync } from '../../../lib/sync/sync';
import type { MaybeNull } from '../../../types/utils';
import { startEventPolling, stateDestroy, stopEventPolling, syncFailure, syncIntent, syncSuccess } from '../../actions/creators/client';
import { selectUser } from '../../selectors/user';
import type { RootSagaOptions, State } from '../../types';

function* syncWorker(options: RootSagaOptions) {
    yield put(stopEventPolling());

    const user: MaybeNull<User> = yield select(selectUser);
    if (!user) return;

    try {
        yield wait(1_500);

        const state = (yield select()) as State;
        yield put(syncSuccess(yield call(sync, state, options)));
    } catch (e: unknown) {
        yield put(syncFailure(e));
    } finally {
        yield put(startEventPolling());
    }
}

/* The `syncWorker` function can take a long time to complete. In order to avoid conflicts
 * with any state resetting actions, we race the `sync` against such actions. */
export default function* watcher(options: RootSagaOptions): Generator {
    while (true) {
        yield call(function* () {
            yield take(syncIntent.match);
            yield race({
                sync: call(syncWorker, options),
                cancel: take(stateDestroy.match),
            });
        });
    }
}
