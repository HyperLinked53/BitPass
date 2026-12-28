import type { PassSaga } from '../types';
import signout from './auth/signout.saga';
import init from './client/init.saga';
import itemAutofilled from './items/item-autofill.saga';

export const EXTENSION_SAGAS: PassSaga[] = [
    itemAutofilled,
    signout,
    init,
];
