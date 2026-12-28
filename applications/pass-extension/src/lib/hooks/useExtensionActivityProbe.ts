import { useMemo } from 'react';

import { AppStateManager } from '@proton/pass/components/Core/AppStateManager';
import { useActivityProbe } from '@proton/pass/hooks/useActivityProbe';
import noop from '@proton/utils/noop';

import { WorkerMessageType } from '../../types/messages';
import { sendMessage } from '../message/send-message';
import { useEndpointMessage } from './useEndpointMessage';

/** A page that is merely visible is no activity: left open on an unattended
 * computer, it must not hold the auto-lock back. Opening one counts. */
const ACTIVE_FOR = 30_000;
let lastActivity = Date.now();
const onActivity = () => (lastActivity = Date.now());
['pointerdown', 'pointermove', 'keydown', 'wheel'].forEach((type) =>
    globalThis.addEventListener?.(type, onActivity, { capture: true, passive: true })
);

export const useExtensionActivityProbe = () => {
    const probe = useActivityProbe();
    const message = useEndpointMessage();

    return useMemo(
        () => ({
            start: () =>
                probe.start(() => {
                    if (AppStateManager.getState().authorized && Date.now() - lastActivity < ACTIVE_FOR) {
                        sendMessage(
                            message({
                                type: WorkerMessageType.AUTH_CHECK,
                                payload: { immediate: false },
                            })
                        ).catch(noop);
                    }
                }, 5_000),
            cancel: probe.cancel,
        }),
        []
    );
};
