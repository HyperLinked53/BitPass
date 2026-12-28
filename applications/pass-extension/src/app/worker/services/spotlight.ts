import {
    createPermissionsRule,
    createStorageIssueRule,
    createUpdateRule,
} from '@proton/pass/lib/spotlight/rules';
import { createSpotlightService as createCoreSpotlightService } from '@proton/pass/lib/spotlight/service';
import type { ExtensionStorage } from '@proton/pass/types/worker/storage';
import { getEpoch } from '@proton/pass/utils/time/epoch';

import type { MessageHandlerCallback } from '../../../lib/message/message-broker';
import { WorkerMessageType } from '../../../types/messages';
import WorkerMessageBroker from '../channel';
import { withContext } from '../context/inject';

export const createSpotlightService = (storage: ExtensionStorage<Record<'onboarding', string>>) => {
    const { acknowledge, init, setState, getMessage, checkMessage } = createCoreSpotlightService({
        getStorageKey: () => 'onboarding',
        storage,
        rules: [
            /** Proton account, plan and feature announcements are left out */
            createPermissionsRule(withContext((ctx) => ctx.service.activation.getPermissionsGranted())),
            createStorageIssueRule(withContext((ctx) => ctx.service.storage.getState().storageFull)),
            createUpdateRule(withContext((ctx) => ctx.service.activation.getAvailableUpdate())),
        ],
    });

    const onInstall = () => setState({ installedOn: getEpoch() });
    const onUpdate = () => setState({ updatedOn: getEpoch() });
    const reset = () => setState({ acknowledged: [] });

    const onAcknowledge: MessageHandlerCallback<WorkerMessageType.SPOTLIGHT_ACK> = ({ payload }) =>
        acknowledge(payload.message);
    const onCheck: MessageHandlerCallback<WorkerMessageType.SPOTLIGHT_CHECK> = ({ payload }) =>
        checkMessage(payload.message);

    WorkerMessageBroker.registerMessage(WorkerMessageType.SPOTLIGHT_ACK, onAcknowledge);
    WorkerMessageBroker.registerMessage(WorkerMessageType.SPOTLIGHT_CHECK, onCheck);
    WorkerMessageBroker.registerMessage(WorkerMessageType.SPOTLIGHT_REQUEST, getMessage);

    return { init, reset, onInstall, onUpdate };
};

export type SpotlightService = ReturnType<typeof createSpotlightService>;
