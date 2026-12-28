import { type FC, useCallback } from 'react';

import { c } from 'ttag';

import { Button } from '@proton/atoms/Button/Button';
import { useAppState } from '@proton/pass/components/Core/AppStateProvider';
import { useLobbyConnectivityBar } from '@proton/pass/components/Core/ConnectivityProvider';
import { usePassCore } from '@proton/pass/components/Core/PassCoreProvider';
import { LobbyContent } from '@proton/pass/components/Layout/Lobby/LobbyContent';
import { LobbyLayout } from '@proton/pass/components/Layout/Lobby/LobbyLayout';
import { clientBooted, clientBusy, clientErrored } from '@proton/pass/lib/client';
import browser from '@proton/pass/lib/globals/browser';
import { or } from '@proton/pass/utils/fp/predicates';
import { PASS_APP_NAME, PASS_SHORT_APP_NAME } from '@proton/shared/lib/constants';
import noop from '@proton/utils/noop';

import { useExtensionClient } from '../../../../lib/components/Extension/ExtensionClient';
import { PromptForReload } from '../../../../lib/components/Extension/ExtensionError';
import { popupMessage, sendMessage } from '../../../../lib/message/send-message';
import { WorkerMessageType } from '../../../../types/messages';

const getCriticalRuntimeErrorMessage = (): string => {
    const base = c('Error').t`Your browser is having difficulties activating ${PASS_APP_NAME}.`;
    const note = c('Info')
        .t`Try reloading or reinstalling the extension and make sure your browser and ${PASS_SHORT_APP_NAME} are up-to-date.`;

    if (BUILD_TARGET === 'safari') {
        const warning = c('Error')
            .t`This may occur after a long time of not using ${PASS_SHORT_APP_NAME}, or clearing your Safari history.`;

        return `${base} ${warning}\n${note}`;
    }

    return `${base}\n${note}`;
};

export const Lobby: FC = () => {
    const { logout } = useExtensionClient();
    const state = useAppState();
    const errored = clientErrored(state.status);

    const { onLink, openSettings } = usePassCore();
    const connectivityBar = useLobbyConnectivityBar();

    const criticalError = state.criticalRuntimeError ? getCriticalRuntimeErrorMessage() : undefined;
    const autoReload = BUILD_TARGET === 'safari' && state.criticalRuntimeError;

    const viewLogs = useCallback(() => {
        const url = browser.runtime.getURL('/internal.html#/logs');
        browser.tabs.create({ url }).catch(noop);
    }, []);

    return (
        <LobbyLayout>
            <LobbyContent
                error={criticalError}
                status={state.status}
                warning={errored ? c('Warning').t`An error occurred while resuming your session` : undefined}
                /** In a tab: the popup closes as soon as it loses focus, eg. to look up a 2FA code */
                onFork={() => openSettings()}
                onLogin={(options) => sendMessage(popupMessage({ type: WorkerMessageType.AUTH_INIT, options }))}
                onLogout={logout}
                onOfflineFallback={noop}
                onRegister={() => onLink('https://vault.bitwarden.com/#/signup')}
                renderError={(message) => <PromptForReload message={message} autoReload={autoReload} browserError />}
                renderFooter={() =>
                    errored ? (
                        <div className="absolute bottom-0 right-0 mb-2 mr-2">
                            <Button
                                color="weak"
                                shape="underline"
                                size="small"
                                className="text-sm color-weak"
                                onClick={viewLogs}
                            >
                                {c('Action').t`View app logs`}
                            </Button>
                        </div>
                    ) : null
                }
            />

            {!or(clientBusy, clientBooted)(state.status) && connectivityBar}
        </LobbyLayout>
    );
};
