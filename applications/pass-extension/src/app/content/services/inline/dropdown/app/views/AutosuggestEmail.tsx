import { type FC, useEffect, useState } from 'react';

import { c } from 'ttag';

import { CircleLoader } from '@proton/atoms/CircleLoader/CircleLoader';
import { IcAlias } from '@proton/icons/icons/IcAlias';
import { IcEnvelope } from '@proton/icons/icons/IcEnvelope';
import { usePassCore } from '@proton/pass/components/Core/PassCoreProvider';
import { SubTheme } from '@proton/pass/components/Layout/Theme/types';
import { useMountedState } from '@proton/pass/hooks/useEnsureMounted';
import type { MaybeNull } from '@proton/pass/types/utils';
import { getErrorMessage } from '@proton/pass/utils/errors/get-error-message';
import noop from '@proton/utils/noop';

import { useIFrameAppController } from '../../../../../../../lib/components/Inline/IFrameApp';
import { ListItem } from '../../../../../../../lib/components/Inline/ListItem';
import { PauseListDropdown } from '../../../../../../../lib/components/Inline/PauseListDropdown';
import { contentScriptMessage, sendMessage } from '../../../../../../../lib/message/send-message';
import { WorkerMessageType } from '../../../../../../../types/messages';
import type { DropdownAction } from '../../../../../constants.runtime';
import { InlinePortMessageType } from '../../../inline.messages';
import type { DropdownActions } from '../../dropdown.app';
import { DropdownHeader } from '../components/DropdownHeader';

type Props = Extract<DropdownActions, { action: DropdownAction.AUTOSUGGEST_ALIAS }>;

export const AutosuggestEmail: FC<Props> = ({ action, generator, ...payload }) => {
    const controller = useIFrameAppController();
    const { generateUsername } = usePassCore();

    const [userEmail, setUserEmail] = useState<MaybeNull<string>>(null);
    const [loading, setLoading] = useMountedState(false);
    const [error, setError] = useMountedState<MaybeNull<string>>(null);

    const autofillEmail = (email: string) => {
        controller.forwardMessage({
            type: InlinePortMessageType.AUTOFILL_ACTION,
            payload: { ...payload, type: 'email', value: email },
        });
        controller.close({ userAction: true });
    };

    /** Only on click: each request creates an address in the user's account */
    const hideMyEmail = async () => {
        setLoading(true);
        setError(null);
        try {
            const alias = await generateUsername?.(payload.origin);
            if (alias) autofillEmail(alias);
        } catch (err) {
            setError(getErrorMessage(err));
        } finally {
            setLoading(false);
        }
    };

    useEffect(() => {
        sendMessage
            .onSuccess(
                contentScriptMessage({ type: WorkerMessageType.RESOLVE_USER }),
                (response) => response.user?.Email && setUserEmail(response.user.Email)
            )
            .catch(noop);
    }, []);

    return (
        <>
            <DropdownHeader
                title={c('Title').t`Email`}
                extra={
                    <PauseListDropdown
                        criteria="Autosuggest"
                        dense
                        hostname={payload.frameOrigin}
                        label={c('Action').t`Do not suggest on this website`}
                    />
                }
            />
            {userEmail && (
                <ListItem
                    title={c('Title').t`Use my email`}
                    subTitle={userEmail}
                    icon={{ type: 'icon', icon: IcEnvelope }}
                    onClick={() => autofillEmail(userEmail)}
                />
            )}
            {generator && (
                <ListItem
                    title={c('Title').t`Hide my email`}
                    autogrow
                    subTitle={(() => {
                        if (loading) {
                            return (
                                <span className="block flex items-center flex-nowrap">
                                    <CircleLoader className="mr-1" />
                                    <span className="block text-ellipsis">{c('Info').t`Generating alias...`}</span>
                                </span>
                            );
                        }
                        if (error) return <span className="color-danger text-sm block">{error}</span>;
                        return `New address: ${generator}`;
                    })()}
                    icon={{ type: 'icon', icon: IcAlias }}
                    subTheme={SubTheme.TEAL}
                    disabled={loading}
                    onClick={hideMyEmail}
                />
            )}
        </>
    );
};
