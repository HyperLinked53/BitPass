import type { ComponentProps, FC } from 'react';
import { useEffect, useMemo, useState } from 'react';
import { useHistory } from 'react-router-dom';

import { c } from 'ttag';

import { CircleLoader } from '@proton/atoms/CircleLoader/CircleLoader';
import { Tabs } from '@proton/components/components/tabs/Tabs';
import { IcLockFilled } from '@proton/icons/icons/IcLockFilled';
import { useAppState } from '@proton/pass/components/Core/AppStateProvider';
import { PasswordUnlockProvider } from '@proton/pass/components/Lock/PasswordUnlockProvider';
import { PinUnlockProvider } from '@proton/pass/components/Lock/PinUnlockProvider';
import { OrganizationProvider } from '@proton/pass/components/Organization/OrganizationProvider';
import { UpsellingProvider } from '@proton/pass/components/Upsell/UpsellingProvider';
import { clientPasswordLocked, clientUnauthorized } from '@proton/pass/lib/client';
import type { Unpack } from '@proton/pass/types/utils';
import { PASS_APP_NAME } from '@proton/shared/lib/constants';

import { ExtensionHead } from '../../../lib/components/Extension/ExtensionHead';
import { useExtensionReauth } from '../../../lib/hooks/useExtensionReauth';
import { SettingsFooter } from './SettingsFooter';
import { SettingsHeader } from './SettingsHeader';
import { Authenticator } from './Views/Authenticator';
import { Developer } from './Views/Developer';
import { EmailAliases } from './Views/EmailAliases';
import { General } from './Views/General';
import { Security } from './Views/Security';
import { SignIn } from './Views/SignIn';

import './Settings.scss';

type Props = { pathname: string };
type Tab = Unpack<Exclude<ComponentProps<typeof Tabs>['tabs'], undefined>>;
type SettingTab = Tab & { path: string; hidden?: boolean };

const getSettingsTabs = (): SettingTab[] => [
    { path: '/', title: c('Label').t`General`, content: <General /> },
    { path: '/security', title: c('Label').t`Security`, content: <Security /> },
    { path: '/aliases', title: 'Email aliases', content: <EmailAliases /> },
    { path: '/authenticator', title: 'Authenticator', content: <Authenticator /> },
    ...(ENV === 'development' ? [{ path: '/dev', title: 'Developer', content: <Developer /> }] : []),
];

const pathnameToIndex = (pathname: string, availableTabs: SettingTab[]) => {
    const idx = availableTabs.findIndex((tab) => tab.path === pathname);
    return idx !== -1 ? idx : 0;
};

const SettingsTabsContent: FC<Props> = ({ pathname }) => {
    const history = useHistory();
    const tabs = useMemo(getSettingsTabs, []);
    const [activeTab, setActiveTab] = useState<number>(pathnameToIndex(pathname, tabs));

    const handleOnChange = (nextTab: number) => history.push(tabs[nextTab].path);

    useEffect(() => setActiveTab(pathnameToIndex(pathname, tabs)), [pathname, tabs]);

    return (
        <Tabs
            className="w-full"
            contentClassName="p-0"
            navContainerClassName="mb-6"
            onChange={handleOnChange}
            tabs={tabs}
            value={activeTab}
        />
    );
};

export const SettingsTabs: FC<Props> = ({ pathname }) => {
    const { authorized, status } = useAppState();
    const onReauth = useExtensionReauth();

    if (authorized) {
        return (
            <OrganizationProvider>
                <PasswordUnlockProvider onReauth={onReauth}>
                    <PinUnlockProvider>
                        <UpsellingProvider>
                            <ExtensionHead title={c('Title').t`${PASS_APP_NAME} Settings`} />
                            <SettingsHeader />
                            <SettingsTabsContent pathname={pathname} />
                            <SettingsFooter />
                        </UpsellingProvider>
                    </PinUnlockProvider>
                </PasswordUnlockProvider>
            </OrganizationProvider>
        );
    }

    if (clientUnauthorized(status)) {
        return (
            <>
                <ExtensionHead title={`Sign in to ${PASS_APP_NAME}`} />
                <SignIn />
            </>
        );
    }

    if (clientPasswordLocked(status)) {
        return (
            <div className="flex flex-column items-center justify-center my-auto">
                <IcLockFilled size={10} className="mb-4" />
                <span className="block color-norm">{c('Info').t`Your ${PASS_APP_NAME} session is locked`}</span>
                <span className="block text-sm color-weak">Open the extension to unlock it</span>
            </div>
        );
    }

    return (
        <div className="flex flex-column items-center justify-center my-auto">
            <CircleLoader />
        </div>
    );
};
