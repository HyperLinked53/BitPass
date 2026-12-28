import type { FC } from 'react';

import { ApplicationLogs } from '@proton/pass/components/Settings/ApplicationLogs';
import { Locale } from '@proton/pass/components/Settings/Locale';
import { Theme } from '@proton/pass/components/Settings/Theme';

import { Behaviors } from '../../../../lib/components/Settings/Behaviors';
import { Shortcuts } from '../../../../lib/components/Settings/Shortcuts';

export const General: FC = () => [
    <Locale key="locale" />,
    <Theme key="theme" />,
    <Behaviors key="behaviors" />,
    BUILD_TARGET !== 'safari' && <Shortcuts key="shortcuts" />,
    <ApplicationLogs key="logs" style={{ '--h-custom': '18.75rem' }} />,
];
