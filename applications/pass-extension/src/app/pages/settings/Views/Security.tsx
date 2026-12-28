import type { FC } from 'react';

import { Clipboard } from '@proton/pass/components/Settings/Clipboard';
import { LockSettings } from '@proton/pass/components/Settings/LockSettings';

import { usePermissions } from '../../../../lib/hooks/usePermissions';
import { CLIPBOARD_PERMISSIONS } from '../../../../lib/utils/permissions';

export const Security: FC = () => {
    const { enabled, request } = usePermissions(CLIPBOARD_PERMISSIONS);

    return [
        <LockSettings key="lock" />,
        <Clipboard key="clipboard" disabled={!enabled} activate={request} />,
    ];
};
