import type { ComponentPropsWithoutRef } from 'react';

import { PASS_APP_NAME } from '@proton/shared/lib/constants';
import clsx from '@proton/utils/clsx';

export const PassTextLogo = ({ className, ...rest }: ComponentPropsWithoutRef<'svg'>) => (
    <svg
        xmlns="http://www.w3.org/2000/svg"
        viewBox="0 0 92 24"
        className={clsx('logo with-wordmark', className)}
        role="img"
        aria-label={PASS_APP_NAME}
        {...rest}
    >
        <text x="2" y="20.5" fontSize="24" fontWeight="700" textLength="88">
            {PASS_APP_NAME}
        </text>
    </svg>
);
