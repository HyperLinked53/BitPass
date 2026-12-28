import { type FC, useState } from 'react';

import type { ItemRevision } from '../../types/data/items';
import { ItemFlag } from '../../types/data/items';
import type { XorObfuscation } from '../../utils/obfuscate/xor';
import { usePassCore } from '../Core/PassCoreProvider';
import { Card } from '../Layout/Card/Card';
import { PasswordForm } from '../Lock/PasswordForm';

/** Shown in place of the secrets of a masked item: they are only handed
 * out by the worker once the master password has been verified there. */
export const ItemReprompt: FC<{ revision: ItemRevision }> = ({ revision: { itemId, flags } }) => {
    const { revealItem } = usePassCore();
    const [state, setState] = useState({ loading: false, error: false });

    if (!revealItem || !(flags & ItemFlag.Reprompt)) {
        return <Card className="mb-3">Your organization hides the password of this item.</Card>;
    }

    const onSubmit = async (password: XorObfuscation) => {
        setState({ loading: true, error: false });
        const ok = await revealItem(itemId, password).catch(() => false);
        setState({ loading: false, error: !ok });
    };

    return (
        <Card className="mb-3">
            <span className="block mb-3">This item is protected. Enter your master password to see or edit it.</span>
            <PasswordForm id="item-reprompt" loading={state.loading} submitLabel="Show item" onSubmit={onSubmit} />
            {state.error && (
                <span role="alert" className="block color-danger text-sm mt-2">
                    Wrong master password
                </span>
            )}
        </Card>
    );
};
