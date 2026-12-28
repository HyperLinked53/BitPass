import type { FC, FormEvent } from 'react';
import { useRef, useState } from 'react';

import { Button } from '@proton/atoms/Button/Button';
import { InputField } from '@proton/atoms/InputField/InputField';
import PasswordInputTwo from '@proton/components/components/v2/input/PasswordInput';
import { Card } from '@proton/pass/components/Layout/Card/Card';
import { PassTextLogo } from '@proton/pass/components/Layout/Logo/PassTextLogo';
import type { TypedFormElement } from '@proton/pass/types/utils/dom';
import { obfuscate } from '@proton/pass/utils/obfuscate/xor';
import { serialize } from '@proton/pass/utils/object/serialize';

import type { BitwardenLoginResult } from '../../../../lib/bitwarden/client';
import { TwoFactorProvider } from '../../../../lib/bitwarden/client';
import { BITWARDEN_SERVERS } from '../../../../lib/bitwarden/servers';
import { pageMessage, sendMessage } from '../../../../lib/message/send-message';
import type { BitwardenCredentials } from '../../../../types/messages';
import { WorkerMessageType } from '../../../../types/messages';

const PROVIDERS = new Map<number, string>([
    [TwoFactorProvider.Authenticator, 'Authenticator app'],
    [TwoFactorProvider.Yubikey, 'YubiKey OTP'],
    [TwoFactorProvider.Email, 'Email'],
]);

type Challenge = Exclude<BitwardenLoginResult, { type: 'success' }>;
type Fields = 'server' | 'email' | 'password' | 'code' | 'remember';

export const SignIn: FC = () => {
    const form = useRef<HTMLFormElement>(null);
    const [challenge, setChallenge] = useState<Challenge>();
    const [provider, setProvider] = useState<number>();
    const [loading, setLoading] = useState(false);
    const [error, setError] = useState<string>();
    const [info, setInfo] = useState<string>();

    /** The password only lives in its (uncontrolled) input: never in the React state */
    const getCredentials = (): BitwardenCredentials => {
        const { server, email, password, code, remember } = (form.current as unknown as TypedFormElement<Fields>).elements;
        return {
            server: server.value,
            email: email.value,
            password: serialize(obfuscate(password.value)),
            ...(challenge?.type === 'device-otp' ? { deviceOtp: code.value } : {}),
            ...(challenge?.type === 'two-factor' && provider !== undefined
                ? { twoFactor: { provider, token: code.value, remember: remember.checked } }
                : {}),
        };
    };

    const run = async (job: () => Promise<string | undefined>) => {
        setLoading(true);
        setError(undefined);
        setInfo(undefined);
        setError(await job().catch(() => 'Something went wrong. Please try again.'));
        setLoading(false);
    };

    const sendCode = (type: 'two-factor' | 'device-otp') =>
        run(async () => {
            const payload = { ...getCredentials(), type };
            const res = await sendMessage(pageMessage({ type: WorkerMessageType.BITWARDEN_SEND_CODE, payload }));
            if (res.type === 'error') return res.error;
            setInfo('A verification code was sent to your email address.');
        });

    const selectProvider = (next: number) => {
        setProvider(next);
        setInfo(undefined);
        if (next === TwoFactorProvider.Email) void sendCode('two-factor');
    };

    const onSubmit = (evt: FormEvent) => {
        evt.preventDefault();
        void run(async () => {
            const res = await sendMessage(
                pageMessage({ type: WorkerMessageType.BITWARDEN_LOGIN, payload: getCredentials() })
            );
            if (res.type === 'error') return res.error;

            /** On success, the worker's status update shows the settings */
            const { result } = res;
            if (result.type === 'success') return;
            setChallenge(result);

            if (result.type === 'two-factor') {
                const supported = [...PROVIDERS.keys()].filter((id) => result.providers.includes(id));
                if (!supported.length) {
                    return 'Your two-step login methods are not supported here (passkey, security key and Duo). Add an authenticator app or email method in the Bitwarden web vault.';
                }
                selectProvider(supported[0]);
            }
        });
    };

    const twoFactor = challenge?.type === 'two-factor' && provider !== undefined;
    const needsCode = twoFactor || challenge?.type === 'device-otp';

    return (
        <div className="m-auto w-full max-w-custom py-8" style={{ '--max-w-custom': '24rem' }}>
            <div className="flex justify-center mb-6">
                <PassTextLogo className="logo" style={{ blockSize: '2rem', fill: 'var(--text-norm)' }} />
            </div>

            <form ref={form} onSubmit={onSubmit} data-protonpass-autosave-ignore className="flex flex-column gap-3">
                <div className={needsCode ? 'hidden' : 'flex flex-column gap-3'}>
                    <label className="text-semibold text-sm" htmlFor="server">
                        Bitwarden server
                    </label>
                    <select id="server" name="server" className="field w-full p-2 rounded border bg-norm color-norm">
                        {BITWARDEN_SERVERS.map(({ id, label }) => (
                            <option key={id} value={id}>
                                {label}
                            </option>
                        ))}
                    </select>
                    <InputField
                        autoComplete="username"
                        autoFocus
                        dense
                        disabled={loading}
                        label="Email address"
                        name="email"
                        required
                        type="email"
                    />
                    <InputField
                        as={PasswordInputTwo}
                        autoComplete="current-password"
                        dense
                        disabled={loading}
                        label="Master password"
                        name="password"
                        required
                    />
                </div>

                {challenge?.type === 'device-otp' && (
                    <span className="block">
                        Bitwarden does not know this browser yet. Enter the verification code sent to your email address.
                    </span>
                )}

                {twoFactor && (
                    <fieldset className="flex flex-column gap-1 border-none p-0 m-0">
                        <legend className="text-semibold text-sm mb-2">Two-step login</legend>
                        {[...PROVIDERS].map(
                            ([id, label]) =>
                                challenge.providers.includes(id) && (
                                    <label key={id} className="flex items-center gap-2">
                                        <input
                                            type="radio"
                                            name="provider"
                                            checked={provider === id}
                                            disabled={loading}
                                            onChange={() => selectProvider(id)}
                                        />
                                        {label}
                                    </label>
                                )
                        )}
                    </fieldset>
                )}

                {needsCode && (
                    <InputField
                        key={provider ?? 'device'}
                        autoComplete="one-time-code"
                        autoFocus
                        dense
                        disabled={loading}
                        label="Verification code"
                        name="code"
                        required
                    />
                )}

                {twoFactor && (
                    <label className="flex items-center gap-2 text-sm">
                        <input type="checkbox" name="remember" />
                        Remember this browser for 30 days
                    </label>
                )}

                {info && (
                    <span role="status" className="block text-sm color-weak">
                        {info}
                    </span>
                )}

                {error && (
                    <div role="alert">
                        <Card type="danger" className="text-sm">
                            {error}
                        </Card>
                    </div>
                )}

                <Button pill shape="solid" color="norm" className="w-full mt-2" type="submit" loading={loading}>
                    {needsCode ? 'Verify' : 'Sign in'}
                </Button>

                {(challenge?.type === 'device-otp' || provider === TwoFactorProvider.Email) && (
                    <Button
                        pill
                        shape="ghost"
                        color="weak"
                        className="w-full"
                        disabled={loading}
                        onClick={() => sendCode(challenge?.type === 'device-otp' ? 'device-otp' : 'two-factor')}
                    >
                        Send the code again
                    </Button>
                )}

                {challenge && (
                    <Button
                        pill
                        shape="ghost"
                        color="weak"
                        className="w-full"
                        disabled={loading}
                        onClick={() => {
                            setChallenge(undefined);
                            setProvider(undefined);
                            setError(undefined);
                            setInfo(undefined);
                        }}
                    >
                        Back
                    </Button>
                )}

                <p className="text-sm color-weak text-center m-0 mt-4">
                    Your master password never leaves this browser. This is an unofficial client: it is not made or endorsed
                    by Bitwarden or Proton.
                </p>
            </form>
        </div>
    );
};
