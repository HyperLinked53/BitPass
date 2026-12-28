import browser from '@proton/pass/lib/globals/browser';
import type { Maybe } from '@proton/pass/types/utils';

import { DUCKDUCKGO_API, parseToken } from './aliases';

type RequestDetails = { initiator?: string; requestHeaders?: { name: string; value?: string }[] };

export const readDuckDuckGoToken = ({ initiator, requestHeaders = [] }: RequestDetails): Maybe<string> => {
    /** No other website may choose the account in which the addresses are created */
    if (initiator !== 'https://duckduckgo.com') return;
    const header = requestHeaders.find(({ name }) => name.toLowerCase() === 'authorization')?.value;
    return header && /^bearer /i.test(header) ? parseToken(header) : undefined;
};

/** DuckDuckGo has no API keys: its website sends a token when it generates an address. Reads
 * it from this one request, and only between a click on "Connect" and the first match. */
export const onDuckDuckGoToken = (onToken: (token: string) => void) => {
    const listener = (details: unknown) => {
        const token = readDuckDuckGoToken(details as RequestDetails);
        if (!token) return;
        stop();
        onToken(token);
    };
    const stop = () => browser.webRequest.onSendHeaders.removeListener(listener);
    const extraInfo: any[] = ['requestHeaders', 'extraHeaders'];
    browser.webRequest.onSendHeaders.addListener(listener, { urls: [DUCKDUCKGO_API] }, extraInfo);
    return stop;
};
