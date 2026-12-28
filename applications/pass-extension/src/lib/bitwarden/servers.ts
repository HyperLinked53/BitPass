export type BitwardenServer = { id: string; label: string; api: string; identity: string; icons: string; web: string };

/** Origin of a self-hosted server, set at build time with `BW_SERVER=https://vault.example.com`.
 * Not a runtime option: the manifest's CSP only lets the extension connect to these hosts, so
 * that a bug or a malicious dependency has nowhere else to send the vault. */
declare const BW_SERVER: string | undefined;

const isLoopback = ({ hostname }: URL) => ['localhost', '127.0.0.1', '[::1]'].includes(hostname);

export const selfHostedServer = (origin: string): BitwardenServer => {
    const url = new URL(origin);
    if (url.protocol !== 'https:' && !isLoopback(url)) throw new Error('The Bitwarden server must use HTTPS');
    const base = url.href.replace(/\/+$/, '');
    return {
        id: 'self-hosted',
        label: url.host,
        api: `${base}/api`,
        identity: `${base}/identity`,
        icons: `${base}/icons`,
        web: base,
    };
};

const cloudServer = (id: string, tld: string, icons: string): BitwardenServer => ({
    id,
    label: `bitwarden.${tld}`,
    api: `https://api.bitwarden.${tld}`,
    identity: `https://identity.bitwarden.${tld}`,
    icons,
    web: `https://vault.bitwarden.${tld}`,
});

export const BITWARDEN_SERVERS: BitwardenServer[] = [
    cloudServer('us', 'com', 'https://icons.bitwarden.net'),
    cloudServer('eu', 'eu', 'https://icons.bitwarden.eu'),
    ...(typeof BW_SERVER === 'string' && BW_SERVER ? [selfHostedServer(BW_SERVER)] : []),
];

export const getServer = (id: string): BitwardenServer => {
    const server = BITWARDEN_SERVERS.find((candidate) => candidate.id === id);
    if (!server) throw new Error('Unknown Bitwarden server');
    return server;
};
