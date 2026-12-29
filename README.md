# BitPass

BitPass is an unofficial Chromium extension that adapts the Proton Pass interface to work with a Bitwarden vault. It supports Bitwarden's US and EU servers and can be built for a self-hosted Bitwarden or Vaultwarden server. BitPass is an independent project with no affiliation with Proton or Bitwarden.

## Build and load

Use a Chromium-based browser on Chromium 140 or later, Node.js 26.15.1, and pnpm 12.30.1.

```sh
git clone https://github.com/HyperLinked53/bitpass.git
cd bitpass
pnpm install --frozen-lockfile --trust-lockfile --ignore-scripts --filter 'proton-pass-extension...'
cd applications/pass-extension
API_ENV=proton.me BUILD_TARGET=chrome NODE_ENV=production npx webpack --config webpack.config.ts
```

The filtered install uses the pinned dependencies in the lockfile and skips the upstream monorepo's install scripts.

1. Open your browser's extensions page, such as `chrome://extensions`, and enable **Developer mode**.
2. Choose **Load unpacked** and select `applications/pass-extension/dist`.
3. Open BitPass and sign in to your Bitwarden server.

For a self-hosted server, add `BW_SERVER=https://vault.example.com` before `npx webpack`, alongside the other environment variables. Rebuild to change the server URL. To update an unpacked installation, pull the latest changes, rebuild, and click **Reload** on the extensions page.

## Permissions and privacy

- BitPass requests access to HTTP and HTTPS pages so it can detect login forms, autofill credentials, and handle passkeys.
- Your vault and session tokens are encrypted on disk, and your master password is never stored. Your account name, email address, server and extension preferences are not encrypted.
- If you choose **Remember this browser for 30 days** when signing in, the token that replaces your two-step code is stored unencrypted and stays after you sign out. It cannot open your vault without your master password, but someone with both could skip the two-step check. Leave the option off if others can read this browser's files.
- When you generate an alias, BitPass contacts the provider you configured. Some providers receive the current site's hostname for the alias label or metadata.
- If you choose **Connect DuckDuckGo**, BitPass uses the browser's request permission to read the authorization token from DuckDuckGo's address-generation request.

## Tests

Run `npx vitest run src/lib/bitwarden` from `applications/pass-extension`. The server tests require `BW_TEST_SERVER` pointing to a disposable Vaultwarden instance. See the [extension notes](applications/pass-extension/README.md) for implementation details and upstream test fixture requirements.

## License and upstream notice

BitPass is derived from the Proton Pass browser extension in [ProtonMail/WebClients](https://github.com/ProtonMail/WebClients/tree/736fc748c00dce4d0fffb562f73ba1e9fbf2a019). The upstream code is copyright Proton AG.

BitPass modified the upstream code on December 28, 2026, to use the Bitwarden backend, add Proton Authenticator import and email alias integrations, and adapt the Chromium build and branding.

BitPass is distributed under the GNU General Public License, version 3 or later. See [LICENSE](LICENSE). The source tree includes upstream copyright and license notices.
