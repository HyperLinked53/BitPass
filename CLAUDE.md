# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

BitPass: the Proton Pass browser extension, with its backend replaced by a Bitwarden vault (cloud US/EU, or one self-hosted server fixed at build time). Unofficial, GPL-3.0. Chromium only: `webpack.config.ts` refuses other targets, although the Firefox and Safari files are still here.

It is a subset of Proton's monorepo ([ProtonMail/WebClients](https://github.com/ProtonMail/WebClients) at `736fc748`): only `packages/`, `patches/`, `applications/pass` and `applications/pass-extension`. The root commit is the unmodified import, so this shows everything BitPass changed:

```sh
git diff $(git rev-list --max-parents=0 HEAD) HEAD
```

Root `package.json` scripts, `lint-staged` and `husky` mostly refer to `utilities/`, which Proton does not publish. They do not work here.

## Commands

Node 26.15.1, pnpm 12.30.1. Install from the repository root. A plain `pnpm install` fails (unpublished preinstall script and package registry):

```sh
pnpm install --frozen-lockfile --trust-lockfile --ignore-scripts --filter 'proton-pass-extension...'
```

Everything else runs from `applications/pass-extension`:

```sh
# Build into dist/ (load it unpacked in chrome://extensions, press Reload after each build)
API_ENV=proton.me BUILD_TARGET=chrome NODE_ENV=production npx webpack --config webpack.config.ts
# ...for a self-hosted server: add BW_SERVER=https://vault.example.com

npx tsc --checkers 1 --noEmit        # types, covers packages/pass as imported
npx oxlint --quiet <path>
npx oxfmt --check <path>

npx vitest run                       # all extension tests
npx vitest run src/lib/bitwarden     # the Bitwarden backend, takes seconds
npx vitest run src/lib/bitwarden/aliases.spec.ts -t "invalid"    # a single test
```

Shared code has its own suite: run `npx vitest run [file]` from `packages/pass`.

Known state of the checks:

- `src/tests/autofill.*.spec.ts` and `src/tests/autosave-fixtures.spec.ts` always fail (147 tests): they need page fixtures Proton does not publish.
- `src/lib/bitwarden` currently has `oxlint` and `oxfmt` findings.
- `server.spec.ts` is skipped unless `BW_TEST_SERVER` is the URL of a disposable Vaultwarden. Its interoperability test with Bitwarden's CLI also needs `BW_CLI`, `BW_CLI_SERVER` (HTTPS) and `NODE_EXTRA_CA_CERTS`. See the comment at the top of the file.

## Architecture

The Proton Pass UI, redux store and sagas (`packages/pass`) are kept, and still "call the Proton API". The extension's service worker answers those calls locally:

```
popup / settings pages / content scripts
   │  WorkerMessageType messages (src/types/messages.ts → src/app/worker/channel.ts)
service worker: src/app/worker/context/factory.ts wires everything
   │  sagas in packages/pass call api({ url: 'pass/v1/...' })
src/lib/bitwarden/api.ts      route table which answers with Proton-shaped responses
   │  mapper.ts               Bitwarden cipher ↔ Pass item
src/lib/bitwarden/client.ts   sign-in, tokens, sync, storage, HTTP to Bitwarden
   │  sdk.ts                  Bitwarden's official WASM SDK does all the cryptography
Bitwarden server
```

What this implies:

- **A Pass feature which calls a new endpoint needs a route in `api.ts`.** Unknown routes throw "Not available with Bitwarden", on purpose: nothing can fall through to Proton. Pass feature flags are switched on in `ENABLED_FEATURES` there.
- **Vaults are synthetic.** Pass "shares" are My Vault (`personal`), each Bitwarden folder, each organization collection, and the archive. `shareOf` decides where a cipher is shown, so moving an item between vaults changes its folder or collection.
- **Changes reach the UI through events.** `client` calls `api.onVaultChange(prev, next)`, which records a versioned change list, and Pass' normal event polling saga reads it.
- **Edits are diffs.** `applyPassItem` in `mapper.ts` only writes what the user changed and leaves the rest of the cipher as it was. Never rebuild a cipher from a Pass item: linked fields, app URIs, attachments and similar data which Pass cannot represent would be lost.
- **`crypto.ts` does not encrypt.** It implements Pass' `PassCrypto` interface as plain encoding between two parts of the same process. The encryption happens in the SDK, right before an item leaves for the server.
- **Master password re-prompt** items are masked in the worker (`maskCipher`, `ItemFlag.Masked`) until `BITWARDEN_REVEAL`. The low bit of an item's revision says if it was masked, so that edits made without its secrets are refused.
- `sdk.ts` imports only the SDK's JS glue. Importing the package index at runtime adds a top-level await to the service worker, which then misses wake-up events. Elsewhere use `import type`; `mapper.ts` mirrors the SDK enums for this reason.
- `packages/pass` reaches extension-only features through optional members of `PassCoreContext` (for example `generateUsername`), implemented in `src/lib/components/Extension/ExtensionCore.tsx`. Files newly imported from `@proton/pass` may need an entry in the `exports` of `packages/pass/package.json`.

Features added on top, each with a settings tab in `src/app/pages/settings/Views`: `authenticator.ts` (one-time import of Proton Authenticator exports into `totp`), `aliases.ts` (username generator and email alias services) and `duckduckgo.ts` (DuckDuckGo has no API keys, so it reads the token from its website's own request, only after a click on Connect).

## Security invariants

- The master password is never stored. The vault key is only in `chrome.storage.session`, while unlocked. On disk, vault content is the server's ciphertext, and session tokens and the alias service settings are encrypted with the vault key. The account name, email address, server and extension preferences are plain text. New persisted secrets go through `client.setSecret` and must be removed in `logout`.
- `bwDevice` is the deliberate exception: it survives sign-out and holds, unencrypted, the device id and the "remember this device" two-step token for each email. They are needed before the vault can be unlocked, and are useless without the master password.
- The CSP in `webpack.config.ts` limits connections to the Bitwarden hosts from `servers.ts` and the exact endpoints in the `connect` fields of `ALIAS_SERVICES`. A new destination has to be added in one of those two. Both files are imported by the webpack config, so keep them free of runtime imports.
- Messages which return or change secrets belong in `strictOriginCheck` in `src/app/worker/channel.ts`, so that content scripts cannot send them.
- Alias services create a real address for each request: only call them on an explicit click, never to render a preview.
- `parseKdf` in `client.ts` rejects weak KDF parameters from the server. Do not relax it.
