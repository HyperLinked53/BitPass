import type * as Sdk from '@bitwarden/sdk-internal';
/** Only the JS glue is imported. The package index instantiates the WASM with a top-level
 * await, which would turn the service worker entry async and make it miss wake-up events. */
import * as glue from '@bitwarden/sdk-internal/bitwarden_wasm_internal_bg.js';

export type BitwardenSdk = typeof Sdk;
export const BITWARDEN_WASM = 'bitwarden.wasm';

let sdk: Promise<BitwardenSdk> | undefined;

/** Loads Bitwarden's official crypto SDK (same build as their own browser extension) */
export const loadSdk = (getBytes: () => Promise<BufferSource>): Promise<BitwardenSdk> =>
    (sdk ??= (async () => {
        const { instance } = await WebAssembly.instantiate(await getBytes(), {
            './bitwarden_wasm_internal_bg.js': glue as unknown as WebAssembly.ModuleImports,
        });
        (glue as any).__wbg_set_wasm(instance.exports);
        return glue as unknown as BitwardenSdk;
    })().catch((err) => {
        sdk = undefined;
        throw err;
    }));
