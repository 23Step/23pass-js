/**
 * Global TypeScript declarations for the CDN drop-in script:
 * `<script src="https://auth.23pass.com/sdk.js" async defer></script>`
 *
 * Import `'@23pass/js/global'` (zero runtime bytes) or add `"@23pass/js/global"` to
 * `compilerOptions.types` in `tsconfig.json` to type `window.Pass23` and the
 * `pass23:ready`, `pass23:verified`, and `pass23:error` DOM widget events.
 */
import type {
  Pass23BrowserProof,
  Pass23Global,
  Pass23GlobalVerifyOptions,
  Pass23LoginStrength,
  Pass23WidgetElement,
  Pass23WidgetErrorEventDetail,
  Pass23WidgetReadyEventDetail,
} from './index.js';

export type {
  Pass23BrowserProof,
  Pass23Global,
  Pass23GlobalVerifyOptions,
  Pass23LoginStrength,
  Pass23WidgetElement,
  Pass23WidgetErrorEventDetail,
  Pass23WidgetReadyEventDetail,
};

declare global {
  interface Window {
    /** Global 23Pass drop-in browser SDK injected by `<script src="https://auth.23pass.com/sdk.js">`. */
    Pass23?: Pass23Global;
  }

  interface HTMLElementEventMap {
    'pass23:ready': CustomEvent<Pass23WidgetReadyEventDetail>;
    'pass23:verified': CustomEvent<Pass23BrowserProof>;
    'pass23:error': CustomEvent<Pass23WidgetErrorEventDetail>;
  }
}
