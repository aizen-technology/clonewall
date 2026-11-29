# Web apps

The attacker's toolkit is a logged-in browser, DevTools, HAR captures and your JS bundles. Everything in the bundle
is public, whatever the minifier did.

## Tier 1 — lasting

- **Keep logic on the server.** Server components, API routes or the backend should do grading, pricing, ranking,
  eligibility and anything else a competitor would value. The client sends inputs and renders results.
- **Thin responses.** Return only the fields the current screen renders. Split "student" and "editor" payloads rather
  than hiding fields in the UI. Validate responses against a strict schema on the client so extra fields get noticed
  in review.
- **No secrets in the bundle.** Anything under `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `EXPO_PUBLIC_`, `PUBLIC_` or
  similar is inlined into JS. Put real secrets in server-only code (`import 'server-only'` in Next.js).
- **A proxy or BFF forwards a list, not everything.** If the web server proxies to a backend with its own credentials,
  forward only the route prefixes and methods the app calls and answer anything else with 404.
- **Don't bundle real content.** Demo or fixture data in the bundle ships to everyone. Load it from the API with the
  same access rules as real content.
- **Server Actions are public endpoints.** Next.js documents that exported actions are reachable by a direct POST and
  that a page-level auth check does not cover them. Check the session and the object's owner inside every action and
  return only the fields the UI needs. Keep data-access modules behind `import 'server-only'`.
- **AI features stay on the server.** No provider calls from the browser (`dangerouslyAllowBrowser`), no system
  prompts or tool definitions in client code. The prompt is often the most valuable part of the feature.
- **Database-from-the-browser stacks need RLS.** Supabase anon keys and Firebase config ship to everyone; the rules are
  the only access control (see backend.md).

## Tier 2 — raises the cost

- **Bot challenge on login and sign-up**, verified on the server (Cloudflare Turnstile, reCAPTCHA, hCaptcha). Pair it
  with progressive delays on failures.
- **Signed, short-lived URLs** for media and downloads, scoped to the user.
- **Per-user watermarks or canary records** in high-value content so a copy can be traced back.
- **Strict CORS**: your own origins only. Strict CSP and `frame-ancestors 'none'` stop the app being framed by a
  look-alike.

## Tier 3 — buys time

- **Production source maps off.** This is the single most valuable static fix: a map with `sourcesContent` hands over
  your original source, and REA rates it high. Agents recognise maps by content, so renaming them does not help, and
  inline `data:` maps count too. Next.js: leave `productionBrowserSourceMaps` unset or false. Vite: `build.sourcemap`
  false or `'hidden'` with the `.map` files kept out of the deploy. Webpack: no `devtool` source maps in production.
  Sentry: keep `deleteSourcemapsAfterUpload` at its default (true) in Next.js, and set
  `sourcemaps.filesToDeleteAfterUpload` in the Vite/webpack/esbuild/Rollup plugins.
- **Targeted obfuscation.** If one client module must stay on the client and is valuable (an anti-cheat heuristic,
  a tracker), obfuscate just that module (for example with `javascript-obfuscator`), and measure the size and speed
  cost. Never obfuscate the whole app; it hurts users more than attackers.
- **WASM is not a vault.** It decompiles (a fine-tuned 7B model reached 43% re-execution in 2024) and runs headless
  in any JS engine. Treat it like minified JS, and strip `name` and DWARF sections from release builds.
- **No public map of the app.** robots.txt `Disallow` lines, public OpenAPI or GraphQL schemas and directory listings
  tell an agent where to look first.

## Checks

`npx -y clonewall scan .next/static` (or `dist`, `build`, `out`) shows what actually shipped. To see the app as a
cloner does, open DevTools on production, save a HAR of the main flows, and read each response next to its screen. Grep the built JS for
your API paths, permission names and any field names from step 4 of the audit workflow.
