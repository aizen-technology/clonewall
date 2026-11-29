# Threat model: AI-assisted reverse engineering

## What changed

Reverse engineering used to need a specialist with days to spare. Agent toolkits now wrap the specialist tools so a
coding agent can drive them. The best known is **REA (Reverse Engineer Anything)**, `github.com/morluto/rea`, npm
package `rea-agents` (v6.10.1 in late Nov 2026), MIT licensed. It is a CLI, an MCP server and an agent skill for
Claude Code, Codex, Cursor and Gemini CLI. Its own pitch: "see a feature you like, then build it". For JavaScript and
Electron targets `npx -y rea-agents analyze-javascript-application <path>` works with nothing else installed.

REA adds no new attack. It makes existing attacks cheap enough for anyone. Assume the attacker has a logged-in
account, a rooted or jailbroken device or emulator, your shipped artefacts, unlimited patience and a model that reads
decompiled code fluently.

## The pipeline, and where to cut it

REA (and toolkits around it: GhidraMCP, ida-pro-mcp, jadx-mcp-server, Frida MCP servers, Burp and Caido MCP, Chrome
DevTools MCP) covers every step of a clone. clonewall tags each finding with the step it cuts.

| Step | What the agent does | What it needs from you | Where to cut it |
| --- | --- | --- | --- |
| 1 Acquire | Pulls APKs over adb, records browser sessions with full bodies, exports every script a page loads | Public bundles and installers | Ship premium code only to entitled sessions; keep models server-side |
| 2 Unpack | Opens ZIP/APK/IPA, asar, Node SEA, Bun, Deno, PyInstaller, .NET single-file, wxapkg | Unencrypted containers | asar integrity + OnlyLoadAppFromAsar; no secrets baked into binaries |
| 3 Recover source | Unbundles webpack, follows source maps to embedded source, JADX + `mapping.txt`, IL2CPP metadata, Dart strings | Maps with `sourcesContent`, mapping files, debug symbols | Ship no maps or symbols; R8, Flutter obfuscation, Hermes |
| 4 Map the API | Route and endpoint inventories from bundles, OpenAPI/GraphQL contracts | Literal routes, public schemas, introspection | No public schema; introspection off; logic on the server |
| 5 Attach at runtime | Chrome DevTools, the Node inspector, Frida, logcat | Inspector honoured, debuggable builds, WebView debugging | Fuses off, `debuggable=false`, no inspectable WebViews |
| 6 Capture and replay | Matches bundle endpoints to HAR traffic | Plaintext traffic through a proxy, replayable tokens | Request-bound attestation, DPoP, short-lived tokens; pinning only delays |
| 7 Pull data, reuse backend | `export_environment_bundle` turns one recording into a backend that answers like yours | A session that can page through data | Per-object auth, thin payloads, per-user quotas, RLS |
| 8 Verify the clone | Replays tests against your live service until the rebuild matches | Repeated live access | Rate limits, bot challenges verified server-side, attestation, silent degradation |

**Steps 7 and 8 are the strategic cut.** REA's reconstruction ledger will not mark a rebuilt feature verified without
`controlled-replay` evidence gathered against the real service; static facts alone stay "candidate obligations". An
agent starved of live access ends with `inferred` evidence that its own tool refuses to promote. Steps 2 to 5 are
where a static scanner earns its keep: the single most valuable static fix is not shipping `sourcesContent`, which
REA's own release audit rates high.

REA's documented limits: it does not decrypt encrypted PyInstaller or wxapkg payloads, reads V8 code cache and
bytenode only as bytes, has no FairPlay decryption and (in a bounded search) no Hermes decompiler. It says that with
the `EnableNodeCliInspectArguments` fuse off, "Electron ignores Inspector flags". These are gaps in REA, not in the
ecosystem: other MCP servers add live patching, debugger control and active replay.

## What the evidence says about defending

- **Obfuscation buys hours, not the game.** Quarkslab (Aug 2026) ran Claude Code fully autonomously against control
  flow flattening, MBA, opaque predicates, AES string encryption and RASP sensors: "never caught it defeating a
  protection. It routed around every one of them", by lifting decoders to Python or emulating them, in about 45
  minutes on average. Elastic (Apr 2026) gave Opus 4.6 IDA over MCP against 22 Tigress combinations: it solved 8 of
  20 by default and none of the heavy ones; hardening raised cost about 4.5x but re-solved every target already
  broken. Only custom anti-LLM schemes held (nested ChaCha20; a 3,000-function dispatch maze that returned ciphertext
  the agent accepted as the answer).
- **Single-shot benchmarks look kinder than agents.** Promon's 2,000-binary OLLVM study (vendor research, not its own
  product) found 20–36% recovery on x86 and 8.5% on ARM; JsDeObsBench (CCS 2025) found string obfuscation the hardest
  JS transform. An agent that can execute code erases most of that gap.
- **What held shares one property** (Quarkslab): "The secret must depend on something the attacker's execution
  environment cannot reproduce, and every failure to reproduce it must be indistinguishable from success." Agents
  commit early and rarely doubt; a crash is an oracle, a plausible wrong answer is not.
- **Attestation changes the economics** because the barrier is a hardware key, not understanding. Since May 2025 Play
  Integrity verdicts rest on hardware-backed signals and `MEETS_STRONG_INTEGRITY` needs a patch from the last year;
  spoofing needs a leaked, unrevoked keybox, which community reports describe as scarce. The cheap failures are all
  server-side: a token with no `requestHash` is "bound only to the device, but not to the specific request"; App Check
  tokens replay within their TTL; a leaked App Check debug token passes; Apple DTS warns a compromised app can simply
  skip App Attest, so a missing attestation is itself a risk signal.
- **Pinning and standalone RASP are friction.** Pinning was found in 6.7% of popular Android apps and Frida removes it
  routinely. Count it as protection against passive capture only.
- **Vendor claims are unverified.** Jscrambler, Guardsquare, Promon and others market "AI-resilient" protection; none
  has published an independent evaluation. Thales reports an agent read an unprotected app in ~3 minutes and gave up
  after ~7 hours on a protected one; Thales sells that product.
- **Behaviour you can see can be copied.** UI, flows and visible outputs will be rebuilt. The moat is what the client
  never receives: data the server meters, logic the server runs, and how fast you ship.

## Defences ranked by evidence

| Rank | Defence | What it stops |
| --- | --- | --- |
| 1 | Logic, prompts, models and secrets on the server; responses trimmed to the screen | Removes the asset from the client |
| 2 | Hardware attestation verified on the server, bound to the request, single-use; DPoP-bound tokens | Free reuse of your backend; replay of captured traffic |
| 3 | Per-user quotas, cost-weighted limits, cross-account correlation | Steps 7 and 8: bulk pulls and the verification loop |
| 4 | Environment-bound checks that fail silently ("plausible wrong answer"), reported to the server | The agent's iterate-until-it-works loop (experimental) |
| 5 | Layered obfuscation (flattening + MBA + string encryption) | Delays static reading roughly 2–5x |
| 6 | Renaming, minification, Hermes, WASM | Slows humans more than agents |
| 7 | Pinning, standalone RASP, root checks | Low-effort tooling only |

## What a cloner wants, and where it lives

| Asset | Usually exposed by | Lasting defence |
| --- | --- | --- |
| Content and data | List and detail APIs any session can page through; open Supabase/Firebase rules | Per-object authorization, RLS, thin payloads, per-user quotas, canary records |
| Scoring, pricing, ranking logic | Client bundles, mobile code | Run it on the server; client sends inputs, gets results |
| AI features | Prompts and provider calls in the client | Prompts, tools and model calls on the server, metered per user |
| ML models | Model files in the app or a public bucket | Serve inference from the server, or accept the model is public |
| Secrets and keys | Bundles, APKs, env vars with public prefixes, build args | Server-only secrets, restricted public keys |
| The API itself | Traffic capture, public schemas, introspection | Attestation, bot friction, rate limits, monitoring |
| UX and flows | Screenshots, the live app | None; ship faster and own the data |

## Out of scope for code fixes

Contract terms, trademark and passing off, patents, database rights and evidence-grade canaries give you grounds to
act once a clone appears; see [legal.md](legal.md). Tactics aimed at the agent itself (notices, canaries, tarpits,
behavioural detection) are in [agents.md](agents.md).
