# Audit workflow

Run the steps in order. Record each finding with an ID (`CLONE-001`…), severity, evidence tag, location, who fixes it
(this repo, backend, infra, mobile release) and the fix.

## 1. Inventory

- Platforms that ship, and the build outputs for each (web `dist`/`.next/static`, APK/AAB, IPA, Electron installer).
  Ask the user for a release build of each if one is not in the repo: the artefact is what the attacker starts from.
- The valuable assets (see the table in threat-model.md). Rank them before you start; it decides severity later.
- How the client reaches the backend: direct, through a BFF or proxy, through a gateway.

## 2. Static scan

Run `scan_project` (or `npx -y clonewall scan <path> --format json`) on the source tree, then again on each shipped
artefact: a build folder (`dist`, `.next/static`, an installed app folder), or the file itself (`.apk`, `.aab`, `.ipa`,
`.xapk`, `.asar`). Artefact scans read inside the archive without extracting it. Keep each finding's ID, evidence tag
and cloning step. Treat `unknown` findings as questions to resolve in the steps below, not as defects; "verified in
another repo" findings (attestation, bot challenges) get resolved in that repo.

## 3. Walk the attacker's toolkit, platform by platform

For each platform, ask what each tool in the threat model yields from this app:

- **Web:** open the built JS. Are there source maps? Readable function names? Hard-coded API paths, feature flags,
  admin routes, permission lists? Business rules? Fixture or demo data with real content?
- **Android:** would JADX show readable class names (minification off)? Strings with endpoints and keys? Is the app
  debuggable? Does it allow backup and cleartext?
- **iOS:** class and method names in the binary (Swift and Objective-C keep many), ATS exceptions, keys in plists.
- **Desktop:** is the JS in a plain folder or a bare asar? Do fuses allow RunAsNode or `--inspect`? Does any
  single-executable bundle (SEA, Bun, Deno, PyInstaller) carry secrets or maps?
- **AI features:** is any prompt, tool definition, model file or provider key in the client?

## 4. Checks a scan cannot do

These need reading the code paths, and where possible a real response from a dev or staging environment (never
production unless the user explicitly allows it).

1. **Payload over-exposure.** For each list and detail endpoint, compare the fields returned with the fields the
   screen renders. Flag answer keys, internal scores, other users' data, full records where a summary would do,
   and IDs that make enumeration easy.
2. **Per-object authorization.** Can one user's session list or fetch objects that belong to another user, class,
   tenant or plan? Look at how the server filters by the caller, not at how the client hides things.
3. **Bulk extraction.** Can a session page through the whole catalogue? Is there a per-user or per-session quota and an
   alert on unusual volume? If the limit lives outside the code (gateway, WAF), mark it `unknown` and say who can confirm.
4. **Client-side logic.** List decisions made on the client that a competitor would value or a cheater would fake:
   grading, pricing, eligibility, ranking, anti-fraud. Each is a candidate to move to the server.
5. **Server verification of client signals.** Attestation tokens, bot challenges, app version checks: are they verified
   on the server, bound to the request (Play Integrity `requestHash`, App Attest assertion, limited-use App Check),
   single-use, and does a failed check deny access or only log? Is a missing token treated as a risk signal?
6. **Auth friction.** Can sign-up or login be scripted at volume? Is there a challenge, a progressive delay, an
   account-creation limit?
7. **Proxies and gateways.** Does a BFF or proxy forward any path and method, with its own credentials attached?
8. **Secrets.** Any key the client holds must be safe to publish. Check public-prefixed env vars and keys in shipped
   artefacts, and whether each is restricted (referrer, bundle ID, scope, quota).
9. **Replay.** Take one recorded request (from a HAR or proxy) and ask: could it be replayed tomorrow, from another
   machine, with a different body? Short-lived, device-bound (DPoP) or request-bound tokens make the answer no.
10. **The verification loop.** How many requests could an agent make to compare its clone with yours before anything
    notices? Look for per-account daily caps, cross-account correlation and alerts, not just per-minute limits.
11. **Detection and legal readiness.** Canary records, watermarks, licence notice, terms, evidence-grade logs. Use
    agents.md and legal.md; most of this is `unknown` from code and needs the user.

## 5. Rank and hand off

Severity is value to a cloner × ease of extraction:

- **Critical:** a live secret in shipped output; any session can pull the whole valuable dataset.
- **High:** valuable logic or data reachable with modest effort; no per-user limits on bulk endpoints.
- **Medium:** hardening gaps that make extraction faster (source maps, no minification, open proxy, cleartext).
- **Low:** missing defence-in-depth (pinning, attestation not yet adopted) where Tier 1 already holds.

Prefer fixes that cut steps 7 and 8 (pulling data, verifying the clone) over steps 2 and 3 (unpacking, reading): an
agent that cannot replay against you ends with evidence its own tool will not call verified.

Split the fixes by owner. Many lasting fixes are on the backend; write them as a hand-off, do not change a repo the
user does not own.

## 6. Verify

After each fix, re-run the scan and repeat the manual check that found the problem. Add a test where the codebase has
tests, for example a proxy test that an unlisted path returns 404.
