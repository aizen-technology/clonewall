# Backend and API

Every client, however hardened, ends at your API. A cloner who can't read your app can still record its traffic and
replay it, and REA's `export_environment_bundle` turns one recording into a backend that answers like yours. This is
where the lasting defences live: they deny the live access an agent needs to verify a clone (steps 7 and 8 in
threat-model.md). Most cloning goes through four OWASP API Top 10 (2023) categories: API1 object-level
authorization, API3 object-property authorization, API4 unrestricted resource consumption, API6 sensitive business
flows.

## Tier 1 — lasting

- **Per-object authorization on every read (API1).** Check ownership "in every function that accesses a data source
  using an ID from the user". Filter by the caller (user, class, tenant, plan) in the query itself:
  `findFirst({ where: { id, ownerId: session.userId } })`, not `findUnique({ where: { id } })` then a check in the UI.
  A list endpoint that returns the whole catalogue to any session is the most common way a product's data gets cloned.
- **Row-level security where the client talks to the database.** Supabase: every table in an exposed schema needs
  `enable row level security` plus policies on `auth.uid()`; the anon key is in every client. Firebase: rules scoped to
  `request.auth.uid`, never `if true`, never test mode, and "any signed-in user" only for genuinely shared data.
- **Thin, role-specific responses (API3).** A learner's view of a quiz has no answers; a buyer's view of a listing has
  no cost price. Build a serializer or DTO per audience instead of returning ORM rows. In Next.js, RSC props and
  `__NEXT_DATA__` are fully public: pass only the fields a component renders.
- **Grade, price, rank and call models on the server.** Accept the user's inputs, return the result. System prompts,
  tool definitions and provider keys never reach the client.
- **Per-user quotas, not per-IP (API4).** Scrapers rotate residential proxies; one proxy network ran over 20,000
  accounts at once in Anthropic's distillation report. Key limits on the user, API key or session
  (express-rate-limit `keyGenerator`, Nest throttler `getTracker`), keep an IP limit only as a second layer, store
  counters in a shared store (Redis) when you run more than one instance, and set `trust proxy` to the real hop count,
  never `true`. Weight by cost: rows returned, query complexity, export size. Add a daily per-account cap.
- **Clamp page sizes.** Never pass `limit`/`take`/`pageSize` from the request straight to the query: `Math.min(n, 100)`
  or a schema `max()`. Prefer cursor pagination.
- **Anomaly and cross-account detection.** Alert on sessions that touch a large share of the ID space, walk IDs in
  order, keep uniform timing, never load assets or telemetry, or run around the clock. Correlate across accounts:
  synchronised activity, identical request patterns, shared payment methods and devices. That is how Anthropic caught
  ~24,000 fraudulent accounts (Feb 2026).
- **IDs are not secrets.** RFC 9562 says UUIDs "MUST NOT be used as security capabilities", and UUIDv7 leaks creation
  order. Use a random public ID (UUIDv4 or a random slug) externally, keep sequential or v7 keys internal, and still
  authorize every lookup.
- **Internal routes not reachable from the edge.** Task callbacks, admin and health endpoints sit behind a separate
  service identity or network path, not just a header check.

## Tier 2 — raises the cost

- **Verify attestation on the server** (Play Integrity `decodeIntegrityToken`, App Attest chain and counter, App
  Check `verifyToken` / `enforceAppCheck`) for sensitive calls. Bind tokens to the request (Play Integrity
  `requestHash`, App Attest assertion over the request, limited-use App Check tokens) and reject reuse. Treat a missing
  attestation as a risk signal, since a modified app can skip the call. Deny, not just log, once rollout is stable.
- **Verify bot challenges on the server.** Cloudflare: "The client-side widget alone does not protect your forms."
  Call siteverify for every token; check `success`, `hostname` and `action` (and `score` for reCAPTCHA v3); tokens are
  single-use and valid 300 s, and Cloudflare's own replay rejection is eventually consistent, so record used tokens
  for high-value flows; fail closed on errors. Never ship the secret key or always-pass test keys.
- **Replay-resistant tokens.** Short-lived access tokens bound to a device key (DPoP, RFC 9449) make a captured HAR
  useless; refresh on the server; revoke on anomaly.
- **GraphQL.** Introspection off in production, field suggestions off (Apollo `hideSchemaDetailsFromClientErrors`,
  graphql-armor `blockFieldSuggestions`), depth and cost limits, persisted queries for first-party clients.
- **No public API contract.** OpenAPI, Swagger UI and GraphQL SDL only in development or behind auth.
- **Canary records and watermarks** — see agents.md. If they appear in a competitor's product, you have evidence.

## What to hand off

If the backend belongs to another team, write each fix as: endpoint, current behaviour (with evidence), proposed
behaviour, why. Do not change a repo the user does not own. When the app requests attestation or a challenge but the
verifying code lives elsewhere, clonewall reports it as "unknown: confirm in the backend repo"; resolve it there.
