# <App> — Anti-clone audit

> Date: <YYYY-MM-DD> · Commit: <sha> · Mode: read-only · Scope: <repos and platforms> · Tool: clonewall <version>

## 1. Threat model

Two or three sentences: who would clone this, what they want (rank the assets), and what toolkit they have for each
platform in scope. Link threat-model.md rather than repeating it.

## 2. What a cloner does not get

What is already done well, with evidence (file:line). This tells the reader what not to spend time on.

## 3. Findings

| ID | Severity | Owner | Evidence | Cloning step it cuts | Finding |
| --- | --- | --- | --- | --- | --- |
| CLONE-001 | HIGH | backend | seen | 7 pull data | One line, plain words |

### CLONE-001 — <title> (<SEVERITY>)

- **What:** what an attacker can do, in one or two sentences.
- **Evidence:** file:line or the request and response observed (secrets redacted). Tag: seen / inferred / unknown.
- **Impact:** what it costs the business if copied.
- **Fix:** the change, and its tier (1 lasting, 2 raises cost, 3 buys time).
- **Cuts:** which step of the cloning pipeline (threat-model.md) this fix makes expensive.

## 4. Hand-offs

Fixes owned by another team, one numbered line each: endpoint or component, current behaviour, proposed behaviour.

## 5. Fixes safe in this repo

Numbered, each one needing the user's go-ahead before code.

## 6. Detection and legal readiness

Canary records, per-account watermarks, cross-account correlation, licence notice, terms that forbid reverse
engineering and scraping, evidence-grade logs (agents.md, legal.md). Mark each present / absent / unknown. Legal items
carry "confirm with counsel".

## 7. Not checked

What the audit could not see (gateway rules, production config, a platform out of scope) and who can confirm it.

## 8. Sources

Links for any external claim (research, vendor docs).
