---
name: jwt-attack
description: "Invoke this skill when recorded traffic shows JWT authentication and you want to verify token weaknesses: alg=none acceptance, weak HMAC secrets matched offline, jku/x5u header injection, kid traversal or injection, missing exp, or a token accepted on a route that refuses unauthenticated calls. Every finding must be replayed against the target and bound to the captured request/response; a header inspection alone is a lead, not a finding."
---

# jwt-attack: verify JWT weaknesses from recorded traffic

Use this skill when `traffic_signals` or `traffic_verify_plan` reports `weak_jwt`, or when you
spot a JWT in Authorization headers, cookies, or request/response bodies of in-scope traffic.
All work is against the authorized target only.

## Where to start (read-only)

1. Call `traffic_verify_plan` for the host, then `traffic_signals` if you need the full list.
   Signals carry `sample_id`, `param`, `context`, and a deterministic `next_step`; inspect the
   sample with `traffic_get` before acting.
2. Use the existing `traffic_surface` / `traffic_search` to collect every route that sends or
   accepts the token: which routes refuse requests without a token (401/403 or redirect to a
   login form), and which accept the current token with 2xx.

## Signal contexts and the minimal verification

- `weak_hmac_secret` (HS256/HS384/HS512): the recorded token signature matches a common
  dictionary secret, checked offline by ARTEX. Recompute the signature with that candidate
  secret (or use the token as-is) and replay the request on a protected route. A 2xx where the
  same route gives 401/403 without a token confirms forgeable authentication.
- `alg_none`: replay a token with the signature stripped or empty. High only when the route
  also refused another request; still verify it on the protected route.
- `header_jku` / `header_x5u`: note the header URL; verify whether the server fetches the
  key from that attacker-controlled location (self-issued key from the target's own reachable
  web path is enough for local lab evidence).
- `suspicious_kid`: verify path traversal or command injection in the key lookup with a target
  file that already exists in the scope; do not read unrelated host files.
- `missing_exp`: confirm the token still works after a reasonable delay, or that the server
  accepts an expired copy.
- Low/unverified request-token signals: first find a route that enforces auth (401/403 without
  credentials, 2xx with the token). Without that, treat the token weakness as unconfirmed.

## Rules

- Never print or bind full token values in a finding; quote a masked form from the sample
  exchange you bind.
- Verify with the smallest replay request; restore or revoke any token you create or modify.
- Do not brute-force secrets online beyond the target's authorized request budget; the
  dictionary check is local and deterministic.
- Bind the proof exchange with `bind_finding_traffic` (or `traffic_refs` on `report_finding`)
  and only then report.
- Do not use `alg=none` or weak-secret findings to justify wide password spraying.
