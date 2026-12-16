---
name: graphql-security
description: "Invoke this skill when recorded traffic shows a GraphQL endpoint (or traffic_signals reports graphql_introspection) and you want to turn the recorded schema and queries into authorized, evidence-backed GraphQL tests: introspection exposure, unfiltered field access, cross-user object reads, and query-cost abuse within budget. Verify on recorded samples and minimal replayed requests; bind the proof exchange before reporting."
---

# graphql-security: from recorded GraphQL traffic to verified findings

Use this skill for in-scope GraphQL endpoints seen in recorded traffic: `/graphql`, `/api/graphql`,
`/v1/graphql`, or a route whose bodies contain `query`/`mutation`/`operationName`.

## Read the recorded evidence first

1. `traffic_signals` and `traffic_verify_plan` for the host: `graphql_introspection` (a recorded
   introspection response with `__schema`), plus any `sensitive_url_param`, `cleartext_credentials`,
   `access_gap`, or `weak_jwt` leads on the same host.
2. `traffic_surface` to list recorded GraphQL routes and their sample exchanges; `traffic_get`
   the introspection sample and a few mutation/query samples.
3. From the schema, note object types with an `id`, user-scoped fields (emails, orders, invoices,
   files), and mutations that accept an id. These are the candidates for BOLA/IDOR.

## Verification plan

- **Introspection exposure** (low/medium): confirm the endpoint answers an introspection
  query without authentication, or with a normal account, and record the response shape.
  Introspection alone is hardening unless it exposes admin-only schema/fields.
- **Field-level access**: replay a query that requests fields the current account's UI does not
  show; a 200 with another user's data is a finding, an error is only a lead.
- **Cross-user object read (BOLA/IDOR)**: take an object id produced by one recorded actor, then
  replay the query/mutation with another recorded account's authorization. Compare
  `traffic_object_flow` candidates and the sample response fields; a cross-account 2xx with the
  other user's data confirms it.
- **Query depth/cost**: only within the task's budget; avoid unbounded nested queries that can
  exhaust the target.
- **Batching/aliasing**: test a small number of aliased operations in one request; confirm the
  response actually returns the multiplied data.
- **Auth consistency**: compare the same query with no token, one user token, and another user
  token; a missing auth check on one GraphQL route is a real finding.

## Rules

- Respect the task scope and egress; do not send queries to hosts outside it.
- Bind the confirming request/response exchange as evidence with `bind_finding_traffic`; a
  schema observation is not a finding by itself.
- Do not dump large result sets; request the minimal fields that prove the impact.
- Prefer `traffic_get` on recorded exchanges before replaying; if you replay, record the new
  exchange id and cite it in the finding.
