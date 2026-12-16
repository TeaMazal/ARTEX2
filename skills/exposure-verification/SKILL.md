---
name: exposure-verification
description: "Invoke this skill when traffic_signals or traffic_verify_plan reports exposed files, API specifications, credentials, or weak transport security (.env, .git, actuator, pprof, source maps, OpenAPI/Swagger, plaintext credentials, secret leaks) and you need to verify each lead with minimal requests and bind real evidence before reporting."
---

# exposure-verification: confirm exposed files and credentials from recorded traffic

Use this skill for in-scope hosts where `traffic_signals` / `traffic_verify_plan` reports
`exposed_file`, `api_spec_exposed`, `graphql_introspection`, `sourcemap_exposed`,
`sensitive_url_param`, `cleartext_credentials`, or `secret_leak`. Each signal carries a
`sample_id` and a deterministic `next_step`.

## Verification steps

1. `traffic_get` the sample exchange and confirm the captured body/header marker matches the
   signal. A 404 or empty body elsewhere is not proof.
2. If the response was recorded in the current task and scope, that exchange may already be
   enough evidence; bind it. Otherwise replay the exact request once with `traffic_replay` /
   HTTP tool and bind the new exchange.
3. For a leaked credential, confirm it is live with the smallest target-side check that does
   not change state (an identity endpoint, a read-only call). Record its scope and expiry
   without copying the whole value into a finding.
4. For an exposed config file (appsettings.json, application.properties, web.config,
   docker-compose.yml, .sql) confirm the marker fields described in the signal detail.
5. For plaintext credentials (`cleartext_credentials`), verify the equivalent HTTPS response
   or presence of Secure cookies to state the impact precisely.

## Rules

- Never request files outside the declared scope; one request per lead, with the session's
  smallest payload.
- Treat exposed secrets as sensitive: mask them in findings and reports; never bind a cookie
  or token value verbatim if a redacted excerpt proves the same point.
- If a signal is low severity (Swagger UI page, server banner, missing SameSite), record it as
  hardening unless chained into an access-control or credential impact.
- A verified exposure is reported with the bound sample exchange; an unverified marker stays a
  lead in notes or facts.
