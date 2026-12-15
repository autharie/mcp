# The whole Autharie API from an agent

Spec id: `apicov`. Acceptance tags are `@spec-apicov-<n>`.

## Goal

An agent connected to `autharie-mcp` can find, read and call every operation of the Autharie API that a person can call, the operator backoffice included, and a developer's agent can use it against the local stack without the gateway.

## Context

- `autharie-mcp` has 10 hand-written tools (`apps/autharie-mcp/src/tools.rs`). The API has 207 operations (`openapi.json` of github.com/autharie/autharie). Nothing covers the backoffice (`/platform`, 41 operations), billing, agents, branding, members, roles or releases.
- The control plane serves its OpenAPI document at `GET /api-docs/openapi.json`, without authentication.
- The gateway authorizes each tool call with a Cedar policy on the tool's annotations: `TOOLS=read-only` lets members call the tools whose `readOnlyHint` is true (`scripts/setup-realm.sh`).
- Each tool forwards the caller's bearer token to the API, which checks organisation and platform rights. An API token carries no platform right, so the backoffice needs a user token.
- Testing the Dev offer on 2026-12-15 needed feature flags, tiers, data planes and the cluster inventory, all done by hand in the console or in SQL.

Decisions taken on 2026-12-15:

- Generic tools read the OpenAPI document; the curated tools stay. Curated tools for frequent flows are a later change, chosen from what agents actually call.
- The backoffice is covered. The API's own rights checks are the only gate on it.
- First target: the local stack, used by a developer's agent.

## Glossary

| Term | Definition | Rejected synonym |
| --- | --- | --- |
| operation | One method on one path of the API, named by its `operationId`. | endpoint, route |
| catalogue | The operations an agent may call: the OpenAPI document minus the machine operations. | registry |
| machine operation | An operation only a data plane, Herald or Stripe calls (heartbeats, action claims, reports, provider events), or one that returns a binary image. | internal endpoint |
| local login | The mode in which `autharie-mcp` gets its own user token from the local realm instead of forwarding the caller's. | dev auth |

## Invariants

- A call names an operation by `operationId`; the server builds the URL from the catalogue. No tool takes a raw path or a full URL. [type: the call arguments have no path field]
- Path parameters are percent-encoded as one segment each; a value with `/` cannot reach another route. [test]
- `call_read` calls only `GET` operations; `call_write` calls only the others. Each refuses the other kind without calling the API. [test]
- `call_read`, `search_operations` and `describe_operation` are annotated read-only; `call_write` is annotated destructive and not read-only, so the existing `TOOLS=read-only` policy keeps members off it. [test on `tools/list`]
- Machine operations are not in the catalogue: they are neither found, described nor called. [test]
- The caller's token is forwarded unchanged and never appears in a tool result, an error or a log line. [test]
- Local login starts only with the stdio transport and only when the API URL and the token endpoint are loopback (`localhost`, `127.0.0.1`, `::1`). Otherwise the process exits with an error before serving. [test]
- A tool result is at most 256 KiB of JSON text; a longer one is cut and says so. [test]
- The 10 existing tools keep their names, arguments and behaviour. [existing tests]

## Out of scope

- New curated tools.
- Use through the claude.ai connector or against production. Nothing here prevents it: the gateway path is unchanged.
- The FerrisKey MCP (`apps/ferriskey-mcp`).
- Uploads and binary downloads (portal and announcement images).
- Changing the gateway or the realm policies.

## Design

`apps/autharie-mcp`:

- `catalogue.rs`: fetches `/api-docs/openapi.json` from the API, keeps it for 10 minutes, and turns it into a list of operations: `operation_id`, method, path template, summary, tag, path and query parameters, request body schema. Machine operations are dropped by a frozen list of `operationId`s (below). `$ref`s in schemas are resolved up to depth 4 for `describe_operation`; deeper ones stay as `$ref` with the schema name.
- Four tools in `tools.rs`, added to `TOOL_NAMES`:
  - `search_operations` (read-only): `query` (words matched, case-insensitive, against the operation id, path, summary and tag) and optional `method`. Returns up to 25 operations: id, method, path, summary, `read` or `write`.
  - `describe_operation` (read-only): `operation_id`. Returns method, path, summary, description, parameters (name, in, required, schema) and the request body schema.
  - `call_read` (read-only): `operation_id`, `path_params` (object of strings), `query` (object of strings, numbers or booleans). `GET` only.
  - `call_write` (destructive, not read-only, not idempotent): `operation_id`, `path_params`, `query`, `body` (any JSON). `POST`, `PUT`, `PATCH`, `DELETE`.
  - Unknown `operation_id`: an error naming `search_operations`. Missing path parameter: an error naming it. The API's own refusals pass through as today (`api.rs`, `Fault`).
- `ApiClient` gains `put` and `patch`, and a `send` taking a method, so the four kinds share one path.
- Token source, an enum (no trait object): `Forwarded` reads the bearer from the request parts as today; `LocalLogin` holds a token from the realm's token endpoint (`grant_type=password`, client id, username, password from the environment) and refreshes it 30 s before it expires.
- `main.rs`: `--stdio` serves the same tools over stdin/stdout. `--local-login` requires `--stdio` and the loopback checks above. Environment: `AUTHARIE_MCP_TOKEN_URL`, `AUTHARIE_MCP_CLIENT_ID`, `AUTHARIE_MCP_USERNAME`, `AUTHARIE_MCP_PASSWORD`.
- README: how to register the local server with an agent (`cargo run -p autharie-mcp -- --stdio --local-login`).

Machine operations (frozen list):

`ack_dataplane_actions_handler`, `claim_actions_handler`, `ack_actions_handler`, `heartbeat_handler`, `set_service_handler`, `report_archive_handler`, `report_drill_outcome_handler`, `report_dump_restore_handler`, `push_logs_handler`, `report_outcome_handler`, `report_usage_metrics_handler`, `provider_events_handler`, `announcement_image_handler`, `portal_image_handler`, and every operation whose request body is not `application/json` (uploads).

## Acceptance

- `@spec-apicov-1` Scenario: `tools/list`. Then it holds the 10 existing tools and `search_operations`, `describe_operation`, `call_read`, `call_write`; the first three new ones have `readOnlyHint: true`, `call_write` has `readOnlyHint: false` and `destructiveHint: true`.
- `@spec-apicov-2` Scenario: `search_operations` with `feature flag`. Then the result lists the platform feature flag operations with their method and path, and no machine operation.
- `@spec-apicov-3` Scenario: `describe_operation` on a `POST` with a `$ref` body. Then the body schema is resolved and the path parameters are listed as required.
- `@spec-apicov-4` Scenario: `call_read` on a `GET` with a path parameter. Then the API receives that path with the parameter encoded, the caller's bearer, and the query; the result is the API's JSON.
- `@spec-apicov-5` Scenario: `call_read` on a `POST` operation, or `call_write` on a `GET`. Then the tool refuses and the API receives nothing.
- `@spec-apicov-6` Scenario: a path parameter `a/../b`. Then the API receives `a%2F..%2Fb` in one segment.
- `@spec-apicov-7` Scenario: `call_write` with a body. Then the API receives the method, the JSON body and the bearer.
- `@spec-apicov-8` Scenario: an unknown or machine `operation_id`. Then the tool refuses, naming `search_operations`, and the API receives nothing.
- `@spec-apicov-9` Scenario: the API answers 403. Then the tool result is an error with the API's message, and the token is not in it.
- `@spec-apicov-10` Scenario: an answer larger than 256 KiB. Then the result is cut and says it was.
- `@spec-apicov-11` Scenario: `--local-login` with a non-loopback API URL, or without `--stdio`. Then the process exits with an error and serves nothing.
- `@spec-apicov-12` Scenario: local login against a token endpoint that issues a token expiring in 40 s. Then the first call uses it, a call 20 s later gets a new one, and the password never appears in a log line.

## Risks

| Item | Owner |
| --- | --- |
| A tool with a free `operation_id` gives an agent with `TOOLS=all` every write the user can make. That is the user's own rights, as in the console. | accepted |
| Agents may call `call_write` on destructive operations (delete deployment). The annotation lets a client ask for confirmation; nothing else stops it. | accepted |
| The OpenAPI document changes with each control plane release; operation ids are handler names and may be renamed. Agents look them up each session. | accepted |

## Verify (exit)

```
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo nextest run --workspace
```

Then, on the local stack: register `autharie-mcp --stdio --local-login` with an agent, enable a feature flag for an organisation with `call_write`, and read it back with `call_read`.

Amended: 2026-12-15 `call_read` and `call_write` also refuse path or query parameters the operation does not declare, `.` and `..` as a whole path value, and a missing required query parameter, without calling the API.
Amended: 2026-12-15 a cut result ends with a plain-text note, so it is no longer valid JSON.
Amended: 2026-12-15 a token the API echoes in a refusal is replaced with `[redacted]`; in stdio mode the logs go to stderr so stdout carries only the protocol.
Amended: 2026-12-15 the local login uses the realm `autharie` and its `console` client, which allows the password grant (`deploy/ferriskey/terraform/main.tf` in github.com/autharie/autharie).
