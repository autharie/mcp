# autharie-mcp

An MCP server over the Autharie API. It sits behind the MCP gateway (private, never exposed) and serves the `/mcp` route in stateless streamable HTTP (MCP 2026-07-28).

Each request carries the token the gateway exchanged for it, whose audience is the Autharie API. Every tool forwards that token as `Authorization: Bearer ...` to the API, which decides what the caller may do. The server has no credentials of its own, keeps no session and never stores a token. A request without a bearer is refused with 401. The API's refusals come back as tool errors (`isError: true`) carrying the status and message, not as protocol errors.

## Configuration

| Flag | Variable | Default |
| --- | --- | --- |
| `--listen` | `AUTHARIE_MCP_LISTEN` | `0.0.0.0:8081` |
| `--api-url` | `AUTHARIE_MCP_API_URL` | `http://localhost:3333` |

| `--stdio` | | off |
| `--local-login` | | off |
| | `AUTHARIE_MCP_TOKEN_URL`, `AUTHARIE_MCP_CLIENT_ID`, `AUTHARIE_MCP_USERNAME`, `AUTHARIE_MCP_PASSWORD` | |

`GET /healthz` answers 200 without a token.

## Tools

Console policies refer to a tool as `autharie/<tool>`. The names are stable.

| Tool | API route | Read-only | Destructive |
| --- | --- | --- | --- |
| `list_organisations` | `GET /users/@me/organisations` | yes | |
| `list_deployments` | `GET /organisations/{o}/deployments` | yes | |
| `get_deployment` | `GET /organisations/{o}/deployments/{d}`, `.../availability`, `.../usage-metrics/{metric}` | yes | |
| `get_recent_logs` | `GET /organisations/{o}/logs/search` | yes | |
| `list_backups` | `GET /organisations/{o}/deployments/{d}/backups` | yes | |
| `create_deployment` | `POST /organisations/{o}/deployments` | no | no (additive) |
| `upgrade_deployment` | `POST /organisations/{o}/deployments/{d}/upgrade` | no | yes |
| `list_webhooks` | `GET /organisations/{o}/deployments/{d}/webhooks` | yes | |
| `create_webhook` | `POST /organisations/{o}/deployments/{d}/webhooks` | no | no (additive) |
| `delete_webhook` | `DELETE /organisations/{o}/deployments/{d}/webhooks/{w}` | no | yes |

Identifiers are validated as UUIDs before any call, so an argument cannot change the path it is placed in.

Not offered, because the API has no route for them: stopping and starting a deployment.


## The whole API

Four generic tools read the API's OpenAPI document (`GET /api-docs/openapi.json`, kept 10 minutes) and cover every operation a person can call, the backoffice (`/platform`) included. Machine operations (heartbeats, action claims, reports, provider events, image reads and uploads) are not in the catalogue.

| Tool | Does | Read-only | Destructive |
| --- | --- | --- | --- |
| `search_operations` | finds operations by words and optional method | yes | |
| `describe_operation` | method, path, parameters and resolved body schema | yes | |
| `call_read` | calls a `GET` operation by `operation_id` | yes | |
| `call_write` | calls a `POST`, `PUT`, `PATCH` or `DELETE` operation | no | yes |

A call names an operation by `operation_id`; no tool takes a path or a URL. Path parameters are percent-encoded as one segment each. Results over 256 KiB are cut and say so. The API's own rights checks are the only gate: the backoffice needs a user token, not an API token.

## Local use without the gateway

`--stdio` serves the same tools over stdin and stdout. `--local-login` gets a user token from the local realm (password grant, refreshed 30 s before it expires) instead of forwarding the caller's. It needs `--stdio`, and the API URL and the token endpoint must be loopback (`localhost`, `127.0.0.1`, `::1`); otherwise the process exits before serving.

With the Compose stack of github.com/autharie/autharie (control plane on 7777, FerrisKey on 3334), as a user of the realm `autharie`. The `console` client allows the password grant there. Give the user the realm role `autharie-operator` to reach the backoffice.

```
AUTHARIE_MCP_API_URL=http://localhost:7777 \
AUTHARIE_MCP_TOKEN_URL=http://localhost:3334/realms/autharie/protocol/openid-connect/token \
AUTHARIE_MCP_CLIENT_ID=console AUTHARIE_MCP_USERNAME=... AUTHARIE_MCP_PASSWORD=... \
cargo run -p autharie-mcp -- --stdio --local-login
```

To register it with an agent, give the agent that command (for Claude Code: `claude mcp add autharie -- cargo run -p autharie-mcp -- --stdio --local-login`, with the four variables in its environment).
