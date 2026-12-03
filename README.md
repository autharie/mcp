# Autharie MCP

The MCP side of Autharie: how AI agents reach the Autharie API and a
customer's FerrisKey.

| Crate | Image | Role |
| --- | --- | --- |
| `apps/mcp-gateway` | `ghcr.io/autharie/autharie-mcp-gateway` | The only public door. Authenticates the agent against the realm, asks FerrisKey whether the call is allowed (AuthZEN), exchanges the token, forwards. |
| `apps/autharie-mcp` | `ghcr.io/autharie/autharie-mcp` | Tool server over the Autharie API, behind the gateway. |
| `apps/ferriskey-mcp` | `ghcr.io/autharie/autharie-ferriskey-mcp` | Tool server over a FerrisKey admin API, behind the gateway. |

The architecture decisions are in github.com/autharie/autharie, `docs/adr`
(0008, 0010, 0011, 0012). `autharie-egress` comes from that repository too,
pinned by commit in `apps/mcp-gateway/Cargo.toml`.

## Develop

```sh
cargo nextest run
cargo clippy --workspace --all-targets -- -D warnings
```

## Run locally

With the control plane running from github.com/autharie/autharie:

```sh
docker compose up -d
```

The gateway answers on `http://localhost:9090/mcp` once
`deploy/local/mcp-gateway.toml` exists (copy `mcp-gateway.toml.tmpl` and set
the mcp-gateway client's secret).

The realm also needs the gateway's setup: the `mcp-gateway` client's role,
CIMD and the allowed resource, the resource owner, the token-exchange policy,
the realm's authorization switched on and a policy letting members call
Autharie's tools. Until a script for it lives here, it is the "MCP gateway"
section of `scripts/bootstrap-ferriskey.sh` in the history of
github.com/autharie/autharie (before commit `dd7490b`).
