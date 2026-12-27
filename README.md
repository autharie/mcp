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

The realm also needs the gateway's setup: CIMD and the allowed resource, the
resource owner, the token-exchange policy, the realm's authorization switched
on and a policy letting members call Autharie's tools. `scripts/setup-realm.sh`
does it (see its header); the `mcp-gateway` client, its role and the
`<realm>-realm` client must exist first.

## Deploy

`charts/autharie-mcp` deploys the gateway and `autharie-mcp` behind it. The
gateway is the only part to expose: `httpRoute` sends a whole hostname to it,
and it answers the MCP endpoint, its protected resource metadata, and 404 to
the rest. `ci/values.yaml` shows the values it cannot run without.

1. Create the clients and the role (Terraform, in the infra repository).
2. Put the `mcp-gateway` client secret in a Secret, named by
   `gateway.existingSecret`.
3. Run `scripts/setup-realm.sh`. `TOOLS=read-only`, the default, lets members
   call only the tools marked read-only.
4. Install the chart, with `image.tag` pinned to a `sha-<commit>` of this
   repository.

## License

AGPL-3.0-only. See [LICENSE](LICENSE).
