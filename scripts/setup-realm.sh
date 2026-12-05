#!/usr/bin/env bash
# Sets up a FerrisKey realm for the MCP gateway: what its Terraform provider
# cannot declare at v0.1.0. Every call is a PUT, a PATCH, or a create that
# tolerates "already there", so running it again converges.
#
# Expects, created beforehand (Terraform in the infra repository):
#   - the confidential client `mcp-gateway`, with a service account holding a
#     role with evaluate_authorization and view_authorization;
#   - the client `<realm>-realm`, the API as a token-exchange target.
#
# Usage, as the master realm's admin:
#   read -rs FERRISKEY_ADMIN_PASSWORD; export FERRISKEY_ADMIN_PASSWORD
#   FERRISKEY_URL=https://iam.autharie.fr/api \
#   MCP_RESOURCE=https://mcp.autharie.fr/mcp \
#     scripts/setup-realm.sh
#
# TOOLS=read-only (the default) lets members call the tools marked read-only
# and nothing else. TOOLS=all lets them call every Autharie tool, writes and
# deletions included; the API still checks their rights on each call.
set -euo pipefail

: "${FERRISKEY_URL:?the FerrisKey API base URL, e.g. https://iam.autharie.fr/api}"
: "${MCP_RESOURCE:?the MCP endpoint agents call, e.g. https://mcp.autharie.fr/mcp}"
: "${FERRISKEY_ADMIN_PASSWORD:?the master realm admin password}"
REALM="${REALM:-autharie}"
ADMIN_USER="${FERRISKEY_ADMIN_USER:-admin}"
GATEWAY_CLIENT_ID="${GATEWAY_CLIENT_ID:-mcp-gateway}"
API_AUDIENCE="${API_AUDIENCE:-${REALM}-realm}"
SERVER_NAME="${SERVER_NAME:-autharie}"
TOOLS="${TOOLS:-read-only}"
MANAGED_BY="autharie-mcp-setup"
FERRISKEY_URL="${FERRISKEY_URL%/}"
REALM_URL="${FERRISKEY_URL}/realms/${REALM}"

for tool in curl jq; do
    command -v "${tool}" >/dev/null 2>&1 || { echo "❌ ${tool} is required" >&2; exit 1; }
done

case "${TOOLS}" in
    read-only)
        POLICY_NAME="members-read-autharie-tools"
        POLICY_DESCRIPTION="Members may call the read-only Autharie MCP tools"
        POLICY_SOURCE="permit (principal is FerrisKey::User, action == FerrisKey::Action::\"call_tool\", resource is FerrisKey::Tool) when { resource.server == \"${SERVER_NAME}\" && resource has annotations && resource.annotations has readOnlyHint && resource.annotations.readOnlyHint };"
        ;;
    all)
        POLICY_NAME="members-use-autharie-tools"
        POLICY_DESCRIPTION="Members may call every Autharie MCP tool"
        POLICY_SOURCE="permit (principal is FerrisKey::User, action == FerrisKey::Action::\"call_tool\", resource is FerrisKey::Tool) when { resource.server == \"${SERVER_NAME}\" };"
        ;;
    *)
        echo "❌ TOOLS is read-only or all, not ${TOOLS}" >&2
        exit 1
        ;;
esac

TOKEN=$(curl -sS -X POST "${FERRISKEY_URL}/realms/master/protocol/openid-connect/token" \
    -d grant_type=password -d client_id=admin-cli \
    --data-urlencode "username=${ADMIN_USER}" \
    --data-urlencode "password=${FERRISKEY_ADMIN_PASSWORD}" \
    | jq -r '.access_token // empty')
if [ -z "${TOKEN}" ]; then
    echo "❌ could not authenticate as ${ADMIN_USER}" >&2
    exit 1
fi

# Checks the status, not curl's exit code: curl exits 0 on a 4xx.
call() {
    local what="$1" method="$2" path="$3" body="${4:-}" tolerate="${5:-}" response status
    response=$(curl -sS -X "${method}" "${REALM_URL}${path}" \
        -H "Authorization: Bearer ${TOKEN}" -H 'Content-Type: application/json' \
        ${body:+-d "${body}"} -w $'\n%{http_code}')
    status="${response##*$'\n'}"
    if [ "${status#2}" != "${status}" ] || [ "${status}" = "${tolerate}" ]; then
        printf '%s' "${response%$'\n'*}"
        return 0
    fi
    echo "❌ ${what} failed (HTTP ${status})" >&2
    exit 1
}

status_of() {
    curl -sS -o /dev/null -w '%{http_code}' "${REALM_URL}$1" -H "Authorization: Bearer ${TOKEN}"
}

client_uuid() {
    call "listing clients" GET "/clients" \
        | jq -r --arg c "$1" '.data[]? | select(.client_id == $c) | .id' | head -1
}

GATEWAY_UUID=$(client_uuid "${GATEWAY_CLIENT_ID}")
[ -n "${GATEWAY_UUID}" ] || { echo "❌ the ${GATEWAY_CLIENT_ID} client is missing: apply Terraform first" >&2; exit 1; }
[ -n "$(client_uuid "${API_AUDIENCE}")" ] || { echo "❌ the ${API_AUDIENCE} client is missing: apply Terraform first" >&2; exit 1; }

# Agents name the endpoint in the `resource` parameter and the realm puts it in
# the token's audience, but only for a resource it was told about. CIMD is how
# an agent registers itself without a pre-shared client. Resources already
# allowed are kept.
ALLOWED=$(call "reading the realm" GET "" \
    | jq -c --arg r "${MCP_RESOURCE}" '((.settings // .data.settings // {}).allowed_resources // []) + [$r] | unique')
call "enabling CIMD and the allowed resource" PUT "/settings" \
    "$(jq -nc --argjson a "${ALLOWED}" '{cimd_enabled: true, allowed_resources: $a}')" >/dev/null
echo "✅ CIMD on, ${MCP_RESOURCE} allowed"

# A token for that audience is only exchangeable by its owner.
call "registering the resource owner" PUT "/resource-owners" \
    "$(jq -nc --arg r "${MCP_RESOURCE}" --arg c "${GATEWAY_UUID}" '{owners: [{uri: $r, client_id: $c}]}')" >/dev/null
echo "✅ ${GATEWAY_CLIENT_ID} owns ${MCP_RESOURCE}"

# The caller's token is exchanged for one issued to the API, the agent in
# `act`: delegation only, never impersonation.
call "enabling token exchange" PATCH "/clients/${GATEWAY_UUID}" '{"token_exchange_enabled": true}' >/dev/null
call "creating the exchange policy" POST "/clients/${GATEWAY_UUID}/token-exchange-policies" \
    "$(jq -nc --arg a "${API_AUDIENCE}" '{target_audience: $a, allow_delegation: true, allow_impersonation: false}')" 409 >/dev/null
echo "✅ ${GATEWAY_CLIENT_ID} may exchange tokens for ${API_AUDIENCE}, delegation only"

# The realm decides for the gateway, so its authorization is switched on. A
# stored schema, even an empty one, is what makes FerrisKey validate policies
# against its built-in types (User, Agent, Tool...).
call "switching the realm's authorization on" PUT "/authz/state" '{"enabled": true}' >/dev/null
if [ "$(status_of /authz/schema)" = "404" ]; then
    call "storing the authorization schema" PUT "/authz/schema" \
        '{"namespace": "App", "source": "namespace App {}"}' >/dev/null
fi
echo "✅ authorization on"

# Without a policy every tool is denied. Created once; edit it in FerrisKey's
# console afterwards, or delete it and run this again.
EXISTING=$(call "listing policies" GET "/authz/policies?managed_by=${MANAGED_BY}" \
    | jq -r --arg n "${POLICY_NAME}" '(if type == "array" then . else .data end)[]? | select(.name == $n) | .id' | head -1)
if [ -z "${EXISTING}" ]; then
    call "creating the ${POLICY_NAME} policy" POST "/authz/policies?managed_by=${MANAGED_BY}" \
        "$(jq -nc --arg n "${POLICY_NAME}" --arg d "${POLICY_DESCRIPTION}" --arg src "${POLICY_SOURCE}" \
            '{name: $n, description: $d, enabled: true, body: {type: "static", source: $src}}')" >/dev/null
    echo "✅ policy ${POLICY_NAME} created"
else
    echo "✅ policy ${POLICY_NAME} already there"
fi

OTHER=$(call "listing policies" GET "/authz/policies?managed_by=${MANAGED_BY}" \
    | jq -r --arg n "${POLICY_NAME}" '(if type == "array" then . else .data end)[]? | select(.name != $n) | .name')
if [ -n "${OTHER}" ]; then
    echo "⚠️  other policies from this script are still on: ${OTHER//$'\n'/, }" >&2
fi
