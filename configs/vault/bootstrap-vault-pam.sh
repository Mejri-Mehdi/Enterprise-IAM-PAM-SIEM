#!/usr/bin/env bash
# Sanitized HashiCorp Vault v2.2.2 PAM bootstrap script (VAULT host).
# Required environment variables (after init & unseal):
#   VAULT_OIDC_SECRET   Keycloak 'vault' client secret
#   VAULT_AD_BIND_PASS  Least-privilege bind password for svc-vault@banking.tn
#   KV_DB_OPS_PASS      Operational DB credential stored in KV v2
#   KV_SWIFT_API_KEY    Tier-0 SWIFT key stored in KV v2
set -euo pipefail

export VAULT_ADDR="${VAULT_ADDR:-https://vault.banking.tn:8200}"
export VAULT_CACERT="${VAULT_CACERT:-/opt/vault/tls/lab-ca.crt}"

: "${VAULT_OIDC_SECRET:?Set VAULT_OIDC_SECRET}"
: "${VAULT_AD_BIND_PASS:?Set VAULT_AD_BIND_PASS}"
: "${KV_DB_OPS_PASS:?Set KV_DB_OPS_PASS}"
: "${KV_SWIFT_API_KEY:?Set KV_SWIFT_API_KEY}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# 1. Audit device (HMAC-SHA256 hashed secrets/tokens)
vault audit enable file file_path=/var/log/vault/audit.log || true

# 2. HCL RBAC & SoD policies
vault policy write pam-admin    "${SCRIPT_DIR}/pam-admin.hcl"
vault policy write pam-operator "${SCRIPT_DIR}/pam-operator.hcl"
vault policy write pam-auditor  "${SCRIPT_DIR}/pam-auditor.hcl"
vault policy write backup-app   "${SCRIPT_DIR}/backup-app.hcl"

# 3. OIDC authentication + AD group-to-policy mapping via Keycloak
vault auth enable oidc || true
vault write auth/oidc/config \
  oidc_discovery_url="http://keycloak.lab.local:8080/realms/lab-realm" \
  oidc_client_id="vault" \
  oidc_client_secret="${VAULT_OIDC_SECRET}" \
  default_role="default"

vault write auth/oidc/role/default \
  bound_audiences="vault" \
  allowed_redirect_uris="https://vault.banking.tn:8200/ui/vault/auth/oidc/oidc/callback,http://localhost:8250/oidc/callback" \
  user_claim="preferred_username" \
  groups_claim="groups" \
  oidc_scopes="openid,profile,email" \
  token_ttl="1h"

OIDC_ACC="$(vault auth list -format=json | jq -r '.["oidc/"].accessor')"
for pair in "PAM-Admins:pam-admin" "PAM-Operators:pam-operator" "PAM-Auditors:pam-auditor"; do
  grp="${pair%%:*}"
  pol="${pair##*:}"
  gid="$(vault write -field=id identity/group name="$grp" type="external" policies="$pol")"
  vault write identity/group-alias name="$grp" mount_accessor="$OIDC_ACC" canonical_id="$gid"
done

# 4. KV v2 secrets with governance metadata
vault secrets enable -path=secret kv-v2 || true
vault kv put secret/ops/core-db username="db_ops" password="${KV_DB_OPS_PASS}"
vault kv metadata put -custom-metadata=owner="op.bob" -custom-metadata=review-date="2027-03-01" secret/ops/core-db

vault kv put secret/admin/swift-key api_key="${KV_SWIFT_API_KEY}"
vault kv metadata put -custom-metadata=owner="adm.alice" -custom-metadata=review-date="2027-01-15" secret/admin/swift-key

# 5. AD Secrets Engine (16-char policy, LDAPS :636, check-out library t0-pool)
vault write sys/policies/password/ad-tier0 policy=@"${SCRIPT_DIR}/ad-pwd-policy.hcl"
vault secrets enable ad || true
vault write ad/config \
  binddn="CN=svc-vault,OU=ServiceAccounts,DC=banking,DC=tn" \
  bindpass="${VAULT_AD_BIND_PASS}" \
  url="ldaps://dc01.banking.tn:636" \
  userdn="OU=Privileged,DC=banking,DC=tn" \
  password_policy="ad-tier0" \
  insecure_tls=false

vault write ad/roles/adm-t0-01 service_account_name="adm-t0-01@banking.tn" ttl="1h"
vault write ad/library/t0-pool \
  service_account_names="adm-t0-01@banking.tn,adm-t0-02@banking.tn" \
  ttl="30m" max_ttl="2h" disable_check_in_enforcement=false

# 6. SSH Secrets Engine (CA + ephemeral 1m-2m JIT roles)
vault secrets enable -path=ssh ssh || true
vault write ssh/config/ca generate_signing_key=true || true
jq -c '."linux-admin"'    "${SCRIPT_DIR}/ssh-roles.json" | vault write ssh/roles/linux-admin -
jq -c '."linux-operator"' "${SCRIPT_DIR}/ssh-roles.json" | vault write ssh/roles/linux-operator -

# 7. AppRole machine identity for automated backup workload
vault auth enable approle || true
vault write auth/approle/role/backup-job \
  token_policies="backup-app" \
  token_ttl="10m" \
  secret_id_num_uses=1 \
  secret_id_ttl="5m"
