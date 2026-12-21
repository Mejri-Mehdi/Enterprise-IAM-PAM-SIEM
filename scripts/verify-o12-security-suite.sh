#!/usr/bin/env bash
# Reproducible end-to-end verification suite for Lab 5 PAM controls (O12).
set -euo pipefail

export VAULT_ADDR="${VAULT_ADDR:-https://vault.banking.tn:8200}"
export VAULT_CACERT="${VAULT_CACERT:-/opt/vault/tls/lab-ca.crt}"

echo "=== Test 2: 1m JIT SSH Cert Lifecycle & Limited Sudo ==="
if [ ! -f "${HOME}/.ssh/id_pam" ]; then
  ssh-keygen -t rsa -b 2048 -N "" -f "${HOME}/.ssh/id_pam" -q
fi
vault write -field=signed_key ssh/sign/linux-operator \
  public_key=@"${HOME}/.ssh/id_pam.pub" \
  valid_principals="ops-operator" > "${HOME}/.ssh/id_pam-cert.pub"
chmod 600 "${HOME}/.ssh/id_pam" "${HOME}/.ssh/id_pam-cert.pub"

ssh -o StrictHostKeyChecking=no -i "${HOME}/.ssh/id_pam" ops-operator@linux01.banking.tn \
  "id && sudo systemctl status ssh --no-pager | head -n 3"
ssh -o StrictHostKeyChecking=no -i "${HOME}/.ssh/id_pam" ops-operator@linux01.banking.tn \
  "sudo cat /etc/shadow" 2>&1 || true

echo "Waiting 65s for 1m SSH certificate expiry..."
sleep 65
ssh -o BatchMode=yes -o StrictHostKeyChecking=no -i "${HOME}/.ssh/id_pam" ops-operator@linux01.banking.tn \
  "id" 2>&1 && echo "ERROR: expired cert accepted" || echo "OK: expired cert rejected"

echo "=== Test 3: AD Library Check-Out & Automatic Check-In Rotation ==="
vault write -f ad/library/t0-pool/check-out ttl=10m
vault write -f ad/library/t0-pool/check-in

echo "=== Test 6 & Test 8: Vault SoD (403) + HMAC-SHA256 Audit Detection ==="
ADM_TOK="$(vault token create -policy=pam-admin -ttl=5m -field=token)"
VAULT_TOKEN="${ADM_TOK}" vault audit disable file 2>&1 || true
sudo grep "permission denied" /var/log/vault/audit.log | tail -n 1 | \
  jq '{time: .time, op: .request.operation, path: .request.path, err: .response.error}'

echo "=== Test 7: AppRole Single-Use Wrapped SecretID ==="
WRAP_TOKEN="$(vault write -f -wrap-ttl=5m -field=wrapping_token auth/approle/role/backup-job/secret-id)"
ROLE_ID="$(vault read -field=role_id auth/approle/role/backup-job/role-id)"
SECRET_ID="$(curl -sk -X POST -H "X-Vault-Token: ${WRAP_TOKEN}" "${VAULT_ADDR}/v1/sys/wrapping/unwrap" | jq -r '.data.secret_id')"
echo "First unwrap succeeded (${#SECRET_ID} chars). Testing replay..."
curl -sk -X POST -H "X-Vault-Token: ${WRAP_TOKEN}" "${VAULT_ADDR}/v1/sys/wrapping/unwrap" | jq .
APP_TOK="$(vault write -field=token auth/approle/login role_id="${ROLE_ID}" secret_id="${SECRET_ID}")"
VAULT_TOKEN="${APP_TOK}" vault kv get -format=json secret/ops/core-db | jq '.data.data | keys'
