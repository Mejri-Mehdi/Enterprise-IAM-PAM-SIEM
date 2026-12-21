#!/usr/bin/env bash
# Harden LINUX01 target host to trust Vault's ephemeral SSH Certificate Authority.
set -euo pipefail

VAULT_URL="${VAULT_URL:-https://vault.banking.tn:8200}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

sudo apt-get update && sudo apt-get install -y openssh-server curl jq ldap-utils

# Create least-privilege local operational users (no standing passwords)
id ops-admin    >/dev/null 2>&1 || sudo useradd -m -s /bin/bash ops-admin
id ops-operator >/dev/null 2>&1 || sudo useradd -m -s /bin/bash ops-operator

# Fetch & trust Vault SSH CA public key (self-signed lab CA requires -k or --cacert)
curl -sk "${VAULT_URL}/v1/ssh/public_key" | sudo tee /etc/ssh/trusted-user-ca-keys.pem >/dev/null
sudo chmod 644 /etc/ssh/trusted-user-ca-keys.pem

# Configure AuthorizedPrincipals mapping
sudo mkdir -p /etc/ssh/auth_principals
echo "ops-admin"    | sudo tee /etc/ssh/auth_principals/ops-admin >/dev/null
echo "ops-operator" | sudo tee /etc/ssh/auth_principals/ops-operator >/dev/null
sudo chmod 755 /etc/ssh/auth_principals
sudo chmod 644 /etc/ssh/auth_principals/*

sudo cp "${SCRIPT_DIR}/99-vault-ca.conf" /etc/ssh/sshd_config.d/99-vault-ca.conf
sudo systemctl restart ssh

# Apply scoped sudoers allow-list
sudo cp "${SCRIPT_DIR}/99-pam-ops.sudoers" /etc/sudoers.d/99-pam-ops
sudo chmod 440 /etc/sudoers.d/99-pam-ops
sudo visudo -c
