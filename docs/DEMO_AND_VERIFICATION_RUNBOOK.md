# Operations, Persistence & Verification Runbook

## 1. Power-On Sequence & Reboot Persistence

All 6 VMs are configured for persistent restarts (`systemd` enabled services, `docker` enabled on boot, `restart: always` / `restart: unless-stopped`, and `apt-mark hold wazuh-agent` on all Linux agents).

1. **Start `DC01` first** (`dc01.banking.tn`) — provides AD DS, DNS, and LDAPS (`:636`).
2. **Start `MIDPOINT`, `KEYCLOAK`, `VAULT`, `LINUX01`, and `WAZUH`** — wait ~60 seconds for Docker containers (MidPoint, Keycloak, Wazuh) to finish bootstrapping.
3. **Unseal `VAULT` (only required manual step after reboot, per Shamir security model):**
   ```bash
   export VAULT_ADDR=https://vault.banking.tn:8200
   export VAULT_CACERT=/opt/vault/tls/lab-ca.crt
   vault operator unseal "$(grep 'Unseal Key 1:' ~/vault-init-keys.txt | awk '{print $NF}')"
   vault operator unseal "$(grep 'Unseal Key 2:' ~/vault-init-keys.txt | awk '{print $NF}')"
   vault status
   ```
4. **Verify all 5 Wazuh agents are `Active`:**
   ```bash
   sudo docker exec single-node-wazuh.manager-1 /var/ossec/bin/agent_control -l
   ```

---

## 2. Service Endpoints (Lab NAT Subnet `192.168.147.0/24`)

| Component | Endpoint | Purpose |
| :--- | :--- | :--- |
| **Active Directory (`DC01`)** | `ldaps://dc01.banking.tn:636` | Identity Store, RBAC Groups, GPO Hardening |
| **MidPoint IGA** | `http://192.168.147.129:8080/midpoint` | JML Automation (`5s` LiveSync), Role Catalog, SoD |
| **Keycloak IdP** | `http://keycloak.lab.local:8080/admin` | `lab-realm`, LDAPS Federation (`5s`), OIDC Clients |
| **HashiCorp Vault PAM** | `https://vault.banking.tn:8200` | Raft PAM Core, OIDC SSO, KV v2, AD Engine, SSH CA |
| **Linux Target (`LINUX01`)** | `ssh ops-operator@linux01.banking.tn` | Ephemeral SSH CA Target + Minimal `sudoers` |
| **Wazuh SIEM Dashboard** | `https://192.168.147.148` | Centralized Monitoring (5 Active Agents + Custom Rules) |

*(Note: Because the lab avoids hardcoding credentials in Git, default/generated lab secrets are stored strictly offline inside each VM.)*

---

## 3. End-to-End Verification Test Suite (O12)

### Test 1 — OIDC Federation & Group-Based RBAC (`Keycloak` → `Vault`)
- Open `https://vault.banking.tn:8200`, select **Method: `OIDC`**, click **Sign in with OIDC Provider**.
- Log in as `adm.alice` (`pam-admin`), `op.bob` (`pam-operator`), `aud.carol` (`pam-auditor`), and `std.dave` (no PAM policies).

### Test 2 — 1-Minute JIT SSH Certificate & Expiry (`VAULT` → `LINUX01`)
```bash
ssh-keygen -t rsa -b 2048 -N "" -f ~/.ssh/id_pam -q
vault write -field=signed_key ssh/sign/linux-operator \
  public_key=@"$HOME/.ssh/id_pam.pub" \
  valid_principals="ops-operator" > ~/.ssh/id_pam-cert.pub
chmod 600 ~/.ssh/id_pam ~/.ssh/id_pam-cert.pub

# Must succeed (within 60s)
ssh -i ~/.ssh/id_pam ops-operator@linux01.banking.tn "id && sudo systemctl status ssh --no-pager | head -n 3"

# Must be denied (limited sudoers)
ssh -i ~/.ssh/id_pam ops-operator@linux01.banking.tn "sudo cat /etc/shadow"

# Must fail / fall back to password after expiry
sleep 65
ssh -i ~/.ssh/id_pam ops-operator@linux01.banking.tn "id"
```

### Test 3 — Tier-0 AD Check-Out & Automatic Password Rotation
```bash
vault write -f ad/library/t0-pool/check-out ttl=10m
vault write -f ad/library/t0-pool/check-in
# On DC01 PowerShell, confirm PasswordLastSet incremented:
# Get-ADUser adm-t0-01 -Properties PasswordLastSet
```

### Test 4 — Joiner / Mover / Leaver Propagation (`HR CSV` → `MidPoint` → `AD` → `Keycloak`)
- Edit `~/midpoint/data/users.csv` (add row, change `department`, or set `status=inactive`).
- Wait ~5 s for MidPoint → AD, plus ~5 s for Keycloak delta sync.
- Confirm in AD (`Get-ADUser`) and Keycloak (`lab-realm` → **Users**): disabled leavers lose all group roles and are rejected at SSO login.

### Test 5 — Segregation of Duties (MidPoint)
- Attempt to assign `Role - PAM-Auditors` to `adm.alice` (who holds `Role - PAM-Admins`) and validate the exclusion policy rule triggers in the MidPoint GUI.

### Test 6 — Segregation of Duties (Vault)
```bash
ADM_TOK=$(vault token create -policy=pam-admin -ttl=5m -field=token)
# Must return HTTP 403 permission denied
VAULT_TOKEN="$ADM_TOK" vault audit disable file
```

### Test 7 — Machine Identity (`AppRole` + Single-Use Response Wrapping)
```bash
# 1st unwrap succeeds -> logs in -> reads secret/ops/core-db
SECRET_ID=$(curl -sk -X POST -H "X-Vault-Token: $WRAP_TOKEN" https://vault.banking.tn:8200/v1/sys/wrapping/unwrap | jq -r '.data.secret_id')

# 2nd unwrap MUST fail ("wrapping token is not valid or does not exist")
curl -sk -X POST -H "X-Vault-Token: $WRAP_TOKEN" https://vault.banking.tn:8200/v1/sys/wrapping/unwrap | jq .
```

### Test 8 — Immutable Audit Log & SIEM Telemetry
```bash
# Confirm denied request logged with HMAC-SHA256 hashed tokens/secrets
sudo grep "permission denied" /var/log/vault/audit.log | tail -n 1 | \
  jq '{time: .time, op: .request.operation, path: .request.path, err: .response.error}'

# Confirm Windows Security EventChannel logs streaming to Wazuh
sudo docker exec single-node-wazuh.manager-1 grep -E '"4624"|"4634"' /var/ossec/logs/alerts/alerts.json | tail -n 5
```
