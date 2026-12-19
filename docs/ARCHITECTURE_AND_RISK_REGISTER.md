# Architecture Deep-Dive, Engineering Decisions & Risk Register

This document accompanies the [Enterprise IAM, IGA, PAM & SIEM Showcase](../README.md) and captures the real-world engineering tradeoffs, root-cause troubleshooting decisions, revocation-window math, and residual risks identified during implementation.

---

## 1. Revocation & Propagation Latency Analysis

When HR marks an employee or privileged operator `inactive` in `users.csv`, deprovisioning propagates automatically across four systems:

| Hop | Mechanism | Worst-Case Delay | Security Effect |
| :--- | :--- | :---: | :--- |
| **HR CSV → MidPoint** | `LiveSync` task (`interval=5s`) | ~5 s | Focus status set to `DISABLED`; `description` flagged for 90-day review |
| **MidPoint → Active Directory** | `AdLdapConnector` over LDAPS `:636` | < 1 s | `userAccountControl = 514` (disabled); `tolerant=false` removes AD groups |
| **Active Directory → Keycloak** | `ad-banking` federation (`changedSyncPeriod=5s`) | ~5 s | User disabled in `lab-realm`; `GRP_*` / `PAM-*` roles cleared |
| **Keycloak → HashiCorp Vault** | OIDC login check (new sessions) | Immediate after KC sync | New SSO logins rejected immediately (~10–11 s total from HR edit) |
| **Existing Vault Token Window** | OIDC role `token_ttl = 1h` | Up to 1 h unless revoked | **Residual gap:** active tokens survive until TTL expiry or explicit revocation |

> **Mitigation for Production:** Pair HR offboarding with a webhook/automation calling `POST /v1/auth/token/revoke-accessor` (or shorten privileged `token_ttl` to `15m`) to close the existing-session window.

---

## 2. Real-World Engineering Challenges & Root-Cause Fixes

Every component in this stack runs on **current bleeding-edge releases** (Ubuntu `26.04.1 LTS`, MidPoint `4.11.1`, Vault `v2.2.2`, Wazuh `v4.11.2`), surfacing real integration bugs that required engineering root-cause fixes:

| Layer | Symptom / Failure | Root Cause | Fix Applied |
| :--- | :--- | :--- | :--- |
| **Active Directory / LDAPS** | TCP `:636` listening, yet `openssl s_client` returned `no peer certificate available` | DC01 had no Server Authentication certificate bound to `lsass.exe` | Issued 5-year SAN cert (`CN=dc01.banking.tn`, `DNS=dc01`), trusted in `LocalMachine\Root`, imported into MidPoint `keystore.jceks`, Keycloak truststore, and Vault system CA |
| **MidPoint `4.11.1` → AD** | `Closing search cursor that is not DONE` blocking AD group assignments | Known cursor bug in generic `LdapConnector 4.0.0` against AD group searches | Switched connector to AD-specific `AdLdapConnector` (`d06373be-...`) with `pagingStrategy=none` and `referralStrategy=ignore` |
| **MidPoint `4.11.1` Scripting** | `if`, `?.`, `?:`, and `basic.decrypt` rejected | MidPoint 4.11 defaults to **MEL** (`prohibitive` profile) instead of Groovy | Rewrote mappings in pure MEL ternaries and switched passwords to native `<generate/>` (inbound) + `<asIs/>` (outbound) `ProtectedStringType` |
| **MidPoint Mover Cleanup** | Moved users kept legacy AD group (`GRP_IT` alongside `GRP_Finance`) | Default `tolerant=true` and non-exclusive inbound assignment | Added `<tolerant>false</tolerant>` on AD `ri:group` association and `<exclusiveStrong>true</exclusiveStrong>` on HR `department -> assignment` |
| **MidPoint Password Policy** | `0000052D: PASSWORD_RESTRICTION` on Joiner creation | Domain policy enforced 12+ char complexity while MidPoint default generated shorter values | Raised MidPoint Default Password Policy `minLength` to `14` characters (aligned with `DC01` complexity) |
| **HashiCorp Vault `v2.2.2`** | Service refused to start on 2 GB VM | Vault 2.2.2 requires explicit `disable_mlock` declaration | Added `disable_mlock = true` in `/etc/vault.d/vault.hcl` (appropriate for Raft on lab VMs without `CAP_IPC_LOCK`) |
| **Ubuntu `26.04` `sudo-rs`** | `Defaults log_output` / `sudoreplay` syntax rejected in `/etc/sudoers.d/` | Ubuntu 26.04 ships Rust-based `sudo-rs` without classic `sudoreplay` I/O logging | Scoped minimal command allow-list in `99-pam-ops`; documented Teleport or classic `sudo` for full session recording |
| **Wazuh `4.11.2` on Ubuntu `26.04`** | `wazuh-install.sh` rolled back on Filebeat `.deb` | Native installer package matrix did not yet support Ubuntu 26.04 | Deployed official `wazuh-docker v4.11.2` single-node stack (Indexer + Manager + Dashboard) with `vm.max_map_count=262144` |
| **Wazuh Disk Exhaustion** | `wazuh-db: ERROR: SQLite: database or disk is full` on 20 GB disk | Built-in `vulnerability-detection` CVE feed consumed ~2 GB+ on root partition | Disabled `vulnerability-detection` (keeps SIEM focused on IAM/PAM log correlation), expanded `/dev/sda2` to **30 GB** (`8.5 GB` free) |
| **Wazuh Agent Version Drift** | `ERROR: Incompatible version for new agent` after `apt upgrade` | Upstream APT repo served `wazuh-agent 4.14.11-1` against `4.11.2` manager | Re-pinned all 4 Linux agents to `4.11.2-1` and locked via `apt-mark hold wazuh-agent`; removed stale duplicate entries cleanly |

---

## 3. Residual Risk Register & Production Roadmap

| ID | Current Lab State / Limitation | Risk Rating | Production Remediation |
| :--- | :--- | :---: | :--- |
| **R-01** | **Single Domain Controller (`A-NotEnoughDC`)** — 5 pts in PingCastle | Medium | Deploy at least 2 DCs across separate fault domains with DNS redundancy |
| **R-02** | **Windows LAPS Not Installed (`A-LAPS-Not-Installed`)** — 15 pts in PingCastle | Medium | Deploy Windows LAPS (native on Server 2022+) to rotate local admin passwords |
| **R-03** | **Residual `S-AesNotEnabled` Object** — 10 pts in PingCastle | Low | Audit remaining non-user/system SPN object and enforce Kerberos AES-256 exclusively |
| **R-04** | **Single-Node Vault & Manual Shamir Unseal** | High | Deploy 3- or 5-node Raft HA cluster with Cloud KMS / HSM auto-unseal and 5-of-3 quorum |
| **R-05** | **Self-Signed Lab CA & HTTP on Internal MP/KC** | Medium | Replace with internal Enterprise PKI (AD CS / Vault PKI) and enforce TLS end-to-end on Keycloak (`8443`) & MidPoint |
| **R-06** | **No Live Session Recording on `LINUX01` (`sudo-rs`)** | Medium | Deploy **Teleport** (optional Lab 5 O14) or classic `sudo` with `sudoreplay` + central log forwarding |
| **R-07** | **Existing Vault Token Survival (~1h TTL)** | Medium | Reduce `token_ttl` for Tier-0 roles and trigger accessor revocation on MidPoint leaver events |
| **R-08** | **Wazuh Custom Rule `100102` Tuning & Alert Noise** | Low | Tune JSON decoder field matching against Vault audit format and suppress high-frequency `midpoint-svc` `4634` polling noise |
| **R-09** | **MidPoint GUI SoD Policy Verification** | Low | Confirm `Role - PAM-Admins` vs `Role - PAM-Auditors` exclusion blocks assignment directly in MidPoint UI (REST `PATCH` nuance noted) |
| **R-10** | **TOTP MFA Policy Configured vs. Enforced** | Low | Require hardware FIDO2/WebAuthn passkeys for `PAM-Admins` and enforce TOTP enrollment on first login |
