<div align="center">

# Enterprise Zero-Trust IAM, IGA, PAM & SIEM Architecture

**End-to-End Identity Governance, Active Directory Hardening, OIDC Federation, Just-in-Time Privileged Access Management, and Centralized Security Monitoring**

[![Active Directory](https://img.shields.io/badge/Active_Directory-banking.tn-0078D6?style=for-the-badge&logo=windows&logoColor=white)](#phase-1--active-directory-identity-foundation)
[![MidPoint IGA](https://img.shields.io/badge/MidPoint_IGA-4.11.1-00A3E0?style=for-the-badge)](#phase-2--automated-identity-governance--jml-lifecycle)
[![PingCastle](https://img.shields.io/badge/PingCastle_Risk-55_%E2%86%92_20-2EA44F?style=for-the-badge)](#phase-3--active-directory-security-audit--hardening)
[![Keycloak](https://img.shields.io/badge/Keycloak_OIDC-24.0.5-4D4D4D?style=for-the-badge&logo=keycloak&logoColor=white)](#phase-4--oidc-federation-sso--mfa-keycloak)
[![HashiCorp Vault](https://img.shields.io/badge/HashiCorp_Vault-v2.2.2_PAM-000000?style=for-the-badge&logo=vault&logoColor=white)](#phase-5--privileged-access-management-hashicorp-vault)
[![Wazuh SIEM](https://img.shields.io/badge/Wazuh_SIEM-4.11.2_(5_Agents)-0055FF?style=for-the-badge)](#phase-6--centralized-siem--log-correlation-wazuh)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge)](LICENSE)

<br/>

**[Architecture](#system-architecture--infrastructure)** · **[AD Foundation](#phase-1--active-directory-identity-foundation)** · **[MidPoint IGA](#phase-2--automated-identity-governance--jml-lifecycle)** · **[PingCastle Audit](#phase-3--active-directory-security-audit--hardening)** · **[Keycloak SSO](#phase-4--oidc-federation-sso--mfa-keycloak)** · **[Vault PAM](#phase-5--privileged-access-management-hashicorp-vault)** · **[Wazuh SIEM](#phase-6--centralized-siem--log-correlation-wazuh)** · **[Lessons Learned](#engineering-challenges--root-cause-fixes)** · **[Risk Register](docs/ARCHITECTURE_AND_RISK_REGISTER.md)** · **[Runbook](docs/DEMO_AND_VERIFICATION_RUNBOOK.md)**

</div>

---

## Executive Summary

Enterprise security incidents rarely hinge on a single misconfigured firewall—they exploit **orphan accounts, standing Domain Admin privileges, static SSH keys, hardcoded database passwords, and siloed logs**.

This repository showcases a **6-VM Banking Zero-Trust Identity & Security Operations Lab (`banking.tn`)** engineered from scratch on modern platforms (Windows Server 2022 + Ubuntu 26.04.1 LTS). Every human and machine identity flows through a unified, encrypted, auditable lifecycle—from HR onboarding to ephemeral privileged access and centralized SIEM monitoring:

> **End-to-End Pipeline:** `HR CSV` → **MidPoint IGA** (`5s LiveSync`) → **Active Directory** (`LDAPS :636`) → **Keycloak IdP** (`OIDC + 5s Sync`) → **HashiCorp Vault** (`PAM · AD Rotation · SSH CA`) → **Wazuh SIEM** (`5 Active Agents`)

### Quantified Security Outcomes

| Security Domain | Key Control Implemented | Measurable Result |
| :--- | :--- | :--- |
| **Identity Governance (IGA)** | Automated Joiner–Mover–Leaver (JML) via `AdLdapConnector` (`5s` LiveSync) + least-privilege `dsacls` | Zero manual AD tickets; leavers disabled & stripped of groups in ~5 s |
| **AD Posture & Hardening** | NTLMv2-only, Kerberos AES, SMBv1 off, `16`-char Tier-0 PSO, GPO Advanced Auditing | PingCastle Global Risk **55 → 20 (-64%)** · Privileged Accounts **50 → 0** |
| **Federation & SSO** | Dedicated Keycloak `lab-realm` over LDAPS `:636`, `RS256` JWT group claims, brute-force defense | `5`-failure lockout, `30m` idle / `8h` max SSO, leavers locked out in ~10 s total |
| **Privileged Access (PAM)** | Raft + TLS Vault, Shamir `2-of-3` unseal, HMAC-SHA256 audit log, AD rotation, `1m` SSH CA certs | Zero static SSH keys; auto-rotated Tier-0 AD creds; SoD enforced (`HTTP 403`) |
| **Machine Identity** | `AppRole` (`backup-job`) with single-use response-wrapped `SecretID` | Replay/2nd unwrap rejected immediately; zero hardcoded DB credentials |
| **Centralized SIEM** | `wazuh-docker v4.11.2` + 5 version-pinned agents + custom rules `100100–100120` | Unified Windows EventChannel + Linux telemetry (`5/5` agents active) |

---

## System Architecture & Infrastructure

<div align="center">
  <img src="assets/architecture-overview.jpg" alt="Enterprise IAM PAM SIEM Architecture Diagram" width="92%" />
</div>

### End-to-End Integration Flow

```mermaid
flowchart LR
    HR["HR Source<br/>(users.csv)"] -->|5s LiveSync| MP["MidPoint 4.11.1<br/>(IGA and SoD)"]
    MP -->|LDAPS 636<br/>Least-Privilege| AD["Active Directory<br/>(dc01.banking.tn)"]
    AD <-->|LDAPS 636<br/>5s Federation| KC["Keycloak 24.0.5<br/>(OIDC and TOTP MFA)"]
    KC -->|OIDC + Group Claims| VAULT["HashiCorp Vault v2.2.2<br/>(PAM, Raft, TLS)"]
    VAULT -->|AD Engine Check-Out<br/>and Auto-Rotate| AD
    VAULT -->|SSH CA<br/>1m-2m JIT Certs| LINUX["Linux01 Target<br/>(TrustedUserCAKeys)"]
    AD -->|Agent 001| WAZUH["Wazuh SIEM 4.11.2<br/>(Manager, Indexer, Dashboard)"]
    MP -->|Agent 006| WAZUH
    VAULT -->|Agent 007| WAZUH
    LINUX -->|Agent 008| WAZUH
    KC -->|Agent 009| WAZUH
```

### Zero-Trust Privileged SSH & Offboarding Sequence

```mermaid
sequenceDiagram
    autonumber
    actor Op as Operator (op.bob)
    participant HR as HR CSV / MidPoint
    participant AD as Active Directory (DC01)
    participant KC as Keycloak (OIDC)
    participant V as Vault PAM (SSH CA)
    participant L as Linux01 (sshd)
    participant W as Wazuh SIEM

    Op->>V: Login via OIDC
    V->>KC: Authorization Code Redirect
    KC->>AD: Validate Credentials (LDAPS 636)
    AD-->>KC: Bind OK + Group PAM-Operators
    KC-->>V: Signed RS256 JWT with groups claim
    V-->>Op: Issue Vault Token (policy pam-operator)
    Op->>V: Sign Ephemeral SSH PubKey (ttl 1m)
    V-->>Op: Signed SSH Cert (principal ops-operator)
    Op->>L: SSH Login with 1m JIT Cert
    L-->>Op: Session Allowed (limited sudoers), Expired at 65s
    HR->>AD: Offboard inactive - UAC 514 + Strip Groups (~5s)
    AD-->>KC: Delta Sync Disables SSO Account (~5s)
    AD-->>W: Windows EventChannel Telemetry (4624 / 4672 / 5136)
    V-->>W: Vault JSON Audit Stream (HMAC-SHA256)
    L-->>W: OpenSSH CA and Sudo Auth Logs
```

### Multi-VM Lab Topology (6 Dedicated VMs)

| VM Hostname | Role | OS / Build | Wazuh Agent | Stack & Key Ports |
| :--- | :--- | :--- | :---: | :--- |
| **`dc01.banking.tn`** | AD DS, DNS, LDAPS, GPOs | Windows Server 2022 Eval (`10.0.20348.587`) | `001` (`v4.11.2`) | AD DS, LDAPS (`636`), PingCastle |
| **`midpoint.banking.tn`** | IGA & JML Orchestration | Ubuntu `26.04.1 LTS` + Docker | `006` (`v4.11.2`) | MidPoint `4.11.1`, PostgreSQL `17` (`8080`) |
| **`keycloak.lab.local`** | Central IdP / OIDC Federation | Ubuntu `26.04.1 LTS` + Docker | `009` (`v4.11.2`) | Keycloak `24.0.5`, PostgreSQL `15` (`8080`) |
| **`vault.banking.tn`** | PAM, Secrets & SSH CA | Ubuntu `26.04.1 LTS` (`systemd`) | `007` (`v4.11.2`) | Vault `v2.2.2`, Raft, TLS (`8200`), UFW |
| **`linux01.banking.tn`** | Privileged Linux Target | Ubuntu `26.04.1 LTS` (`sshd`) | `008` (`v4.11.2`) | SSH CA (`TrustedUserCAKeys`), scoped `sudoers` |
| **`wazuh.banking.tn`** | Centralized SIEM | Ubuntu `26.04.1 LTS` + Docker | `000` (server) | Wazuh `v4.11.2` (`443`, `1514`, `1515`, `55000`) |

<div align="center">
  <img src="assets/vmware-infrastructure.png" alt="VMware 6-VM Infrastructure Running" width="280" />
</div>

---

## Phase 1 — Active Directory Identity Foundation

**Host:** `dc01.banking.tn` · **Automation:** [`configs/ad/01-domain-rbac-structure.ps1`](configs/ad/01-domain-rbac-structure.ps1)

Built a segmented Active Directory forest (`DC=banking,DC=tn`) separating standard employees, departmental RBAC groups, Tier-0 administrators, and non-human service accounts to guarantee clean GPO targeting and least-privilege delegation:

- **Segmented OU Design:** `Employees`, `IT`, `Finance`, `HR`, `Administration`, `Customer Services`, `Privileged`, `ServiceAccounts`, and `Servers`.
- **RBAC Group Hierarchy:** Departmental groups (`GRP_IT`, `GRP_Finance`, `GRP_HR`, `GRP_Administration`, `GRP_CustomerServices`) plus granular IT sub-roles (`SysAdmin IT`, `NetworkAdmin IT`, `DatabaseAdmin IT`, `Ingenieur IT`, `Techniciens IT`).
- **Encrypted LDAPS Transport (`:636`):** Issued a 5-year Server Authentication certificate (`CN=dc01.banking.tn`, SAN `dc01`), trusted in `LocalMachine\Root`, and distributed to MidPoint, Keycloak, and Vault.
- **Least-Privilege Service Accounts (Zero Domain Admins):**
  - `midpoint-svc` → delegated `CCDC`/`GA` on `user` objects **only** inside `OU=Employees`, plus `WP;member;group` on department OUs.
  - `svc-vault` → delegated `Reset Password` + `pwdLastSet` **only** on `OU=Privileged` and `OU=ServiceAccounts`.

| Initial Domain OU Layout (`banking.tn`) | Final OU Tree & IT Sub-Role Groups |
| :---: | :---: |
| ![Initial AD OU Structure banking.tn](assets/01-ad-ou-structure.png) | ![Active Directory IT OU RBAC Groups and Full OU Tree](assets/01-ad-it-rbac-groups.png) |

<div align="center">
  <img src="assets/01-ad-serviceaccounts.png" alt="Isolated ServiceAccounts OU midpoint-svc svc-vault svc-backup" width="76%" />
  <br/><sub><i>Isolated <code>OU=ServiceAccounts</code> housing least-privilege non-human identities (<code>midpoint-svc</code>, <code>svc-vault</code>, <code>svc-backup</code>)</i></sub>
</div>

---

## Phase 2 — Automated Identity Governance & JML Lifecycle

**Host:** `midpoint.banking.tn` · **Configs:** [`resource-hr-csv.xml`](configs/midpoint/resource-hr-csv.xml) · [`resource-ad-ldaps.xml`](configs/midpoint/resource-ad-ldaps.xml) · [`roles-banking-and-pam.xml`](configs/midpoint/roles-banking-and-pam.xml) · [`task-hr-livesync.xml`](configs/midpoint/task-hr-livesync.xml) · [`docker-compose.override.yml`](configs/midpoint/docker-compose.override.yml)

Connected an authoritative HR feed ([`users-sample.csv`](configs/midpoint/users-sample.csv)) to Active Directory using Evolveum MidPoint `4.11.1` + PostgreSQL `17` over LDAPS (`636`, `dc01-ldaps.pem` imported into `keystore.jceks`):

- **5-Second LiveSync Automation:** Polls `users.csv` every `5s` and generates domain-compliant 14-char temporary passwords (`<generate/>` → `<asIs/>` `ProtectedStringType`) with zero plaintext leakage in notifications.
- **Authoritative RBAC Role Catalog:** 5 department roles + 3 PAM roles (`Role - PAM-Admins`, `Role - PAM-Operators`, `Role - PAM-Auditors`), conditioning AD group membership on `effectiveStatus == 'enabled'`.
- **Verified Joiner–Mover–Leaver (JML) Flows:**
  - **Joiner (`nadia.haddad`, `mehdi.mejri`):** Auto-created in `OU=Employees`, enabled (`UAC 512`), assigned department group, notification logged.
  - **Mover (`alice.martin`, IT → Finance):** Title/department updated and role switched; `<tolerant>false</tolerant>` + `<exclusiveStrong>true</exclusiveStrong>` added to automatically purge legacy AD groups.
  - **Leaver (`bob.chen`, `sami.khelifi`):** Disabled (`UAC 514`), all AD group memberships stripped, flagged `LEAVER - Disabled and flagged for 90-day access review`.

| MidPoint `4.11.1` Admin Dashboard | Active Directory JML Sync (`Get-ADUser`) |
| :---: | :---: |
| ![MidPoint Info Dashboard](assets/02-midpoint-dashboard.png) | ![PowerShell Verification of MidPoint JML Provisioning in AD](assets/02-midpoint-jml-ad-sync.png) |

<p align="center"><sub><i>Right: Joiner (<code>nadia.haddad</code>), Mover (<code>alice.martin</code>, captured prior to adding <code>exclusiveStrong</code> to purge legacy <code>GRP_IT</code>), and Leaver (<code>bob.chen</code> disabled, zero groups).</i></sub></p>

<div align="center">
  <img src="assets/02-midpoint-livesync-notification.png" alt="MidPoint LiveSync User Creation Notification Log" width="82%" />
  <br/><sub><i>LiveSync audit notification for Joiner <code>mehdi.mejri</code> (<code>E006</code>) showing <code>Value: (protected string)</code> and <code>channels-3#liveSync</code></i></sub>
</div>

<details>
<summary><strong>Click to expand Attribute Mapping Matrix (HR CSV → MidPoint → Active Directory)</strong></summary>

| HR CSV Column | MidPoint Focus Attribute | Active Directory Attribute | Notes / Governance Control |
| :--- | :--- | :--- | :--- |
| `employeeId` | `employeeNumber` | — | Primary correlation key across HR imports |
| `firstName` / `lastName` | `givenName` / `familyName` / `fullName` | `givenName` / `sn` / `cn` / `dn` | Builds `CN=<fullName>,OU=Employees,DC=banking,DC=tn` |
| `email` | `emailAddress` / `name` | `mail` / `sAMAccountName` / `userPrincipalName` | `name = email.split('@')[0]` (MEL) |
| `department` | `organizationalUnit` + `assignment` | `department` + `ri:group` (`member`) | Authoritative `exclusiveStrong` maps to `Role - <dept>` |
| `jobTitle` | `title` | `title` | Updated live on Mover events |
| `status` | `activation/administrativeStatus` + `description` | `userAccountControl` (`512` / `514`) | `inactive` flags 90-day leaver review & strips groups |
| *(auto-generated)* | `credentials/password` | `unicodePwd` (over LDAPS `:636`) | `<generate/>` (14-char policy) → `<asIs/>` `ProtectedStringType` |

</details>

---

## Phase 3 — Active Directory Security Audit & Hardening

**Tooling:** PingCastle + GPOs + Fine-Grained Password Policies · **Automation:** [`02-ad-security-hardening.ps1`](configs/ad/02-ad-security-hardening.ps1) · [`03-parse-pingcastle-report.ps1`](configs/ad/03-parse-pingcastle-report.ps1)

Assessed `dc01.banking.tn` with **PingCastle** before and after systematic GPO/AD hardening, reducing overall domain risk by **64% (`55 → 20`)** and eliminating **100%** of Privileged Account risk (`50 → 0`).

### PingCastle Risk Score Comparison

| Indicator | Baseline (`Before`) | Hardened (`After`) | Delta | Rules Matched |
| :--- | :---: | :---: | :---: | :---: |
| **Global Domain Risk** | **55 / 100** | **20 / 100** | **-35 pts (-64%)** | **30 → 19** |
| **Privileged Accounts** | 50 / 100 | **0 / 100** | **-50 pts (-100%)** | `5 → 1` |
| **Stale Objects** | 40 / 100 | **10 / 100** | **-30 pts (-75%)** | `10 → 7` |
| **Anomalies** | 55 / 100 | **20 / 100** | **-35 pts (-64%)** | `15 → 11` |
| **Trusts** | 0 / 100 | **0 / 100** | `—` | `0 → 0` |

| Baseline Risk Score (`55 / 100`) | Hardened Risk Score (`20 / 100`) |
| :---: | :---: |
| ![PingCastle Baseline Score 55](assets/03-pingcastle-before-55.png) | ![PingCastle Hardened Score 20](assets/03-pingcastle-after-20.png) |
| **Baseline CLI Findings** | **Post-Remediation CLI Findings** |
| ![PingCastle Baseline CLI Risk Rules](assets/03-pingcastle-cli-before-55.png) | ![PingCastle Final CLI Risk Rules](assets/03-pingcastle-cli-final-20.png) |

<div align="center">
  <img src="assets/03-ad-audit-logs.png" alt="Windows Security Event Log Showing 4624 4672 5136 Events" width="84%" />
  <br/><sub><i>Advanced Audit Policy live telemetry on <code>DC01</code>: Logon (<code>4624</code>), Special Logon (<code>4672</code>), Group Membership (<code>4627</code>), and Directory Service Changes (<code>5136</code>)</i></sub>
</div>

<details>
<summary><strong>Click to expand Rule-by-Rule PingCastle Remediation Table</strong></summary>

| PingCastle `RiskId` | Pts | Status | Remediation Applied |
| :--- | :---: | :---: | :--- |
| `P-Delegated` | 20 | **Fixed** | Marked all `AdminCount=1` accounts (excl. `krbtgt`) `AccountNotDelegated = $true` |
| `S-OldNtlm` | 15 | **Fixed** | Enforced NTLMv2-only (`LmCompatibilityLevel = 5`, refuse LM & NTLM) via `Default Domain Policy` |
| `S-ADRegistration` | 10 | **Fixed** | Set `ms-DS-MachineAccountQuota = 0` to block rogue workstation domain joins |
| `P-SchemaAdmin` | 10 | **Fixed** | Emptied `Schema Admins` group |
| `P-ProtectedUsers` | 10 | **Fixed** | Added privileged admin accounts to `Protected Users` (kept `midpoint-svc` out for LDAPS bind) |
| `P-RecycleBin` | 10 | **Fixed** | Enabled Active Directory Recycle Bin optional feature |
| `A-MinPwdLen` | 10 | **Fixed** | 12-char domain password policy + **16-char `PSO_Privileged_16Chars`** on `OU=Privileged` |
| `A-ReversiblePwd` | 10 | **Fixed** | Explicitly disabled reversible encryption on both `Default Domain Policy` & `PSO_Privileged_16Chars` |
| `A-DC-Spooler` | 10 | **Fixed** | Stopped & disabled Print Spooler service on `DC01` |
| `A-AuditDC` | 10 | **Fixed** | Enabled `SCENoApplyLegacyAuditPolicy = 1` + DS Access, Account Logon, Privilege Use & `4688` |
| `S-DC-SubnetMissing` | 5 | **Fixed** | Declared `192.168.147.0/24` AD replication subnet in `Default-First-Site-Name` |
| `A-HardenedPaths` | 5 | **Fixed** | Set `RequireMutualAuthentication=1,RequireIntegrity=1` on `\\*\SYSVOL` and `\\*\NETLOGON` |
| `A-LAPS-Not-Installed` | 15 | *Lab limit* | Tracked in [Risk Register R-02](docs/ARCHITECTURE_AND_RISK_REGISTER.md#3-residual-risk-register--production-roadmap) (Windows LAPS recommended for production) |
| `S-AesNotEnabled` | 10 | *Residual* | AES-128/256 (`24`) applied to computers/SPNs; 1 residual system object tracked in [R-03](docs/ARCHITECTURE_AND_RISK_REGISTER.md#3-residual-risk-register--production-roadmap) |
| `A-NotEnoughDC` | 5 | *Lab limit* | Single-DC lab topology; tracked in [R-01](docs/ARCHITECTURE_AND_RISK_REGISTER.md#3-residual-risk-register--production-roadmap) |

</details>

---

## Phase 4 — OIDC Federation, SSO & MFA (Keycloak)

**Host:** `keycloak.lab.local` · **Automation & Configs:** [`setup-keycloak-ad-oidc.py`](configs/keycloak/setup-keycloak-ad-oidc.py) · [`docker-compose.yml`](configs/keycloak/docker-compose.yml) · [`lab-realm-spec.json`](configs/keycloak/lab-realm-spec.json)

Deployed **Keycloak `24.0.5` + PostgreSQL `15`** in a dedicated **`lab-realm`** (keeping `master` isolated), decoupling modern web apps and HashiCorp Vault from direct Kerberos/NTLM exposure:

- **LDAPS Federation (`ad-banking`):** TLS-verified connection to `dc01.banking.tn:636` with `5s` `fullSyncPeriod` and `changedSyncPeriod`, mapping `department`, `title`, and `(cn=GRP_*)` / `(cn=PAM-*)` security groups to realm roles.
- **OIDC Clients & Signed `RS256` JWT Claims:** Registered `banking-portal` and `vault` clients; `groups` protocol mapper injects AD groups directly into `id_token`, `access_token`, and `userinfo`.
- **Realm Hardening:** Temporary brute-force lockout (`5` failures, `1m` wait increment, `12h` failure reset), `30m` SSO idle / `8h` max session lifespan, `12`-char password policy, security headers (`SAMEORIGIN`, `HSTS`, `nosniff`, strict CSP), and `TOTP` MFA policy (`HmacSHA1`, 6 digits, `30s`).

| Dedicated `lab-realm` Settings | Brute-Force Protection (`5 Failures`) |
| :---: | :---: |
| ![Keycloak lab-realm General Settings](assets/04-keycloak-realm.png) | ![Keycloak Brute Force Detection Settings](assets/04-keycloak-bruteforce.png) |
| **Synced AD Users (incl. Disabled Leavers)** | **Disabled Leaver (`bob.chen`) Blocked** |
| ![Keycloak Synced AD Users Including Disabled Leavers](assets/04-keycloak-ad-users.png) | ![Disabled Leaver bob.chen Rejected at Keycloak SSO](assets/04-keycloak-leaver-blocked.png) |

<div align="center">
  <img src="assets/04-keycloak-sync-roles.png" alt="Keycloak Synced Roles and Enabled Disabled Matrix" width="76%" />
  <br/><sub><i>End-to-end sync proof: Joiner (<code>lina.benali</code>, <code>mehdi.mejri</code>), Mover (<code>nadia.haddad</code> → <code>GRP_Finance</code>), and Leavers (<code>bob.chen</code>, <code>sami.khelifi</code> → <code>Enabled: False</code>, empty roles)</i></sub>
</div>

---

## Phase 5 — Privileged Access Management (HashiCorp Vault)

**Hosts:** `vault.banking.tn` (`v2.2.2`) & `linux01.banking.tn` · **Automation & Configs:** [`bootstrap-vault-pam.sh`](configs/vault/bootstrap-vault-pam.sh) · [`vault.hcl`](configs/vault/vault.hcl) · [`pam-admin.hcl`](configs/vault/pam-admin.hcl) · [`pam-operator.hcl`](configs/vault/pam-operator.hcl) · [`pam-auditor.hcl`](configs/vault/pam-auditor.hcl) · [`backup-app.hcl`](configs/vault/backup-app.hcl) · [`ad-pwd-policy.hcl`](configs/vault/ad-pwd-policy.hcl) · [`ssh-roles.json`](configs/vault/ssh-roles.json) · [`setup-ssh-ca-target.sh`](configs/linux01/setup-ssh-ca-target.sh) · [`99-vault-ca.conf`](configs/linux01/99-vault-ca.conf) · [`99-pam-ops.sudoers`](configs/linux01/99-pam-ops.sudoers) · [`verify-o12-security-suite.sh`](scripts/verify-o12-security-suite.sh)

Eliminated standing privileged passwords, static SSH keys, and hardcoded backup secrets across Tier-0 AD and Linux infrastructure:

1. **Hardened Vault Core:** Integrated **Raft** storage (`vault-cluster-65943269`), TLS SAN certificate (`vault.banking.tn:8200`), Shamir **`2-of-3` unseal quorum**, UFW restricted to `192.168.147.0/24`, and **HMAC-SHA256 JSON audit logging** (`/var/log/vault/audit.log`).
2. **OIDC SSO + Policy-Level SoD:** External identity groups map Keycloak's AD `groups` claim (`PAM-Admins`, `PAM-Operators`, `PAM-Auditors`) to HCL policies. **`pam-admin.hcl` explicitly denies `sys/audit*`**—even a PAM Admin cannot disable audit logging.
3. **AD Secrets Engine (Check-Out & Auto-Rotation):** Least-privilege `svc-vault` rotates `adm-t0-01` and `adm-t0-02` over LDAPS (`:636`) against a 16-char policy (`ad-tier0`). `ad/library/t0-pool` enforces `10m` exclusive check-outs with automatic password rotation on check-in/expiry.
4. **SSH Secrets Engine (1-Minute JIT Certificates):** Vault acts as an **SSH CA**; `linux01.banking.tn` trusts `trusted-user-ca-keys.pem`, restricts principals (`ops-admin`, `ops-operator`), and limits `sudoers` strictly to `systemctl status ssh` / `journalctl -u ssh`.
5. **Machine Identity (`AppRole` + Response Wrapping):** Automated `backup-job` receives `RoleID` + single-use wrapped `SecretID` (`secret_id_num_uses=1`, `ttl=5m`)—any replay or second unwrap immediately fails.

<div align="center">
  <img src="assets/05-vault-dashboard.png" alt="HashiCorp Vault v2.2.2 Web UI" width="84%" />
  <br/><sub><i>HashiCorp Vault <code>v2.2.2</code> cluster dashboard over TLS (<code>https://vault.banking.tn:8200</code>)</i></sub>
</div>

| Vault Shamir `2-of-3` Unseal & Raft Status | Vault OIDC Authentication Redirect |
| :---: | :---: |
| ![Vault Shamir 2-of-3 Unseal and Raft Status](assets/05-vault-status-raft.png) | ![Vault OIDC SSO Login Prompt](assets/05-vault-oidc-sso.png) |

### Adversarial & Functional Verification Matrix (O12 Tests 1–8)

| Test | Scenario | Expected Security Control | Result |
| :---: | :--- | :--- | :---: |
| **1** | **OIDC + Group RBAC** | `adm.alice` (`pam-admin`), `op.bob` (`pam-operator`), `aud.carol` (`pam-auditor`), `std.dave` (none) | **Verified** |
| **2** | **1m JIT SSH Cert & Sudo** | Login succeeds within 60s, `sudo cat /etc/shadow` denied, SSH rejected after 65s | **Verified** |
| **3** | **AD Check-Out / Auto-Rotate** | 10m temporary lease for `adm-t0-01`; `check-in` rotates password automatically | **Verified** |
| **4** | **Mover / Leaver Revocation** | HR `inactive` propagates ~5s MP + ~5s KC (~10s total; token TTL gap noted in [R-07](docs/ARCHITECTURE_AND_RISK_REGISTER.md)) | **Documented** |
| **5** | **MidPoint SoD Exclusion** | `Role - PAM-Admins` excludes `Role - PAM-Auditors` (`<focusType>UserType</focusType>`) | **Configured** *(see [R-09](docs/ARCHITECTURE_AND_RISK_REGISTER.md))* |
| **6** | **Vault SoD (`sys/audit*`)** | `pam-admin` executing `vault audit disable file` returns `HTTP 403` | **Verified** |
| **7** | **AppRole Single-Use Wrap** | 1st unwrap reads `secret/ops/core-db`; 2nd unwrap rejected immediately | **Verified** |
| **8** | **Audit Log Forensics** | Denied `403` requests logged as JSON with HMAC-SHA256 hashed secrets/tokens | **Verified** |

| AD `OU=Privileged` Tier-0 Accounts & PAM Groups | `AppRole` Single-Use Unwrap & KV Read *(Redacted)* |
| :---: | :---: |
| ![AD Privileged OU Tier-0 Accounts and PAM Groups](assets/05-ad-privileged-ou.png) | ![AppRole Single-Use Unwrap and KV Read Redacted](assets/05-vault-approle-unwrap.png) |

<div align="center">
  <img src="assets/05-vault-ad-checkout.png" alt="Vault AD Library Check-Out Output Redacted" width="76%" />
  <br/><sub><i>Test 3 — AD Library Check-Out issuing a 10-minute lease for <code>adm-t0-01@banking.tn</code> (ephemeral credential redacted; rotated automatically on check-in)</i></sub>
</div>

<br/>

<div align="center">
  <img src="assets/05-vault-ssh-jit-expiry.png" alt="1-Minute JIT SSH Cert Login Limited Sudo and Expiry" width="90%" />
  <br/><sub><i>Test 2 — 1-minute ephemeral SSH certificate grants <code>ops-operator</code> access, blocks <code>sudo cat /etc/shadow</code>, and rejects login after 65s expiry</i></sub>
</div>

<br/>

<div align="center">
  <img src="assets/05-linux01-sshd-sudoers.png" alt="Linux01 SSH CA Config Principals and Sudoers" width="84%" />
  <br/><sub><i><code>LINUX01</code> target enforcement: OpenSSH <code>TrustedUserCAKeys</code>, principal files, and minimal <code>sudoers</code> allow-list</i></sub>
</div>

<br/>

<div align="center">
  <img src="assets/05-vault-audit-403.png" alt="Vault 403 Denied Request and generate-root Audit Record" width="78%" />
  <br/><sub><i>Test 8 — Denied <code>HTTP 403</code> guard on unauthenticated <code>sys/generate-root/attempt</code> recorded in Vault's JSON audit log (initial root token revoked post-setup)</i></sub>
</div>

---

## Phase 6 — Centralized SIEM & Log Correlation (Wazuh)

**Host:** `wazuh.banking.tn` (`v4.11.2`) · **Automation & Configs:** [`deploy-wazuh-siem.sh`](configs/wazuh/deploy-wazuh-siem.sh) · [`local_rules.xml`](configs/wazuh/local_rules.xml) · [`agent-localfiles.xml`](configs/wazuh/agent-localfiles.xml)

Unified security logs from both Windows and Linux tiers inside a single **`wazuh-docker v4.11.2`** stack (Manager, Indexer, Dashboard) with persistent `restart: always` policies and all 5 agents version-pinned (`apt-mark hold wazuh-agent`):

| Wazuh Overview (`5/5` Active Agents) | Endpoints Inventory (`DC01`, `MIDPOINT`, `VAULT`, `LINUX01`, `KEYCLOAK`) |
| :---: | :---: |
| ![Wazuh Overview 5 Active Agents Alerts Summary](assets/06-wazuh-overview.png) | ![Wazuh Endpoints 5 Active Agents DC01 MIDPOINT VAULT LINUX01 KEYCLOAK](assets/06-wazuh-5-agents.png) |
| **`DC01` MITRE ATT&CK & PCI DSS Compliance** | **`DC01` Threat Hunting (`568` Events / `49` Auth Success)** |
| ![Wazuh DC01 MITRE ATT&CK Tactics and PCI DSS Compliance](assets/06-wazuh-dc01-mitre-compliance.png) | ![Wazuh Threat Hunting DC01 568 Events 49 Auth Success](assets/06-wazuh-threat-hunting-dc01.png) |

<div align="center">
  <img src="assets/06-wazuh-discover-events.png" alt="Wazuh Discover Windows Security Event ID 4624" width="84%" />
  <br/><sub><i>Wazuh Discover query <code>data.win.system.eventID:4624</code> showing live Windows Security EventChannel telemetry (88 hits) from <code>DC01</code></i></sub>
</div>

<details>
<summary><strong>Click to expand Custom IAM/PAM Wazuh Detection Rules (<code>100100–100120</code>)</strong></summary>

| Rule ID | Severity | Log Source | Trigger Condition & Purpose |
| :---: | :---: | :--- | :--- |
| **`100100`** | `3` (Low) | `VAULT` (`audit.log` JSON) | Base decoder for all Vault audit events (`mount_point` present) |
| **`100102`** | `10` (Medium) | `VAULT` (`audit.log` JSON) | `response.error` matches `permission denied` — flags `403` tampering/unauthorized reads *(tuning note in [R-08](docs/ARCHITECTURE_AND_RISK_REGISTER.md))* |
| **`100103`** | `6` (Low) | `VAULT` (`audit.log` JSON) | Vault AD Secrets Engine activity (`^ad/`) — tracks Tier-0 check-outs & rotations |
| **`100104`** | `6` (Low) | `VAULT` (`audit.log` JSON) | JIT SSH certificate signing (`^ssh/sign/`) |
| **`100105`** | `12` (High) | `VAULT` (`audit.log` JSON) | Break-glass recovery activity (`generate-root`) |
| **`100110`** | `5` (Low) | `MIDPOINT` (`notifications.txt`) | Automated JML lifecycle event (`User creation notification`, `liveSync`, `Add/Modify User`) |
| **`100120`** | `6` (Low) | `KEYCLOAK` (auth logs) | SSO auth failure or disabled leaver attempt (`LOGIN_ERROR`, `USER_DISABLED`) |

</details>

---

## Engineering Challenges & Root-Cause Fixes

Real deployments hit real version bugs. Key engineering issues diagnosed and solved along the way (full 10-item table in [`docs/ARCHITECTURE_AND_RISK_REGISTER.md`](docs/ARCHITECTURE_AND_RISK_REGISTER.md)):

1. **MidPoint `4.11.1` AD Group Cursor Bug:** Generic `LdapConnector 4.0.0` threw `Closing search cursor that is not DONE`; resolved by migrating to AD-native `AdLdapConnector` (`pagingStrategy=none`, `referralStrategy=ignore`).
2. **MidPoint `4.11.1` MEL Security Profile:** Rewrote Groovy conditionals into pure MEL ternaries and native `<generate/>` + `<asIs/>` `ProtectedStringType` credentials; raised default password policy to `14` chars after hitting AD `0000052D: PASSWORD_RESTRICTION`.
3. **Ubuntu `26.04` `sudo-rs` & `wazuh-install.sh`:** Handled missing `sudoreplay` I/O logging cleanly (documented Teleport upgrade path) and pivoted from native Filebeat `.deb` incompatibility to official `wazuh-docker v4.11.2`.
4. **Wazuh Disk Exhaustion & Agent Version Drift:** Diagnosed `SQLite: database or disk is full` caused by the built-in CVE feed on a 20 GB disk—disabled `vulnerability-detection`, expanded `/dev/sda2` to **30 GB** (`8.5 GB` free), and pinned Linux agents to `4.11.2-1` with `apt-mark hold` after `apt upgrade` drifted them to `4.14.11-1`.
5. **Vault `v2.2.2` `disable_mlock` & Unauthenticated `generate-root`:** Explicitly declared `disable_mlock = true` for Raft on a 2 GB VM and accurately logged the `v2.2.2` `403` guard on unauthenticated break-glass initialization.

---

## Documentation & Repository Structure

- **[Architecture, Revocation Latency & Risk Register](docs/ARCHITECTURE_AND_RISK_REGISTER.md)** — End-to-end propagation delay math (`~10 s` + Vault token TTL gap), all 10 engineering fixes, and R-01–R-10 production roadmap.
- **[Operations, Persistence & Verification Runbook](docs/DEMO_AND_VERIFICATION_RUNBOOK.md)** — Power-on sequence, Shamir unseal procedure, and reproducible CLI steps for Tests 1–8.

```text
Enterprise-IAM-PAM-SIEM/
├── assets/                                  # 32 curated & secret-redacted verification screenshots
├── configs/
│   ├── ad/
│   │   ├── 01-domain-rbac-structure.ps1     # OUs, RBAC groups, least-privilege dsacls & LDAPS cert
│   │   ├── 02-ad-security-hardening.ps1     # GPOs, NTLMv2, AES, PSO_Privileged_16Chars, Audit Policy
│   │   └── 03-parse-pingcastle-report.ps1   # PingCastle XML risk parser & score reporter
│   ├── keycloak/
│   │   ├── docker-compose.yml               # Keycloak 24.0 + PostgreSQL 15 (env-templated)
│   │   ├── lab-realm-spec.json              # lab-realm, ad-banking LDAPS, OIDC clients & mappers
│   │   └── setup-keycloak-ad-oidc.py        # Python REST automation for realm, OIDC & AD LDAPS sync
│   ├── linux01/
│   │   ├── 99-pam-ops.sudoers               # Least-privilege sudo allow-list
│   │   ├── 99-vault-ca.conf                 # OpenSSH TrustedUserCAKeys & AuthorizedPrincipalsFile
│   │   └── setup-ssh-ca-target.sh           # Automated target Linux SSH CA & sudoers bootstrap
│   ├── midpoint/
│   │   ├── docker-compose.override.yml      # restart: unless-stopped, extra_hosts & CSV mount
│   │   ├── resource-ad-ldaps.xml            # AdLdapConnector LDAPS resource (tolerant=false)
│   │   ├── resource-hr-csv.xml              # Authoritative HR CSV JML mappings (exclusiveStrong)
│   │   ├── roles-banking-and-pam.xml        # RBAC roles + PAM-Admins vs PAM-Auditors SoD rule
│   │   ├── task-hr-livesync.xml             # 5-second recurring LiveSync task
│   │   └── users-sample.csv                 # Authoritative HR CSV input schema
│   ├── vault/
│   │   ├── ad-pwd-policy.hcl                # 16-char Tier-0 password policy
│   │   ├── backup-app.hcl                   # AppRole machine identity least-privilege policy
│   │   ├── bootstrap-vault-pam.sh           # End-to-end Vault PAM, OIDC, AD, SSH CA & AppRole setup
│   │   ├── pam-admin.hcl                    # PAM admin policy with explicit SoD deny on sys/audit*
│   │   ├── pam-auditor.hcl                  # Read-only audit & metadata policy
│   │   ├── pam-operator.hcl                 # Operational KV, AD/LDAP checkout & SSH signing
│   │   ├── ssh-roles.json                   # linux-admin (2m) & linux-operator (1m) SSH CA roles
│   │   └── vault.hcl                        # Vault v2.2.2 Raft + TLS listener configuration
│   └── wazuh/
│       ├── agent-localfiles.xml             # VAULT audit.log (JSON) & MIDPOINT notifications collectors
│       ├── deploy-wazuh-siem.sh             # wazuh-docker v4.11.2 deployment & tuning script
│       └── local_rules.xml                  # Custom IAM/PAM/IGA/IdP detection rules (100100–100120)
├── docs/
│   ├── ARCHITECTURE_AND_RISK_REGISTER.md    # Deep-dive engineering decisions, latency & risk register
│   └── DEMO_AND_VERIFICATION_RUNBOOK.md     # Reboot checklist & reproducible verification tests
├── scripts/
│   └── verify-o12-security-suite.sh         # Reproducible verification tests (SSH JIT, AD, SoD, AppRole)
├── .gitignore                               # Excludes reports (*.pdf/*.docx), keys, certs & tokens
├── LICENSE                                  # MIT License
└── README.md
```

> **Security Hygiene Notice:** All secrets, tokens, unseal keys, private keys, TLS certificates, keystores, and academic report PDFs/DOCXs are strictly excluded via `.gitignore`. All config and automation files use environment-variable placeholders, and ephemeral/KV credentials visible in terminal verification screenshots have been redacted prior to publication.

---

<div align="center">
  <sub>Engineered, hardened, verified &amp; documented by <strong><a href="https://github.com/Mejri-Mehdi">Mehdi Mejri</a></strong> — Cybersecurity &amp; IAM Engineering Portfolio</sub>
</div>
