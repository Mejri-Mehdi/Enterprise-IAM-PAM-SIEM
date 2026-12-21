#!/usr/bin/env python3
"""Automate Keycloak lab-realm provisioning, LDAPS AD federation, and OIDC clients.

All sensitive credentials are read from environment variables to keep the
repository secret-free.
"""

import json
import os
import urllib.error
import urllib.parse
import urllib.request

BASE_URL = os.environ.get("KC_BASE_URL", "http://localhost:8080")
ADMIN_PASSWORD = os.environ["KC_ADMIN_PASSWORD"]
AD_BIND_PASSWORD = os.environ["AD_BIND_PASSWORD"]
BANKING_PORTAL_SECRET = os.environ["BANKING_PORTAL_SECRET"]
VAULT_OIDC_SECRET = os.environ["VAULT_OIDC_SECRET"]


def api_request(path: str, method: str = "GET", data=None, token: str | None = None, form: bool = False):
    headers: dict[str, str] = {}
    body = None
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if data is not None:
        if form:
            body = urllib.parse.urlencode(data).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        else:
            body = json.dumps(data).encode()
            headers["Content-Type"] = "application/json"

    req = urllib.request.Request(BASE_URL + path, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req) as resp:
            raw = resp.read().decode()
            return resp.status, (json.loads(raw) if raw else {}), dict(resp.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode(), {}


def main() -> None:
    _, token_resp, _ = api_request(
        "/realms/master/protocol/openid-connect/token",
        method="POST",
        data={
            "client_id": "admin-cli",
            "username": "admin",
            "password": ADMIN_PASSWORD,
            "grant_type": "password",
        },
        form=True,
    )
    token = token_resp["access_token"]

    # 1. Create isolated lab-realm with hardened session, brute-force, password & TOTP policies
    realm_cfg = {
        "realm": "lab-realm",
        "displayName": "IAM Lab Realm",
        "enabled": True,
        "internationalizationEnabled": True,
        "supportedLocales": ["en"],
        "defaultLocale": "en",
        "ssoSessionIdleTimeout": 1800,
        "ssoSessionMaxLifespan": 28800,
        "bruteForceProtected": True,
        "failureFactor": 5,
        "waitIncrementSeconds": 60,
        "maxFailureWaitSeconds": 60,
        "passwordPolicy": "length(12) and digits(1) and upperCase(1) and specialChars(1)",
        "otpPolicyType": "totp",
        "otpPolicyAlgorithm": "HmacSHA1",
        "otpPolicyDigits": 6,
        "otpPolicyPeriod": 30,
    }
    st, res, _ = api_request("/admin/realms", "POST", realm_cfg, token)
    print("Create lab-realm ->", st, res if st >= 400 else "OK")

    # 2. Register OIDC clients (banking-portal and HashiCorp Vault PAM)
    clients = [
        {
            "clientId": "banking-portal",
            "name": "Core Banking Portal",
            "enabled": True,
            "protocol": "openid-connect",
            "publicClient": False,
            "secret": BANKING_PORTAL_SECRET,
            "standardFlowEnabled": True,
            "directAccessGrantsEnabled": True,
            "redirectUris": ["*"],
            "webOrigins": ["*"],
        },
        {
            "clientId": "vault",
            "name": "HashiCorp Vault PAM",
            "enabled": True,
            "protocol": "openid-connect",
            "publicClient": False,
            "secret": VAULT_OIDC_SECRET,
            "standardFlowEnabled": True,
            "directAccessGrantsEnabled": True,
            "redirectUris": [
                "https://vault.banking.tn:8200/ui/vault/auth/oidc/oidc/callback",
                "http://localhost:8250/oidc/callback",
            ],
            "webOrigins": ["https://vault.banking.tn:8200", "http://localhost:8250"],
        },
    ]

    vault_cid = ""
    for client_cfg in clients:
        st, res, hdrs = api_request("/admin/realms/lab-realm/clients", "POST", client_cfg, token)
        cid = hdrs.get("Location", "").split("/")[-1]
        if client_cfg["clientId"] == "vault":
            vault_cid = cid
        print(f"Create client {client_cfg['clientId']} ->", st, cid or res)

    if vault_cid:
        st, res, _ = api_request(
            f"/admin/realms/lab-realm/clients/{vault_cid}/protocol-mappers/models",
            "POST",
            {
                "name": "groups",
                "protocol": "openid-connect",
                "protocolMapper": "oidc-usermodel-realm-role-mapper",
                "config": {
                    "claim.name": "groups",
                    "jsonType.label": "String",
                    "multivalued": "true",
                    "id.token.claim": "true",
                    "access.token.claim": "true",
                    "userinfo.token.claim": "true",
                },
            },
            token,
        )
        print("Add Vault groups claim mapper ->", st, res if st >= 400 else "OK")

    # 3. Configure AD User Federation over LDAPS (:636) with 5s delta/full sync
    ldap_cfg = {
        "name": "ad-banking",
        "providerId": "ldap",
        "providerType": "org.keycloak.storage.UserStorageProvider",
        "config": {
            "enabled": ["true"],
            "priority": ["0"],
            "vendor": ["ad"],
            "usernameLDAPAttribute": ["sAMAccountName"],
            "rdnLDAPAttribute": ["cn"],
            "uuidLDAPAttribute": ["objectGUID"],
            "userObjectClasses": ["person, organizationalPerson, user"],
            "connectionUrl": ["ldaps://dc01.banking.tn:636"],
            "useTruststoreSpi": ["always"],
            "usersDn": ["OU=Employees,DC=banking,DC=tn"],
            "authType": ["simple"],
            "bindDn": ["CN=midpoint-svc,OU=ServiceAccounts,DC=banking,DC=tn"],
            "bindCredential": [AD_BIND_PASSWORD],
            "searchScope": ["2"],
            "editMode": ["READ_ONLY"],
            "syncRegistrations": ["false"],
            "importEnabled": ["true"],
            "pagination": ["false"],
            "fullSyncPeriod": ["5"],
            "changedSyncPeriod": ["5"],
        },
    }
    st, _, hdrs = api_request("/admin/realms/lab-realm/components", "POST", ldap_cfg, token)
    ldap_id = hdrs.get("Location", "").split("/")[-1]
    print("Create ad-banking LDAPS ->", st, ldap_id)

    for name, ldap_attr, kc_attr in [("department", "department", "department"), ("jobTitle", "title", "jobTitle")]:
        api_request(
            "/admin/realms/lab-realm/components",
            "POST",
            {
                "name": name,
                "providerId": "user-attribute-ldap-mapper",
                "providerType": "org.keycloak.storage.ldap.mappers.LDAPStorageMapper",
                "parentId": ldap_id,
                "config": {
                    "ldap.attribute": [ldap_attr],
                    "user.model.attribute": [kc_attr],
                    "read.only": ["true"],
                    "always.read.value.from.ldap": ["true"],
                    "is.mandatory.in.ldap": ["false"],
                },
            },
            token,
        )

    api_request(
        "/admin/realms/lab-realm/components",
        "POST",
        {
            "name": "ad-group-roles",
            "providerId": "role-ldap-mapper",
            "providerType": "org.keycloak.storage.ldap.mappers.LDAPStorageMapper",
            "parentId": ldap_id,
            "config": {
                "roles.dn": ["DC=banking,DC=tn"],
                "role.name.ldap.attribute": ["cn"],
                "role.object.classes": ["group"],
                "membership.ldap.attribute": ["member"],
                "membership.attribute.type": ["DN"],
                "membership.user.ldap.attribute": ["sAMAccountName"],
                "roles.ldap.filter": ["(|(cn=GRP_*)(cn=PAM-*))"],
                "mode": ["READ_ONLY"],
                "user.roles.retrieve.strategy": ["LOAD_ROLES_BY_MEMBER_ATTRIBUTE"],
                "use.realm.roles.mapping": ["true"],
            },
        },
        token,
    )

    st, sync_res, _ = api_request(
        f"/admin/realms/lab-realm/user-storage/{ldap_id}/sync?action=triggerFullSync",
        "POST",
        None,
        token,
    )
    print("AD Full Sync ->", st, sync_res)


if __name__ == "__main__":
    main()
