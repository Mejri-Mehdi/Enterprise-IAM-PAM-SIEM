# PAM Operators: operational secrets, AD/LDAP check-out/in, and short-lived JIT SSH certificates
path "secret/data/ops/*"       { capabilities = ["read", "list"] }
path "secret/metadata/ops/*"   { capabilities = ["read", "list"] }
path "ad/library/*"            { capabilities = ["read", "update", "list"] }
path "ad/creds/*"              { capabilities = ["read"] }
path "ldap/library/*"          { capabilities = ["read", "update", "list"] }
path "ldap/static-cred/*"      { capabilities = ["read"] }
path "ssh/sign/linux-operator" { capabilities = ["create", "update"] }
path "ssh/sign/linux-admin"    { capabilities = ["create", "update"] }
