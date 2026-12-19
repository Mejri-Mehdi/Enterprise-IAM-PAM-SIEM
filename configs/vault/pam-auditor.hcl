# PAM Auditors: read-only audit & metadata visibility (cannot read secret values or sign certs)
path "sys/audit*"         { capabilities = ["read", "list"] }
path "sys/policies/*"     { capabilities = ["read", "list"] }
path "sys/mounts*"        { capabilities = ["read", "list"] }
path "secret/metadata/*"  { capabilities = ["read", "list"] }
path "ad/library/*"       { capabilities = ["read", "list"] }
path "ldap/library/*"     { capabilities = ["read", "list"] }
