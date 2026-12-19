# PAM Administrators: full operational control EXCEPT audit log tampering (Segregation of Duties)
path "secret/*"       { capabilities = ["create", "read", "update", "delete", "list"] }
path "ad/*"           { capabilities = ["create", "read", "update", "delete", "list"] }
path "ldap/*"         { capabilities = ["create", "read", "update", "delete", "list"] }
path "ssh/*"          { capabilities = ["create", "read", "update", "delete", "list"] }
path "auth/*"         { capabilities = ["create", "read", "update", "delete", "list", "sudo"] }
path "identity/*"     { capabilities = ["create", "read", "update", "delete", "list"] }
path "sys/policies/*" { capabilities = ["create", "read", "update", "delete", "list"] }
path "sys/mounts*"    { capabilities = ["read", "list"] }

# SoD Control: PAM-Admins CANNOT disable or modify audit devices
path "sys/audit*"     { capabilities = ["deny"] }
