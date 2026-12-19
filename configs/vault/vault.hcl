# /etc/vault.d/vault.hcl — HashiCorp Vault v2.2.2 (Raft + TLS)
ui            = true
disable_mlock = true
api_addr      = "https://vault.banking.tn:8200"
cluster_addr  = "https://vault.banking.tn:8201"

storage "raft" {
  path    = "/opt/vault/data"
  node_id = "vault-lab-1"
}

listener "tcp" {
  address         = "0.0.0.0:8200"
  cluster_address = "0.0.0.0:8201"
  tls_cert_file   = "/opt/vault/tls/vault.crt"
  tls_key_file    = "/opt/vault/tls/vault.key"
}
