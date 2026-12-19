# Machine identity policy for automated backup job (AppRole + single-use wrapped SecretID)
path "secret/data/ops/*" { capabilities = ["read"] }
