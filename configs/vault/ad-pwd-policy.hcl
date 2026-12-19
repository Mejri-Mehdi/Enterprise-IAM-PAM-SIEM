# Password Policy enforcing 16-char complexity for Tier-0 AD rotation (aligned with PSO_Privileged_16Chars)
length = 16

rule "charset" { charset = "abcdefghijklmnopqrstuvwxyz" min-chars = 2 }
rule "charset" { charset = "ABCDEFGHIJKLMNOPQRSTUVWXYZ" min-chars = 2 }
rule "charset" { charset = "0123456789"                 min-chars = 2 }
rule "charset" { charset = "!@#$%^&*"                   min-chars = 2 }
