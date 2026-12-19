<#
.SYNOPSIS
    Phase 1 & Phase 5 (O3): Banking Active Directory Foundation, Segmented OUs,
    RBAC Security Groups, Least-Privilege Service Account Delegation & LDAPS Certificate.
.NOTES
    Sanitized reference script for domain banking.tn (DC=banking,DC=tn).
    Replace <STRONG_PASSWORD> placeholders before execution.
#>

# --- 1. Segmented Organizational Units (Employees vs. Privileged vs. ServiceAccounts) ---
New-ADOrganizationalUnit -Name "Employees"       -Path "DC=banking,DC=tn" -ProtectedFromAccidentalDeletion $true -ErrorAction SilentlyContinue
New-ADOrganizationalUnit -Name "Privileged"      -Path "DC=banking,DC=tn" -ProtectedFromAccidentalDeletion $true -ErrorAction SilentlyContinue
New-ADOrganizationalUnit -Name "ServiceAccounts" -Path "DC=banking,DC=tn" -ProtectedFromAccidentalDeletion $true -ErrorAction SilentlyContinue
New-ADOrganizationalUnit -Name "Servers"         -Path "DC=banking,DC=tn" -ProtectedFromAccidentalDeletion $true -ErrorAction SilentlyContinue

# --- 2. Department & PAM RBAC Security Groups ---
$deptGroups = @{
    "GRP_IT"               = "OU=IT,DC=banking,DC=tn"
    "GRP_Finance"          = "OU=Finance,DC=banking,DC=tn"
    "GRP_HR"               = "OU=HR,DC=banking,DC=tn"
    "GRP_Administration"   = "OU=Administration,DC=banking,DC=tn"
    "GRP_CustomerServices" = "OU=Customer Services,DC=banking,DC=tn"
}
foreach ($g in $deptGroups.GetEnumerator()) {
    New-ADGroup -Name $g.Key -GroupScope Global -GroupCategory Security -Path $g.Value -ErrorAction SilentlyContinue
}

foreach ($pamGrp in @("PAM-Admins", "PAM-Operators", "PAM-Auditors")) {
    New-ADGroup -Name $pamGrp -GroupScope Global -GroupCategory Security -Path "OU=Privileged,DC=banking,DC=tn" -ErrorAction SilentlyContinue
}

# --- 3. Service Accounts (Non-Admin Least-Privilege Identities) ---
$igaPw   = ConvertTo-SecureString "<IGA_SERVICE_PASSWORD>" -AsPlainText -Force
$vaultPw = ConvertTo-SecureString "<VAULT_SERVICE_PASSWORD>" -AsPlainText -Force

New-ADUser -Name "midpoint-svc" -SamAccountName "midpoint-svc" `
  -UserPrincipalName "midpoint-svc@banking.tn" -Description "IGA Service Account for MidPoint" `
  -Path "OU=ServiceAccounts,DC=banking,DC=tn" -AccountPassword $igaPw `
  -PasswordNeverExpires $true -CannotChangePassword $true -Enabled $true -ErrorAction SilentlyContinue

foreach ($svc in @("svc-vault", "svc-backup")) {
    New-ADUser -Name $svc -SamAccountName $svc -UserPrincipalName "$svc@banking.tn" `
      -Path "OU=ServiceAccounts,DC=banking,DC=tn" -AccountPassword $vaultPw `
      -PasswordNeverExpires $true -Enabled $true -ErrorAction SilentlyContinue
    Set-ADUser -Identity $svc -Replace @{"msDS-SupportedEncryptionTypes"=24}
}

# --- 4. Tier-0 Managed Accounts (Controlled & Rotated by Vault AD Engine) ---
$t0Pw = ConvertTo-SecureString "<INITIAL_T0_PASSWORD>" -AsPlainText -Force
foreach ($t0 in @("adm-t0-01", "adm-t0-02")) {
    New-ADUser -Name $t0 -SamAccountName $t0 -UserPrincipalName "$t0@banking.tn" `
      -Path "OU=Privileged,DC=banking,DC=tn" -AccountPassword $t0Pw -Enabled $true -ErrorAction SilentlyContinue
}

# --- 5. Least-Privilege Delegation (dsacls) ---
$nb = (Get-ADDomain).NetBIOSName

# MidPoint IGA: manage user objects ONLY inside OU=Employees + group 'member' in department OUs
dsacls "OU=Employees,DC=banking,DC=tn" /I:T /G "${nb}\midpoint-svc:CCDC;user"
dsacls "OU=Employees,DC=banking,DC=tn" /I:S /G "${nb}\midpoint-svc:GA;;user"
foreach ($ou in @("IT", "Finance", "HR", "Customer Services", "Administration")) {
    dsacls "OU=$ou,DC=banking,DC=tn" /I:S /G "${nb}\midpoint-svc:WP;member;group"
}

# HashiCorp Vault PAM: Reset Password & Write pwdLastSet ONLY on OU=Privileged & OU=ServiceAccounts
foreach ($targetOU in @("OU=Privileged,DC=banking,DC=tn", "OU=ServiceAccounts,DC=banking,DC=tn")) {
    dsacls $targetOU /I:S /G "${nb}\svc-vault:CA;Reset Password;user"
    dsacls $targetOU /I:S /G "${nb}\svc-vault:RPWP;pwdLastSet;user"
}

# --- 6. Issue & Export LDAPS Server Authentication Certificate (Port 636) ---
$cert = New-SelfSignedCertificate `
  -DnsName "dc01.banking.tn", "dc01" `
  -CertStoreLocation "Cert:\LocalMachine\My" `
  -KeyExportPolicy Exportable `
  -KeySpec KeyExchange `
  -NotAfter (Get-Date).AddYears(5) `
  -TextExtension @("2.5.29.37={text}1.3.6.1.5.5.7.3.1")
Export-Certificate -Cert $cert -FilePath "C:\dc01-ldaps.cer"
