<#
.SYNOPSIS
    Phase 3: Active Directory Security Hardening & Audit Configuration.
    Reduced PingCastle Global Risk Score from 55/100 to 20/100 (Privileged: 50 -> 0).
#>

$ddp  = "Default Domain Policy"
$ddcp = "Default Domain Controllers Policy"

# 1. Disable NTLMv1/LM; enforce NTLMv2 only (LmCompatibilityLevel = 5)
Set-GPRegistryValue -Name $ddp -Key "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" `
  -ValueName "LmCompatibilityLevel" -Type DWord -Value 5

# 2. Disable RC4 for Kerberos; enforce AES-128 & AES-256 (0x7ffffff8)
Set-GPRegistryValue -Name $ddp -Key "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters" `
  -ValueName "SupportedEncryptionTypes" -Type DWord -Value 2147483640

# 3. Disable legacy SMBv1 protocol
Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force

# 4. Domain Password & Lockout Policy (Min 12 chars, complexity, 5-attempt lockout)
Set-ADDefaultDomainPasswordPolicy -Identity "banking.tn" `
  -MinPasswordLength 12 `
  -ComplexityEnabled $true `
  -ReversibleEncryptionEnabled $false `
  -LockoutThreshold 5 `
  -LockoutDuration (New-TimeSpan -Minutes 15) `
  -LockoutObservationWindow (New-TimeSpan -Minutes 15) `
  -MaxPasswordAge (New-TimeSpan -Days 90)

# 5. Fine-Grained Password Policy (PSO) for OU=Privileged (Min 16 chars)
New-ADGroup -Name "GRP_Privileged_PSO" -GroupScope Global -GroupCategory Security `
  -Path "OU=Privileged,DC=banking,DC=tn" -ErrorAction SilentlyContinue
Add-ADGroupMember -Identity "GRP_Privileged_PSO" -Members "adm.bank" -ErrorAction SilentlyContinue

New-ADFineGrainedPasswordPolicy -Name "PSO_Privileged_16Chars" -Precedence 10 `
  -MinPasswordLength 16 -ComplexityEnabled $true -ReversibleEncryptionEnabled $false `
  -LockoutThreshold 5 -LockoutDuration (New-TimeSpan -Minutes 30) `
  -LockoutObservationWindow (New-TimeSpan -Minutes 15) `
  -MaxPasswordAge (New-TimeSpan -Days 60) `
  -ProtectedFromAccidentalDeletion $true -ErrorAction SilentlyContinue
Add-ADFineGrainedPasswordPolicySubject -Identity "PSO_Privileged_16Chars" -Subjects "GRP_Privileged_PSO" -ErrorAction SilentlyContinue

# 6. Hardened UNC Paths (Prevent SYSVOL/NETLOGON MITM / PetitPotam-style tampering)
Set-GPRegistryValue -Name $ddp -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths" `
  -ValueName "\\*\SYSVOL"   -Type String -Value "RequireMutualAuthentication=1,RequireIntegrity=1"
Set-GPRegistryValue -Name $ddp -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths" `
  -ValueName "\\*\NETLOGON" -Type String -Value "RequireMutualAuthentication=1,RequireIntegrity=1"

# 7. Privileged Account & Delegation Hygiene (PingCastle P-Delegated, P-ProtectedUsers, P-SchemaAdmin)
Get-ADUser -Filter 'AdminCount -eq 1 -and SamAccountName -ne "krbtgt"' | ForEach-Object {
    Set-ADUser $_ -AccountNotDelegated $true
    Add-ADGroupMember -Identity "Protected Users" -Members $_ -ErrorAction SilentlyContinue
}
Remove-ADGroupMember -Identity "Schema Admins" -Members "Administrator" -Confirm:$false -ErrorAction SilentlyContinue

# 8. Enable AES-128/256 on service accounts, SPNs & computers; block rogue domain joins
Get-ADObject -LDAPFilter "(servicePrincipalName=*)" | Set-ADObject -Replace @{"msDS-SupportedEncryptionTypes"=24}
Get-ADComputer -Filter * | Set-ADComputer -Replace @{"msDS-SupportedEncryptionTypes"=24}
Set-ADDomain -Identity "banking.tn" -Replace @{"ms-DS-MachineAccountQuota"=0}

# 9. Disable DC Print Spooler, Enable AD Recycle Bin, Declare AD Subnet
Stop-Service -Name Spooler -Force -ErrorAction SilentlyContinue
Set-Service -Name Spooler -StartupType Disabled
Enable-ADOptionalFeature -Identity "Recycle Bin Feature" -Scope ForestOrConfigurationSet -Target "banking.tn" -Confirm:$false -ErrorAction SilentlyContinue
New-ADReplicationSubnet -Name "192.168.147.0/24" -Site "Default-First-Site-Name" -ErrorAction SilentlyContinue

# 10. Force Advanced Audit Policy subcategories to override legacy Audit Policy
Set-GPRegistryValue -Name $ddcp -Key "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" `
  -ValueName "SCENoApplyLegacyAuditPolicy" -Type DWord -Value 1

auditpol /set /category:"Account Logon"      /success:enable /failure:enable
auditpol /set /category:"Account Management" /success:enable /failure:enable
auditpol /set /category:"DS Access"          /success:enable /failure:enable
auditpol /set /category:"Privilege Use"      /success:enable /failure:enable
auditpol /set /category:"Logon/Logoff"       /success:enable /failure:enable

gpupdate /force
