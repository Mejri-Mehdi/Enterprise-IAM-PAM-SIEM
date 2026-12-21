<#
.SYNOPSIS
    Runs a PingCastle Active Directory healthcheck against dc01.banking.tn and
    prints prioritized security risk indicators and rule rationales from XML output.
#>

param(
    [string]$PingCastleDir = "C:\PingCastle",
    [string]$DomainController = "dc01.banking.tn",
    [string]$ReportXml = "C:\PingCastle\ad_hc_banking.tn.xml"
)

Push-Location $PingCastleDir
try {
    .\PingCastle.exe --healthcheck --server $DomainController

    [xml]$report = Get-Content $ReportXml
    $hc = $report.HealthcheckData

    Write-Host ("Global Score: {0} | Stale: {1} | Privileged: {2} | Trust: {3} | Anomalies: {4}" -f `
        $hc.GlobalScore, $hc.StaleObjectsScore, $hc.PrivilegiedScore, $hc.TrustScore, $hc.AnomalyScore)

    $hc.RiskRules.HealthcheckRiskRule |
        Where-Object { [int]$_.Points -gt 0 } |
        Sort-Object { [int]$_.Points } -Descending |
        Select-Object Points, Category, RiskId, Rationale |
        Format-Table -AutoSize
}
finally {
    Pop-Location
}
