# Export Entra ID pour « rempart entra » : lecture seule, aucun secret exporté.
# Prérequis : Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
# À lancer sur un poste connecté, avec un rôle « Lecteur général » (Global Reader).
[CmdletBinding()]
param([string]$Out = "entra-export.json")
$ErrorActionPreference = 'Stop'

Connect-MgGraph -NoWelcome -Scopes 'User.Read.All','RoleManagement.Read.Directory','GroupMember.Read.All','AuditLog.Read.All'

function Get-All([string]$uri) {
    $items = @()
    while ($uri) {
        $page = Invoke-MgGraphRequest -Method GET -Uri $uri -OutputType PSObject
        $items += @($page.value)
        $uri = $page.'@odata.nextLink'
    }
    return $items
}

$base = 'https://graph.microsoft.com/v1.0'
$warnings = @()

$users = @(Get-All "$base/users?`$select=id,userPrincipalName,accountEnabled,onPremisesSyncEnabled,onPremisesSecurityIdentifier&`$top=999" |
    Select-Object id, userPrincipalName, accountEnabled, onPremisesSyncEnabled, onPremisesSecurityIdentifier)

$names = @{}
Get-All "$base/roleManagement/directory/roleDefinitions?`$select=id,templateId,displayName" | ForEach-Object { $names[$_.id] = $_ }

$assignments = @(Get-All "$base/roleManagement/directory/roleAssignments?`$expand=principal" |
    ForEach-Object { [pscustomobject]@{ a = $_; eligible = $false } })
try {
    $assignments += @(Get-All "$base/roleManagement/directory/roleEligibilityScheduleInstances?`$expand=principal" |
        ForEach-Object { [pscustomobject]@{ a = $_; eligible = $true } })
} catch {
    $warnings += "Rôles éligibles (PIM) non lus : $($_.Exception.Message)"
}

$roles = @()
foreach ($entry in $assignments) {
    $definition = $names[$entry.a.roleDefinitionId]
    if (-not $definition) { continue }
    $members = @($entry.a.principalId)
    if ($entry.a.principal.'@odata.type' -eq '#microsoft.graph.group') {
        $members = @(Get-All "$base/groups/$($entry.a.principalId)/transitiveMembers?`$select=id" | ForEach-Object { $_.id })
    }
    foreach ($member in $members) {
        $roles += [pscustomobject]@{ roleTemplateId = $definition.templateId; roleName = $definition.displayName; principalId = $member; eligible = $entry.eligible }
    }
}

$mfa = $null
try {
    $mfa = @(Get-All "$base/reports/authenticationMethods/userRegistrationDetails?`$select=id,isMfaRegistered" |
        Select-Object id, isMfaRegistered)
} catch {
    $warnings += "Inscription MFA non lue (licence Entra ID P1 requise) : $($_.Exception.Message)"
}

[ordered]@{
    schema     = 'rempart-entra/1'
    tenantId   = (Get-MgContext).TenantId
    exportedAt = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    users      = $users
    roles      = $roles
    mfa        = $mfa
    warnings   = $warnings
} | ConvertTo-Json -Depth 5 | Set-Content -Path $Out -Encoding UTF8

Write-Host "Export : $Out ($($users.Count) comptes, $($roles.Count) attributions de rôle)"
$warnings | ForEach-Object { Write-Warning $_ }
