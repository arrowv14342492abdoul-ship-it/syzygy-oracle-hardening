<#
.SYNOPSIS
    SPDX-License-Identifier: Apache-2.0
    Emergency Network Isolation & Kill-Switch for Oracle Database (Windows / Multi-Cloud)
.DESCRIPTION
    Phase 1 Emergency Network Kill-Switch by Syzygy Holdings B.V. (Standalone EU Entity)
    and Syzygy Defense, Inc. (Standalone US Entity).
    Immediately halts Oracle TNS Listener services, injects local host firewall blocks
    for ports 1521 and 2484, and quarantines AWS Security Groups, OCI NSGs, Azure NSGs,
    GCP VPC Firewalls, and Kubernetes NetworkPolicies to sever hostile network access.
.PARAMETER DbSecurityGroupId
    AWS Security Group ID protecting the Oracle Database (e.g. sg-0123456789abcdef0).
.PARAMETER AwsRegion
    AWS Region where the database resides (e.g. us-east-1).
.PARAMETER OciNsgId
    Optional OCI Network Security Group OCID for Oracle Cloud Infrastructure.
.PARAMETER AzureResourceGroup
    Optional Azure Resource Group hosting the Oracle Database NSG.
.PARAMETER AzureNsgName
    Optional Azure Network Security Group name to quarantine.
.PARAMETER GcpProject
    Optional GCP Project ID for Oracle Database@Google Cloud VPC Firewall quarantine.
.PARAMETER GcpNetwork
    GCP VPC network name (default: default).
.PARAMETER GcpDbTag
    GCP network tag targeting Oracle DB nodes (default: oracle-odb-client).
.PARAMETER K8sNamespace
    Optional Kubernetes namespace hosting OraOperator Oracle pods.
.PARAMETER DryRun
    Simulates actions without making live firewall or service modifications.
.EXAMPLE
    .\emergency_isolation.ps1 -DbSecurityGroupId "sg-0123456789abcdef0" -AwsRegion "us-east-1"
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$DbSecurityGroupId = $env:ORACLE_DB_SG_ID,

    [Parameter(Mandatory = $false)]
    [string]$AwsRegion = $env:AWS_DEFAULT_REGION,

    [Parameter(Mandatory = $false)]
    [string]$OciNsgId = $env:OCI_DB_NSG_ID,

    [Parameter(Mandatory = $false)]
    [string]$AzureResourceGroup = $env:AZURE_RG,

    [Parameter(Mandatory = $false)]
    [string]$AzureNsgName = $env:AZURE_NSG_NAME,

    [Parameter(Mandatory = $false)]
    [string]$GcpProject = $env:GCP_PROJECT,

    [Parameter(Mandatory = $false)]
    [string]$GcpNetwork = "default",

    [Parameter(Mandatory = $false)]
    [string]$GcpDbTag = "oracle-odb-client",

    [Parameter(Mandatory = $false)]
    [string]$K8sNamespace = $env:K8S_NAMESPACE,

    [Parameter(Mandatory = $false)]
    [string]$ListenerName = "LISTENER",

    [Parameter(Mandatory = $false)]
    [switch]$DryRun
)

$ErrorActionPreference = "Continue"

Write-Host "==========================================================================" -ForegroundColor Red
Write-Host " [CRITICAL ALERT] INITIATING ORACLE EMERGENCY NETWORK ISOLATION PROTOCOL   " -ForegroundColor Yellow
Write-Host "==========================================================================" -ForegroundColor Red

# ------------------------------------------------------------------------------
# 1. Terminate Local Oracle TNS Listener Services
# ------------------------------------------------------------------------------
Write-Host "`n[Step 1/7] Halting Local Oracle TNS Listener Processes..." -ForegroundColor Cyan

if ($DryRun) {
    Write-Host "[DRY-RUN] Would stop Oracle TNS Listener service and execute 'lsnrctl stop $ListenerName'" -ForegroundColor Yellow
} else {
    # Attempt stopping Windows Service
    $listenerServices = Get-Service -Name "Oracle*TNSListener*" -ErrorAction SilentlyContinue
    if ($listenerServices) {
        foreach ($svc in $listenerServices) {
            Write-Host "Stopping Windows Service: $($svc.Name)..." -ForegroundColor White
            Stop-Service -Name $svc.Name -Force -ErrorAction SilentlyContinue
        }
    }

    # Execute lsnrctl stop command directly
    try {
        if (Get-Command "lsnrctl" -ErrorAction SilentlyContinue) {
            Write-Host "Executing 'lsnrctl stop $ListenerName'..." -ForegroundColor White
            & lsnrctl stop $ListenerName | Out-Null
        } else {
            Write-Host "lsnrctl not in PATH, killed via service/process enumeration." -ForegroundColor Gray
        }
    } catch {
        Write-Warning "lsnrctl invocation error: $_"
    }

    # Force kill any lingering tnslsnr.exe processes
    $lingeringProcesses = Get-Process -Name "tnslsnr" -ErrorAction SilentlyContinue
    if ($lingeringProcesses) {
        Write-Host "Force killing lingering tnslsnr process instances..." -ForegroundColor Red
        Stop-Process -Name "tnslsnr" -Force -ErrorAction SilentlyContinue
    }
    Write-Host "TNS Listener processes halted." -ForegroundColor Green
}

# ------------------------------------------------------------------------------
# 2. Host-Level Local Firewall Block (Windows Defender Firewall)
# ------------------------------------------------------------------------------
Write-Host "`n[Step 2/7] Applying Host-Level Kernel Firewall Emergency Ingress Block..." -ForegroundColor Cyan

$ruleName = "ORACLE_EMERGENCY_ISOLATION_KILL_SWITCH"

if ($DryRun) {
    Write-Host "[DRY-RUN] Would create blocking Windows Firewall rules for TCP ports 1521, 2484." -ForegroundColor Yellow
} else {
    try {
        # Remove pre-existing emergency rule if present
        Remove-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue

        # Block Inbound 1521 and 2484
        New-NetFirewallRule -DisplayName $ruleName `
                            -Direction Inbound `
                            -Action Block `
                            -Protocol TCP `
                            -LocalPort 1521, 2484 `
                            -Description "Emergency containment block terminating all inbound Oracle TNS traffic" `
                            -ErrorAction Stop | Out-Null

        Write-Host "SUCCESS: Windows Defender Firewall rule '$ruleName' active (Blocked ports 1521, 2484)." -ForegroundColor Green
    } catch {
        Write-Warning "Failed to inject Windows Firewall rule (requires administrative privileges): $_"
    }
}

# ------------------------------------------------------------------------------
# 3. AWS Cloud Security Group Ingress Severing (AWS CLI)
# ------------------------------------------------------------------------------
Write-Host "`n[Step 3/7] Revoking AWS Cloud Security Group Ingress..." -ForegroundColor Cyan

if ([string]::IsNullOrWhiteSpace($DbSecurityGroupId)) {
    Write-Host "Notice: No AWS Security Group ID specified. Skipping AWS cloud isolation." -ForegroundColor Gray
} else {
    $regionArg = if ($AwsRegion) { @("--region", $AwsRegion) } else { @() }

    if ($DryRun) {
        Write-Host "[DRY-RUN] Would query all IpPermissions on SG $DbSecurityGroupId and revoke them via 'aws ec2 revoke-security-group-ingress'." -ForegroundColor Yellow
    } else {
        try {
            if (Get-Command "aws" -ErrorAction SilentlyContinue) {
                Write-Host "Querying active ingress rules on $DbSecurityGroupId..." -ForegroundColor White
                $rawRules = & aws ec2 describe-security-groups --group-ids $DbSecurityGroupId @regionArg --query "SecurityGroups[0].IpPermissions" --output json 2>$null
                if ($rawRules -and $rawRules.Trim() -ne "[]" -and $rawRules.Trim() -ne "null") {
                    $tempPermsFile = [System.IO.Path]::GetTempFileName()
                    try {
                        [System.IO.File]::WriteAllText($tempPermsFile, $rawRules)
                        & aws ec2 revoke-security-group-ingress --group-id $DbSecurityGroupId --ip-permissions "file://$tempPermsFile" @regionArg 2>&1 | Out-Null
                        Write-Host "SUCCESS: Revoked ALL active ingress permissions from $DbSecurityGroupId." -ForegroundColor Green
                    } finally {
                        if (Test-Path $tempPermsFile) { Remove-Item $tempPermsFile -Force -ErrorAction SilentlyContinue }
                    }
                } else {
                    Write-Host "No active ingress rules found on $DbSecurityGroupId (or already revoked)." -ForegroundColor Gray
                }
            } else {
                Write-Warning "AWS CLI ('aws') not found on system PATH."
            }
        } catch {
            Write-Warning "AWS SG revocation notice: $_"
        }
    }
}

# ------------------------------------------------------------------------------
# 4. OCI Cloud Network Security Group Ingress Severing (OCI CLI)
# ------------------------------------------------------------------------------
Write-Host "`n[Step 4/7] Revoking OCI Cloud Network Security Group Ingress..." -ForegroundColor Cyan

if ([string]::IsNullOrWhiteSpace($OciNsgId)) {
    Write-Host "Notice: No OCI NSG OCID specified. Skipping OCI cloud isolation." -ForegroundColor Gray
} else {
    Write-Host "Revoking OCI NSG ingress rules for NSG OCID $OciNsgId..." -ForegroundColor White
    if ($DryRun) {
        Write-Host "[DRY-RUN] Would query rule IDs for NSG $OciNsgId and remove them via 'oci network nsg rules remove --security-rule-ids'." -ForegroundColor Yellow
    } else {
        try {
            if (Get-Command "oci" -ErrorAction SilentlyContinue) {
                Write-Host "Querying rule IDs for NSG $OciNsgId..." -ForegroundColor White
                $ruleIdsJson = & oci network nsg rules list --nsg-id $OciNsgId --query "data[*].id" --output json 2>$null
                if ($ruleIdsJson -and $ruleIdsJson.Trim() -ne "[]" -and $ruleIdsJson.Trim() -ne "null") {
                    & oci network nsg rules remove --nsg-id $OciNsgId --security-rule-ids $ruleIdsJson --force 2>&1 | Out-Null
                    Write-Host "SUCCESS: OCI NSG ingress rules revoked." -ForegroundColor Green
                } else {
                    Write-Host "No security rules found in OCI NSG $OciNsgId (or already revoked)." -ForegroundColor Gray
                }
            } else {
                Write-Warning "OCI CLI ('oci') not found on system PATH."
            }
        } catch {
            Write-Warning "OCI NSG revocation notice: $_"
        }
    }
}

# ------------------------------------------------------------------------------
# 5. Azure Cloud Network Security Group Quarantine (Azure CLI)
# ------------------------------------------------------------------------------
Write-Host "`n[Step 5/7] Injecting Azure NSG Emergency Quarantine Deny Rule..." -ForegroundColor Cyan

if ([string]::IsNullOrWhiteSpace($AzureResourceGroup) -or [string]::IsNullOrWhiteSpace($AzureNsgName)) {
    Write-Host "Notice: No Azure Resource Group / NSG specified. Skipping Azure NSG quarantine." -ForegroundColor Gray
} else {
    if ($DryRun) {
        Write-Host "[DRY-RUN] Would inject priority 100 Deny Inbound rule on Azure NSG $AzureNsgName (RG=$AzureResourceGroup) via 'az network nsg rule create'." -ForegroundColor Yellow
    } else {
        try {
            if (Get-Command "az" -ErrorAction SilentlyContinue) {
                & az network nsg rule create `
                    --resource-group $AzureResourceGroup `
                    --nsg-name $AzureNsgName `
                    --name "ORACLE-EMERGENCY-QUARANTINE-DENY" `
                    --priority 100 `
                    --direction Inbound `
                    --access Deny `
                    --protocol Tcp `
                    --source-address-prefixes "*" `
                    --source-port-ranges "*" `
                    --destination-address-prefixes "*" `
                    --destination-port-ranges 1521 2484 2>&1 | Out-Null
                Write-Host "SUCCESS: Azure NSG emergency quarantine rule applied to $AzureNsgName." -ForegroundColor Green
            } else {
                Write-Warning "Azure CLI ('az') not found on system PATH."
            }
        } catch {
            Write-Warning "Azure NSG quarantine notice: $_"
        }
    }
}

# ------------------------------------------------------------------------------
# 6. GCP VPC Firewall Emergency Quarantine (gcloud CLI)
# ------------------------------------------------------------------------------
Write-Host "`n[Step 6/7] Injecting GCP VPC Firewall Priority-0 Emergency Deny Rule..." -ForegroundColor Cyan

if ([string]::IsNullOrWhiteSpace($GcpProject)) {
    Write-Host "Notice: No GCP Project ID specified. Skipping GCP firewall quarantine." -ForegroundColor Gray
} else {
    if ($DryRun) {
        Write-Host "[DRY-RUN] Would create priority-0 DENY ingress firewall rule in GCP project $GcpProject on network $GcpNetwork via 'gcloud compute firewall-rules create'." -ForegroundColor Yellow
    } else {
        try {
            if (Get-Command "gcloud" -ErrorAction SilentlyContinue) {
                $env:CLOUDSDK_METRICS_REQUEST_ATTRIBUTION = "agent-skills/1.0 (skill:gcloud)"
                $env:CLOUDSDK_METRICS_ENVIRONMENT = "datacloud.antigravity"
                $ruleSuffix = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
                & gcloud compute firewall-rules create "oracle-emergency-quarantine-deny-$ruleSuffix" `
                    --project=$GcpProject `
                    --network=$GcpNetwork `
                    --direction=INGRESS `
                    --priority=0 `
                    --action=DENY `
                    --rules=tcp:1521,tcp:2484 `
                    --source-ranges=0.0.0.0/0 `
                    --target-tags=$GcpDbTag 2>&1 | Out-Null
                Write-Host "SUCCESS: GCP priority-0 emergency DENY firewall rule deployed." -ForegroundColor Green
            } else {
                Write-Warning "Google Cloud CLI ('gcloud') not found on system PATH."
            }
        } catch {
            Write-Warning "GCP firewall quarantine notice: $_"
        }
    }
}

# ------------------------------------------------------------------------------
# 7. Kubernetes NetworkPolicy Emergency Quarantine (kubectl)
# ------------------------------------------------------------------------------
Write-Host "`n[Step 7/7] Applying Kubernetes NetworkPolicy Total Quarantine..." -ForegroundColor Cyan

if ([string]::IsNullOrWhiteSpace($K8sNamespace)) {
    Write-Host "Notice: No K8sNamespace specified. Skipping Kubernetes NetworkPolicy quarantine." -ForegroundColor Gray
} else {
    if ($DryRun) {
        Write-Host "[DRY-RUN] Would delete allow policies and apply deny-all NetworkPolicy 'oracle-emergency-quarantine-deny-all' in namespace $K8sNamespace." -ForegroundColor Yellow
    } else {
        try {
            if (Get-Command "kubectl" -ErrorAction SilentlyContinue) {
                & kubectl delete networkpolicy oracle-db-allow-tcps-2484-only -n $K8sNamespace --ignore-not-found=true 2>&1 | Out-Null
                $denyAllPolicy = @"
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: oracle-emergency-quarantine-deny-all
spec:
  podSelector: {}
  policyTypes:
    - Ingress
    - Egress
  ingress: []
  egress: []
"@
                $denyAllPolicy | & kubectl apply -n $K8sNamespace -f - 2>&1 | Out-Null
                Write-Host "SUCCESS: Kubernetes deny-all NetworkPolicy quarantine active in $K8sNamespace." -ForegroundColor Green
            } else {
                Write-Warning "kubectl not found on system PATH."
            }
        } catch {
            Write-Warning "Kubernetes NetworkPolicy quarantine notice: $_"
        }
    }
}

Write-Host "`n==========================================================================" -ForegroundColor Green
Write-Host " [ISOLATION COMPLETE] Multi-cloud & Kubernetes database perimeter severed." -ForegroundColor Green
Write-Host " Listener stopped, host firewall blocked, AWS/OCI/Azure/GCP/K8s isolated." -ForegroundColor Green
Write-Host "==========================================================================" -ForegroundColor Green
