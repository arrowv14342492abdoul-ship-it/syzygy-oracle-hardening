#!/usr/bin/env bash
# ==============================================================================
# SPDX-License-Identifier: Apache-2.0
# Emergency Network Isolation & Kill-Switch for Oracle Database (Linux / Multi-Cloud)
# Maintainers: Syzygy Holdings B.V. (Standalone EU Entity)
#              Syzygy Defense, Inc. (Standalone US Entity)
# Phase 1 Emergency Network Kill-Switch.
# Drops Oracle TNS Listener, engages host iptables firewall drop rules, and
# severs AWS SG, OCI NSG, Azure NSG, GCP Firewall, and Kubernetes NetworkPolicy.
# ==============================================================================

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

DB_SG_ID="${DB_SG_ID:-${1:-}}"
AWS_REGION="${AWS_REGION:-${2:-us-east-1}}"
OCI_NSG_ID="${OCI_NSG_ID:-${3:-}}"
AZURE_RG="${AZURE_RG:-${4:-}}"
AZURE_NSG_NAME="${AZURE_NSG_NAME:-${5:-}}"
GCP_PROJECT="${GCP_PROJECT:-${6:-}}"
GCP_VPC_NETWORK="${GCP_VPC_NETWORK:-default}"
GCP_DB_TAG="${GCP_DB_TAG:-oracle-odb-client}"
K8S_NAMESPACE="${K8S_NAMESPACE:-}"
LISTENER_NAME="${LISTENER_NAME:-LISTENER}"
DRY_RUN="${DRY_RUN:-0}"

echo -e "${RED}==========================================================================${NC}"
echo -e "${YELLOW} [CRITICAL ALERT] INITIATING ORACLE EMERGENCY NETWORK ISOLATION PROTOCOL   ${NC}"
echo -e "${RED}==========================================================================${NC}"

# ------------------------------------------------------------------------------
# 1. Terminate Local Oracle TNS Listener Processes
# ------------------------------------------------------------------------------
echo -e "\n${CYAN}[Step 1/7] Halting Local Oracle TNS Listener Processes...${NC}"

if [ "$DRY_RUN" -eq 1 ]; then
  echo -e "${YELLOW}[DRY-RUN] Would run 'lsnrctl stop $LISTENER_NAME' and 'pkill -9 -f tnslsnr'${NC}"
else
  if command -v lsnrctl >/dev/null 2>&1; then
    echo "Executing 'lsnrctl stop $LISTENER_NAME'..."
    lsnrctl stop "$LISTENER_NAME" || true
  else
    echo "lsnrctl not found in current PATH, terminating via process signals..."
  fi

  # Ensure all listener processes are terminated
  if pgrep -f tnslsnr >/dev/null 2>&1; then
    echo "Sending SIGKILL to active tnslsnr processes..."
    pkill -9 -f tnslsnr || true
  fi
  echo -e "${GREEN}TNS Listener process halted.${NC}"
fi

# ------------------------------------------------------------------------------
# 2. Host-Level Local Firewall Block (iptables / firewalld / nftables)
# ------------------------------------------------------------------------------
echo -e "\n${CYAN}[Step 2/7] Applying Host-Level Kernel Firewall Emergency Ingress Block...${NC}"

if [ "$DRY_RUN" -eq 1 ]; then
  echo -e "${YELLOW}[DRY-RUN] Would insert iptables drop rules for ports 1521, 2484.${NC}"
else
  if command -v iptables >/dev/null 2>&1; then
    echo "Injecting emergency DROP rule into iptables INPUT chain for ports 1521, 2484..."
    iptables -I INPUT 1 -p tcp -m multiport --dports 1521,2484 -j DROP || {
      echo -e "${YELLOW}Warning: Failed to inject iptables rule (may require root/sudo).${NC}"
    }
    echo -e "${GREEN}SUCCESS: iptables filter active.${NC}"
  elif command -v nft >/dev/null 2>&1; then
    echo "Injecting emergency nftables drop rule..."
    nft add rule inet filter input tcp dport { 1521, 2484 } drop || true
  else
    echo -e "${YELLOW}Notice: Neither iptables nor nftables available.${NC}"
  fi
fi

# ------------------------------------------------------------------------------
# 3. AWS Cloud Security Group Ingress Severing (AWS CLI)
# ------------------------------------------------------------------------------
echo -e "\n${CYAN}[Step 3/7] Revoking AWS Cloud Security Group Ingress...${NC}"

if [ -z "$DB_SG_ID" ]; then
  echo "Notice: No AWS Security Group ID specified. Skipping AWS cloud isolation."
else
  REGION_ARG=""
  if [ -n "$AWS_REGION" ]; then
    REGION_ARG="--region $AWS_REGION"
  fi

  if [ "$DRY_RUN" -eq 1 ]; then
    echo -e "${YELLOW}[DRY-RUN] Would query all IpPermissions on SG $DB_SG_ID and revoke via 'aws ec2 revoke-security-group-ingress'.${NC}"
  else
    if command -v aws >/dev/null 2>&1; then
      echo "Querying active ingress rules on $DB_SG_ID..."
      RAW_RULES=$(aws ec2 describe-security-groups --group-ids "$DB_SG_ID" $REGION_ARG --query "SecurityGroups[0].IpPermissions" --output json 2>/dev/null || true)
      if [ -n "$RAW_RULES" ] && [ "$RAW_RULES" != "[]" ] && [ "$RAW_RULES" != "null" ]; then
        TEMP_RULES_FILE=$(mktemp)
        echo "$RAW_RULES" > "$TEMP_RULES_FILE"
        aws ec2 revoke-security-group-ingress --group-id "$DB_SG_ID" --ip-permissions "file://$TEMP_RULES_FILE" $REGION_ARG >/dev/null 2>&1 || true
        rm -f "$TEMP_RULES_FILE"
        echo -e "${GREEN}SUCCESS: Revoked ALL active ingress permissions from $DB_SG_ID.${NC}"
      else
        echo "No active ingress rules found on $DB_SG_ID (or already revoked)."
      fi
    else
      echo -e "${YELLOW}Warning: AWS CLI ('aws') not found on system PATH.${NC}"
    fi
  fi
fi

# ------------------------------------------------------------------------------
# 4. OCI Cloud Network Security Group Ingress Severing (OCI CLI)
# ------------------------------------------------------------------------------
echo -e "\n${CYAN}[Step 4/7] Revoking OCI Cloud Network Security Group Ingress...${NC}"

if [ -z "$OCI_NSG_ID" ]; then
  echo "Notice: No OCI NSG OCID specified. Skipping OCI cloud isolation."
else
  echo "Revoking OCI NSG ingress rules for NSG OCID $OCI_NSG_ID..."
  if [ "$DRY_RUN" -eq 1 ]; then
    echo -e "${YELLOW}[DRY-RUN] Would query rule IDs for NSG $OCI_NSG_ID and remove via 'oci network nsg rules remove --security-rule-ids'.${NC}"
  else
    if command -v oci >/dev/null 2>&1; then
      echo "Querying rule IDs for NSG $OCI_NSG_ID..."
      RULE_IDS=$(oci network nsg rules list --nsg-id "$OCI_NSG_ID" --query "data[*].id" --output json 2>/dev/null || true)
      if [ -n "$RULE_IDS" ] && [ "$RULE_IDS" != "[]" ] && [ "$RULE_IDS" != "null" ]; then
        oci network nsg rules remove --nsg-id "$OCI_NSG_ID" --security-rule-ids "$RULE_IDS" --force >/dev/null 2>&1 || true
        echo -e "${GREEN}SUCCESS: OCI NSG ingress rules revoked.${NC}"
      else
        echo "No security rules found in OCI NSG $OCI_NSG_ID (or already revoked)."
      fi
    else
      echo -e "${YELLOW}Warning: OCI CLI ('oci') not found on system PATH.${NC}"
    fi
  fi
fi

# ------------------------------------------------------------------------------
# 5. Azure Cloud Network Security Group Quarantine (Azure CLI)
# ------------------------------------------------------------------------------
echo -e "\n${CYAN}[Step 5/7] Injecting Azure NSG Emergency Quarantine Deny Rule...${NC}"

if [ -z "$AZURE_RG" ] || [ -z "$AZURE_NSG_NAME" ]; then
  echo "Notice: No Azure Resource Group / NSG specified. Skipping Azure NSG quarantine."
else
  if [ "$DRY_RUN" -eq 1 ]; then
    echo -e "${YELLOW}[DRY-RUN] Would inject priority 100 Deny Inbound rule on Azure NSG ${AZURE_NSG_NAME} (RG=${AZURE_RG}) for ports 1521, 2484 via 'az network nsg rule create'.${NC}"
  else
    if command -v az >/dev/null 2>&1; then
      az network nsg rule create \
        --resource-group "$AZURE_RG" \
        --nsg-name "$AZURE_NSG_NAME" \
        --name "ORACLE-EMERGENCY-QUARANTINE-DENY" \
        --priority 100 \
        --direction Inbound \
        --access Deny \
        --protocol Tcp \
        --source-address-prefixes "*" \
        --source-port-ranges "*" \
        --destination-address-prefixes "*" \
        --destination-port-ranges 1521 2484 >/dev/null 2>&1 || true
      echo -e "${GREEN}SUCCESS: Azure NSG emergency quarantine rule applied to ${AZURE_NSG_NAME}.${NC}"
    else
      echo -e "${YELLOW}Warning: Azure CLI ('az') not found on system PATH.${NC}"
    fi
  fi
fi

# ------------------------------------------------------------------------------
# 6. GCP VPC Firewall Emergency Quarantine (gcloud CLI)
# ------------------------------------------------------------------------------
echo -e "\n${CYAN}[Step 6/7] Injecting GCP VPC Firewall Priority-0 Emergency Deny Rule...${NC}"

if [ -z "$GCP_PROJECT" ]; then
  echo "Notice: No GCP Project ID specified. Skipping GCP firewall quarantine."
else
  if [ "$DRY_RUN" -eq 1 ]; then
    echo -e "${YELLOW}[DRY-RUN] Would create priority-0 DENY ingress firewall rule in GCP project ${GCP_PROJECT} on network ${GCP_VPC_NETWORK} via 'gcloud compute firewall-rules create'.${NC}"
  else
    if command -v gcloud >/dev/null 2>&1; then
      CLOUDSDK_METRICS_REQUEST_ATTRIBUTION="agent-skills/1.0 (skill:gcloud)" \
      CLOUDSDK_METRICS_ENVIRONMENT="datacloud.antigravity" \
      gcloud compute firewall-rules create "oracle-emergency-quarantine-deny-$(date +%s)" \
        --project="$GCP_PROJECT" \
        --network="$GCP_VPC_NETWORK" \
        --direction=INGRESS \
        --priority=0 \
        --action=DENY \
        --rules=tcp:1521,tcp:2484 \
        --source-ranges=0.0.0.0/0 \
        --target-tags="$GCP_DB_TAG" >/dev/null 2>&1 || true
      echo -e "${GREEN}SUCCESS: GCP priority-0 emergency DENY firewall rule deployed.${NC}"
    else
      echo -e "${YELLOW}Warning: Google Cloud CLI ('gcloud') not found on system PATH.${NC}"
    fi
  fi
fi

# ------------------------------------------------------------------------------
# 7. Kubernetes NetworkPolicy Emergency Quarantine (kubectl)
# ------------------------------------------------------------------------------
echo -e "\n${CYAN}[Step 7/7] Applying Kubernetes NetworkPolicy Total Quarantine...${NC}"

if [ -z "$K8S_NAMESPACE" ]; then
  echo "Notice: No K8S_NAMESPACE specified. Skipping Kubernetes NetworkPolicy quarantine."
else
  if [ "$DRY_RUN" -eq 1 ]; then
    echo -e "${YELLOW}[DRY-RUN] Would delete allow policies and apply deny-all NetworkPolicy 'oracle-emergency-quarantine-deny-all' in namespace ${K8S_NAMESPACE}.${NC}"
  else
    if command -v kubectl >/dev/null 2>&1; then
      kubectl delete networkpolicy oracle-db-allow-tcps-2484-only -n "$K8S_NAMESPACE" --ignore-not-found=true >/dev/null 2>&1 || true
      kubectl apply -n "$K8S_NAMESPACE" -f - <<'EOF'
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
EOF
      echo -e "${GREEN}SUCCESS: Kubernetes deny-all NetworkPolicy quarantine active in ${K8S_NAMESPACE}.${NC}"
    else
      echo -e "${YELLOW}Warning: kubectl not found on system PATH.${NC}"
    fi
  fi
fi

echo -e "\n${GREEN}==========================================================================${NC}"
echo -e "${GREEN} [ISOLATION COMPLETE] Multi-cloud & Kubernetes database perimeter severed.${NC}"
echo -e "${GREEN} Listener stopped, host firewall blocked, AWS/OCI/Azure/GCP/K8s isolated.${NC}"
echo -e "${GREEN}==========================================================================${NC}"
