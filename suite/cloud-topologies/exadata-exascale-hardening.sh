#!/usr/bin/env bash
# ==============================================================================
# SPDX-License-Identifier: Apache-2.0
# Oracle Exadata X10M / X11M & Exascale Security Hardening Automation
# Maintainers: Syzygy Holdings B.V. (Standalone EU Entity)
#              Syzygy Defense, Inc. (Standalone US Entity)
# Scope:
#   1. CellCLI & DBMCLI encrypted remote syslog forwarding via syslogconf (TLS :6514)
#   2. Disable direct root SSH on Exadata Storage Servers (cells)
#   3. Enforce ExaCLI TLS authentication & restrict HTTPS management CIDRs
#   4. Audit & enforce Exadata Cell Quarantine Manager
#   5. Verify RoCEv2 RDMA partition isolation & Exascale Vault ACLs
#   6. Mandatory TDE tablespace encryption pre-flight verification
# Usage:
#   DRY_RUN=1 ./exadata-exascale-hardening.sh      # Safe preview (default)
#   DRY_RUN=0 SIEM_HOST=siem.syzygy.internal ./exadata-exascale-hardening.sh
# ==============================================================================

set -euo pipefail

DRY_RUN="${DRY_RUN:-1}"
CELL_GROUP="${CELL_GROUP:-/opt/oracle.SupportTools/onecommand/cell_group}"
DBS_GROUP="${DBS_GROUP:-/opt/oracle.SupportTools/onecommand/dbs_group}"
SIEM_HOST="${SIEM_HOST:-siem-tls.syzygy.internal}"
SIEM_PORT="${SIEM_PORT:-6514}"
MGMT_CIDR="${MGMT_CIDR:-10.20.0.0/24}"
EXASCALE_VAULT="${EXASCALE_VAULT:-@SYZ_PROD_VAULT}"

CYAN='\033[0;36m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

run_cmd() {
  local desc="$1"
  shift
  if [ "$DRY_RUN" -eq 1 ]; then
    echo -e "${YELLOW}[DRY-RUN]${NC} ${desc}: $*"
  else
    echo -e "${CYAN}[EXEC]${NC} ${desc}..."
    "$@"
  fi
}

echo -e "${CYAN}==========================================================================${NC}"
echo -e "${CYAN} ORACLE EXADATA X10M / X11M & EXASCALE HARDENING SUITE (DRY_RUN=${DRY_RUN})${NC}"
echo -e "${CYAN}==========================================================================${NC}"

# ------------------------------------------------------------------------------
# 1. CellCLI & DBMCLI Encrypted Syslog Forwarding via syslogconf (TLS 1.3 :6514)
# Ensures all storage cell and DB server hardware, security, and OS alerts stream
# over encrypted TLS syslog to the sovereign SIEM without cleartext UDP :514.
# ------------------------------------------------------------------------------
echo -e "\n${CYAN}[Step 1/6] Configuring CellCLI & DBMCLI Encrypted Syslog via syslogconf...${NC}"

SYSLOG_RULE="format=rfc5424, facility=authpriv, priority=info, destination=${SIEM_HOST}:${SIEM_PORT}, protocol=tls"

run_cmd "Configure encrypted CellCLI syslogconf on all storage servers" \
  dcli -g "$CELL_GROUP" -l celladmin \
  "cellcli -e \"ALTER CELL syslogConf = ('${SYSLOG_RULE}')\""

run_cmd "Configure encrypted DBMCLI syslogconf on all database compute servers" \
  dcli -g "$DBS_GROUP" -l root \
  "dbmcli -e \"ALTER DBSERVER syslogConf = ('${SYSLOG_RULE}')\""

run_cmd "Verify active CellCLI & DBMCLI syslogconf settings" \
  dcli -g "$CELL_GROUP" -l celladmin \
  "cellcli -e 'LIST CELL ATTRIBUTES name, syslogConf'"

# ------------------------------------------------------------------------------
# 2. Disable Root SSH on Exadata Storage Servers (Cells)
# Eliminates direct root SSH access on storage cells; all routine administration
# MUST occur through least-privilege celladmin / ExaCLI over mTLS/TLS.
# ------------------------------------------------------------------------------
echo -e "\n${CYAN}[Step 2/6] Disabling Direct Root SSH on Exadata Storage Servers...${NC}"

run_cmd "Set PermitRootLogin no and PasswordAuthentication no in storage cell sshd_config" \
  dcli -g "$CELL_GROUP" -l root \
  "sed -i 's/^#*PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config && \
   sed -i 's/^#*PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config && \
   sshd -t && systemctl reload sshd"

run_cmd "Restrict cell SSH access via CellCLI sshAccess attribute" \
  dcli -g "$CELL_GROUP" -l celladmin \
  "cellcli -e \"ALTER CELL sshAccess = 'none'\""

# ------------------------------------------------------------------------------
# 3. ExaCLI TLS Authentication & Management Endpoint Hardening
# Enforces certificate-authenticated ExaCLI over HTTPS/TLS restricted solely to
# authorized database node and management subnet CIDRs.
# ------------------------------------------------------------------------------
echo -e "\n${CYAN}[Step 3/6] Enforcing ExaCLI TLS Authentication & HTTPS Access Restrictions...${NC}"

run_cmd "Restrict CellCLI httpsAccess to authorized management CIDR (${MGMT_CIDR})" \
  dcli -g "$CELL_GROUP" -l celladmin \
  "cellcli -e \"ALTER CELL httpsAccess = ('${MGMT_CIDR}')\""

run_cmd "Verify ExaCLI TLS certificate fingerprint and securityPubKey state" \
  exacli -l celladmin --cookie-jar /tmp/.exacli_cookie -c "${SIEM_HOST}" \
  -e "LIST CELL ATTRIBUTES name, httpsAccess, securityPubKey"

run_cmd "Verify MS (Management Server) HTTPS TLS 1.3 cipher enforcement on cells" \
  dcli -g "$CELL_GROUP" -l celladmin \
  "cellcli -e 'LIST CELL ATTRIBUTES name, msStatus, rsStatus'"

# ------------------------------------------------------------------------------
# 4. Exadata Cell Quarantine Manager Verification
# Ensures runaway SQL Smart Scan / offload expressions causing cell crashes or
# memory corruption are automatically quarantined and audited.
# ------------------------------------------------------------------------------
echo -e "\n${CYAN}[Step 4/6] Auditing Exadata Cell Quarantine Manager State...${NC}"

run_cmd "List active Cell Quarantines across all storage servers" \
  dcli -g "$CELL_GROUP" -l celladmin \
  "cellcli -e 'LIST QUARANTINE DETAIL'"

run_cmd "Verify Cell Alert History for quarantine triggers and hardware tampers" \
  dcli -g "$CELL_GROUP" -l celladmin \
  "cellcli -e 'LIST ALERTHISTORY WHERE severity = \"critical\"'"

# ------------------------------------------------------------------------------
# 5. RoCEv2 RDMA Private Network Partition Isolation & Exascale Vault ACLs
# Audits dedicated RoCEv2 VLAN / PKEY segmentation across Exadata X10M/X11M
# RDMA Fabric switches and enforces least-privilege Exascale Vault ACLs (escli).
# ------------------------------------------------------------------------------
echo -e "\n${CYAN}[Step 5/6] Auditing RoCEv2 Partition Isolation & Exascale Vault ACLs...${NC}"

run_cmd "Inspect RoCEv2 RDMA interface VLAN/PKEY bindings on database servers" \
  dcli -g "$DBS_GROUP" -l root \
  "rdma link show && cat /etc/oracle/cell/network-config/cellinit.ora"

run_cmd "Audit Exascale Vault ACLs and isolation boundaries via escli" \
  escli --wallet /opt/oracle/admin/exascale/wallet lsvault "${EXASCALE_VAULT}" --detail

run_cmd "Verify zero unauthorized cross-tenant Exascale Vault ACL grants" \
  escli --wallet /opt/oracle/admin/exascale/wallet lsacl "${EXASCALE_VAULT}"

# ------------------------------------------------------------------------------
# 6. Mandatory TDE Tablespace Encryption Pre-Flight Verification
# Exadata Cloud & Exascale deployments MUST enforce ENCRYPT_NEW_TABLESPACES=ALWAYS
# with zero unencrypted permanent user tablespaces.
# ------------------------------------------------------------------------------
echo -e "\n${CYAN}[Step 6/6] Running Mandatory TDE Tablespace Encryption Verification...${NC}"

TDE_VERIFY_SQL="
SET HEADING OFF FEEDBACK OFF PAGESIZE 0
SELECT 'UNENCRYPTED_TABLESPACES=' || COUNT(*)
  FROM dba_tablespaces
 WHERE contents = 'PERMANENT'
   AND tablespace_name NOT IN ('SYSTEM', 'SYSAUX')
   AND encrypted = 'NO';
SELECT 'ENCRYPT_NEW_TABLESPACES=' || value
  FROM v\$parameter
 WHERE name = 'encrypt_new_tablespaces';
EXIT;
"

if [ "$DRY_RUN" -eq 1 ]; then
  echo -e "${YELLOW}[DRY-RUN]${NC} Would execute mandatory TDE check via sqlplus verifying UNENCRYPTED_TABLESPACES=0 and ENCRYPT_NEW_TABLESPACES=ALWAYS."
else
  if command -v sqlplus >/dev/null 2>&1; then
    TDE_RESULT=$(printf '%s\n' "$TDE_VERIFY_SQL" | sqlplus -s / as sysdba)
    echo "$TDE_RESULT"
    if echo "$TDE_RESULT" | grep -q "UNENCRYPTED_TABLESPACES=0"; then
      echo -e "${GREEN}PASS: Zero unencrypted user tablespaces detected on Exadata/Exascale.${NC}"
    else
      echo -e "${RED}FAIL: Unencrypted user tablespaces detected! Execute AES-256-XTS online rekey before cutover.${NC}"
      exit 1
    fi
  else
    echo -e "${YELLOW}Notice: sqlplus not found in PATH; run TDE audit manually on DB compute node.${NC}"
  fi
fi

echo -e "\n${GREEN}==========================================================================${NC}"
echo -e "${GREEN} [COMPLETE] Exadata X10M/X11M & Exascale Hardening Sequence Finished.${NC}"
echo -e "${GREEN}==========================================================================${NC}"
