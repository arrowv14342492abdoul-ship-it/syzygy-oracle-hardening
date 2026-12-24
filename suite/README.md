<!-- SPDX-License-Identifier: Apache-2.0 -->
# Universal Oracle Database Hardening, PQC TLS 1.3, PAC Defense & Emergency Response Suite

**License:** Apache-2.0 (100% Free, Open-Source, Zero Secrets, Zero Destructive DDL)
**Maintainers:**
- **Syzygy Holdings B.V.** (Standalone EU Entity)
- **Syzygy Defense, Inc.** (Standalone US Entity)

Production-grade, DBA-safe, idempotent security baseline and incident response automation spanning **7 Oracle Database major releases (`11g R2` through `26ai`)** and **12 enterprise deployment topologies** across on-premises, engineered systems, Kubernetes, multi-cloud, and air-gapped SCIF enclaves.

---

## 1. Universal Coverage Matrix (7 Oracle Versions × 12 Production Topologies)

### 1.1 Supported Oracle Database Versions (All 7 Releases)

| Oracle Version | Primary Hardening Asset | Key Security Controls & Standards |
| :--- | :--- | :--- |
| **11g R2 (`11.2.0.4`)** | `database/11g_r2_legacy_airbag.sql` + `network/sqlnet_11g_12c_compat.ora` | Legacy Airbag compensating controls: Traditional `AUDIT`, `SEC_CASE_SENSITIVE_LOGON=TRUE`, weak `10G` DES hash detection/remediation, `PUBLIC` dangerous package revokes, dormant account lock, `CVE-2012-1675` COST (`SECURE_REGISTER_LISTENER=(IPC)`), TLS 1.3 ML-KEM terminating reverse proxy guidance. |
| **12c (`12.1` / `12.2`)** | `database/12c_18c_multitenant_hardening.sql` + `network/sqlnet_11g_12c_compat.ora` | CDB/PDB `PDB_LOCKDOWN` profile, Pure Unified Auditing (`uniaud_on`), `12C` SHA-512 password verifier enforcement, container privilege fencing (`CONTAINER = ALL` / `CURRENT`). |
| **18c** | `database/12c_18c_multitenant_hardening.sql` | Multitenant `PDB_LOCKDOWN` + **`NO AUTHENTICATION` schema-only accounts** eliminating static credentials on schema owners. |
| **19c (LTS / `19.32+`)** | `database/19c_hardening.sql` + `network/sqlnet.ora` + `network/listener.ora` | **CIS Oracle Database 19c Benchmark v2.0.0**, strict password profile (`ORA12C_STRICT_VERIFY_FUNCTION`), bulk `PUBLIC` revokes, Pure Unified Auditing, **`19.32` Next-Gen Cryptographic Provider / FIPS 140-3 readiness**, PQC TLS 1.3 (`TLS_KEY_EXCHANGE_GROUPS = hybrid`), and **`CVE-2026-71100`** wildcard host ACL audit block. |
| **21c (Innovation)** | `database/21c_blockchain_tables.sql` | Cryptographic WORM Blockchain Tables (`NO DROP UNTIL`, `NO DELETE LOCKED`, `SHA2_512` row-chaining, `DBMS_BLOCKCHAIN_TABLE.VERIFY_ROWS`). |
| **23ai** | `database/23ai_sql_firewall.sql` + `network/ords_hardening_pool.xml` | Kernel `DBMS_SQL_FIREWALL` capture & `ENFORCE_ALL` allow-lists, schema-level privileges (`GRANT READ ON SCHEMA`), and **`AI-VECTOR-SHIELD`** (Select AI `DBMS_CLOUD_AI` read-only `object_list`, `ORDS_PUBLIC_USER` firewall against **`CVE-2026-114857`**, `VECTOR_MEMORY_SIZE` cap). |
| **26ai (Flagship AI + PQC)** | `database/26ai_pqc_ai_vector_hardening.sql` + `network/sqlnet.ora` + `network/listener.ora` | Native PQC TLS 1.3 (`TLS_VERSION = 1.3`, `TLS_AES_256_GCM_SHA384`, `TLS_KEY_EXCHANGE_GROUPS = hybrid`), **`AES-256-XTS`** online TDE tablespace rekey verification, **`1024`-byte passphrase profile**, kernel `DBMS_SQL_FIREWALL` for app + `ORDS_PUBLIC_USER` + Select AI, **`DBMS_VECTOR` ONNX SHA-512 model attestation allow-list**, **VPD (`DBMS_RLS`) tenant isolation** on `VECTOR` RAG tables, and Data Guard TDE rekey coordination. |

### 1.2 Supported Production Topologies (All 12 Estates)

| # | Production Topology | Primary Spec / Runbook / Script | Hardening Highlights |
| :-: | :--- | :--- | :--- |
| 1 | **On-Premises Single Instance (Linux / Windows)** | `network/sqlnet.ora`, `network/listener.ora`, `database/*.sql` | Listener/SQLNet PQC TLS 1.3 parity (explicitly duplicated because `listener.ora` does NOT read `sqlnet.ora`), VNCR (`CVE-2012-1675`), port `:1521` prohibited. |
| 2 | **Oracle RAC** | `cloud-topologies/rac-dataguard-hybrid-scif.md`, `emergency/emergency_containment.sql` | SCAN TCPS `:2484`, encrypted private Cluster Interconnect VLAN (MACsec/IPsec), `19.32` zero-downtime rolling crypto restart, `GV$SESSION` (`INST_ID`) containment. |
| 3 | **Oracle Data Guard / Active Data Guard** | `cloud-topologies/rac-dataguard-hybrid-scif.md` | TCPS `:2484` TLS 1.3 hybrid redo transport, `26ai` TDE `AES-256-XTS` rekey synchronization, FSFO Observer mTLS isolation. |
| 4 | **Exadata X10M / X11M & Exascale** | `cloud-topologies/exadata-exascale-hardening.sh` | `CellCLI`/`DBMCLI` encrypted TLS syslog via `syslogconf`, disable root SSH on storage servers, ExaCLI TLS auth, Cell Quarantine Manager, RoCEv2 partition & Exascale Vault ACL isolation, mandatory TDE check. |
| 5 | **AWS EC2 / RDS Custom** | `cloud-topologies/aws-oracle-security.yaml` | Isolated DB subnets, decoupled Security Group chaining (`:2484` only), explicit `:1521` NACL deny, KMS CMK rotation, S3 WORM `COMPLIANCE` Object Lock. |
| 6 | **AWS RDS for Oracle (Managed)** | `database/rds_oracle_hardening.sql`, `cloud-topologies/aws-oracle-security.yaml` | 100% `rdsadmin.rdsadmin_util` compliant (`revoke_sys_object`, `kill`, `restricted_session`), **ZERO `SYSDBA` / OS `sqlnet.ora` commands**, RDS Option Group (`SSL` `:2484` FIPS + `NATIVE_NETWORK_ENCRYPTION` + `TDE`). |
| 7 | **Oracle Database@AWS (ODB)** | `cloud-topologies/aws-oracle-security.yaml` | Dedicated `OracleDbAtAwsKmsRole` least-privilege KMS Multi-Region IAM envelope policy for ODB Exadata/ADB clusters. |
| 8 | **OCI Autonomous AI Database (`ADB-S` / `ADB-D`)** | `database/autonomous_db_hardening.sql`, `cloud-topologies/oci-security-spec.json` | 100% `ADMIN` + `DBMS_CLOUD_ADMIN` compliant (ZERO `SYSDBA`), **CIS OCI v3.1.0**, `isMtlsConnectionRequired: true`, walletless Private Endpoint + IP ACL guard, OCI Vault HSM CMK. |
| 9 | **OCI Exadata Cloud Service (`ExaCS`)** | `cloud-topologies/oci-security-spec.json` | Dedicated FIPS 140-3 L3 Vault HSM, ZPR Zero-Trust Packet Routing, OCI Network Firewall PQC TLS 1.3 inspection, 365-day locked WORM buckets. |
| 10 | **Oracle Database@Azure & Azure VM** | `cloud-topologies/azure-oracle-db-security.json` | Per-VM Azure Arc Agent, **Azure Arc Private Link Scope (`AMPLS`)**, **Azure Key Vault Managed HSM (`publicNetworkAccess: "Disabled"`, 90-day soft-delete + purge protection)**, Microsoft Entra ID DB authentication, vault-level Data Guard replication. |
| 11 | **Oracle Database@Google Cloud** | `cloud-topologies/gcp-oracle-db-security.tf` | ODB Network (`<0.8ms` SLA), isolated `CLIENT_SUBNET` & `BACKUP_SUBNET`, Cloud KMS / Cloud EKM (**Thales Luna 8 HSM**), `datacloud = "antigravity"` labels, least-privilege Vertex AI IAM (`roles/aiplatform.user`). |
| 12 | **Kubernetes (`OraOperator v2.2`), Hybrid OKV↔Cloud KMS & Air-Gapped SCIF** | `cloud-topologies/kubernetes-oraoperator-hardened.yaml`, `cloud-topologies/rac-dataguard-hybrid-scif.md` | `OraOperator v2.2` `spec.security.tcps`, ExternalSecrets CSI `tde-wallet-secret` (zero raw base64 secrets in Git), `PodSecurity: restricted`, default-deny + `:2484`-only `NetworkPolicy`, documented `dbaascli` OKV remote PDB clone blocker guardrail, and SCIF `FIPS 140-3` + pure `ML-KEM` + Thales Luna 8 HSM profile. |

---

## 2. Read-Only Audit Collector & `@syzygy-pqc/oracle-hardening` CLI

Zero-mutation security posture scoring is supported via our read-only collector and open-source CLI:

1. **Collect a 100% read-only JSON posture snapshot** (zero DDL, zero DML, SQL*Plus & SQLcl compatible):
   ```bash
   sqlplus -s / as sysdba @security/oracle-hardening-suite/database/collect_readonly_audit_snapshot.sql
   # Produces: oracle_posture_snapshot.json
   ```
2. **Audit or generate tailored hardening bundles with `@syzygy-pqc/oracle-hardening` (via `yarn`):**
   ```bash
   # Install via yarn (never use bare npx)
   yarn add --dev @syzygy-pqc/oracle-hardening

   # Score an offline read-only database posture snapshot
   yarn oracle-hardening audit \
     --snapshot ./oracle_posture_snapshot.json \
     --version 26ai \
     --topology oci-adb

   # Render version + topology hardening bundle
   yarn oracle-hardening generate \
     --version 19c \
     --topology aws-rds \
     --out ./hardening-bundle
   ```

---

## 3. Repository Layout

```text
security/oracle-hardening-suite/
├── README.md                                       # Universal operator manual (7 versions x 12 topologies)
├── network/
│   ├── listener.ora                                # 26ai & 19.32 PQC TLS 1.3 listener parity, VNCR, TCPS :2484
│   ├── sqlnet.ora                                  # 26ai & 19.32 PQC TLS 1.3, WALLET_ROOT, ALLOWED_LOGON=12a
│   ├── sqlnet_11g_12c_compat.ora                   # Legacy 11g/12c COST (IPC) + TLS 1.3 ML-KEM proxy guidance
│   └── ords_hardening_pool.xml                     # Hardened ORDS pool.xml mitigating CVE-2026-114857
├── database/
│   ├── 11g_r2_legacy_airbag.sql                    # 11g R2 compensating controls, 10G hash scan, COST notes
│   ├── 12c_18c_multitenant_hardening.sql           # 12c/18c PDB_LOCKDOWN, Unified Audit, 12C SHA-512, NO AUTH
│   ├── 19c_hardening.sql                           # CIS 19c v2.0.0, 19.32 crypto/FIPS 140-3, CVE-2026-71100
│   ├── 21c_blockchain_tables.sql                   # 21c WORM Blockchain tables (SHA2-512, NO DELETE LOCKED)
│   ├── 23ai_sql_firewall.sql                       # 23ai SQL Firewall + AI-VECTOR-SHIELD + CVE-2026-114857
│   ├── 26ai_pqc_ai_vector_hardening.sql            # 26ai AES-256-XTS, 1024B passphrases, ONNX SHA-512, VPD RAG
│   ├── rds_oracle_hardening.sql                    # 100% AWS RDS rdsadmin_util compliant (zero SYSDBA)
│   ├── autonomous_db_hardening.sql                 # 100% OCI ADB ADMIN + DBMS_CLOUD_ADMIN compliant (zero SYSDBA)
│   └── collect_readonly_audit_snapshot.sql         # 100% read-only SQL*Plus/SQLcl JSON posture collector
├── emergency/
│   ├── emergency_containment.sql                   # Phase 1 containment: Standalone, RAC GV$SESSION, RDS, ADB
│   ├── emergency_isolation.sh                      # Linux/Cloud/K8s kill-switch (AWS/OCI/Azure/GCP/K8s)
│   ├── emergency_isolation.ps1                     # Windows/Cloud/K8s kill-switch (AWS/OCI/Azure/GCP/K8s)
│   ├── emergency_restore_flashback.sql             # Rapid point-in-time Flashback Database recovery
│   └── emergency_rman_pitr.rman                    # Automated RMAN recovery from immutable WORM storage
├── pac-defense/
│   ├── pac_hardened_callbacks.h                    # ARM64e Pointer Authentication (PAC) header
│   ├── pac_hardened_callbacks.c                    # Address-blended BLRAA & FPAC trap handlers
│   └── Makefile                                    # Multi-platform builds (Darwin arm64e, Linux ARMv8.5)
├── cloud-topologies/
│   ├── aws-oracle-security.yaml                    # AWS EC2 / RDS Option Group / :1521 Deny / DB@AWS KMS IAM
│   ├── oci-security-spec.json                      # CIS OCI v3.1.0, ADB isMtlsConnectionRequired, Vault HSM CMK
│   ├── azure-oracle-db-security.json               # DB@Azure & VM: Per-VM Arc, AMPLS, Managed HSM, Entra ID
│   ├── gcp-oracle-db-security.tf                   # DB@GCP: <0.8ms ODB Network, EKM Luna 8 HSM, Vertex AI IAM
│   ├── kubernetes-oraoperator-hardened.yaml        # OraOperator v2.2, ExternalSecrets CSI, PodSecurity, NetPol
│   ├── exadata-exascale-hardening.sh               # Exadata X10M/X11M & Exascale CellCLI/DBMCLI/ExaCLI/RoCEv2
│   └── rac-dataguard-hybrid-scif.md                # RAC, Data Guard, Hybrid OKV (dbaascli blocker) & SCIF guide
└── verification/
    └── verify_oracle_hardening.py                  # Automated 150+ check compliance & safety verification engine
```

---

## 4. Running the Automated Verification Suite (150+ Checks)

```bash
python3 security/oracle-hardening-suite/verification/verify_oracle_hardening.py
```

The audit engine verifies all **7 Oracle versions**, **12 topologies**, `listener.ora` ↔ `sqlnet.ora` PQC TLS 1.3 parity, `ORDS` `CVE-2026-114857`, RDS zero-`SYSDBA` compliance, ADB `ADMIN` compliance, Azure Managed HSM zero public endpoint, GCP ODB/EKM, K8s `OraOperator v2.2` PodSecurity/NetworkPolicy, Exadata `CellCLI`/`DBMCLI`, Rule 1 Zero-Data-Loss (zero destructive DDL/DML across all SQL files), Apache-2.0 public secret hygiene, and ARM64e PAC algorithmic proofs — targeting **150+ PASSED, 0 FAILED, 0 WARNINGS**.

---

## 5. Multi-Cloud & Kubernetes Emergency Incident Response Timeline

```text
T + 00:00   ALERT: Suspicious privilege escalation, SQL injection, or ransomware activity
T + 05:00   PHASE 1 (Database): Execute emergency/emergency_containment.sql
            - Auto-detects Standalone / Oracle RAC (GV$SESSION + INST_ID) / AWS RDS (rdsadmin_util) / OCI ADB (ADMIN)
            - Evicts all non-core sessions while strictly protecting responder (SID, INST_ID)
            - Closes TDE keystore (CONTAINER = ALL) on self-managed estates; flushes Unified Audit Trail
T + 10:00   PHASE 1 (Network): Execute emergency/emergency_isolation.sh or emergency_isolation.ps1
            - Kills TNS listener & injects host firewall drops (:1521, :2484)
            - Quarantines AWS SG, OCI NSG, Azure NSG (priority 100 Deny), GCP Firewall (priority 0 DENY),
              and Kubernetes NetworkPolicy (deny-all ingress/egress)
T + 30:00   PHASE 2: Forensic snapshot (collect_readonly_audit_snapshot.sql) & credential rotation
T + 60:00   PHASE 3: Database restoration
            - Fast path: emergency/emergency_restore_flashback.sql (READ ONLY verify before OPEN RESETLOGS)
            - Storage disaster path: emergency/emergency_rman_pitr.rman from immutable WORM storage
T + 90:00   PHASE 4: Re-arming
            - Rotate TDE Master Encryption Key (AES-256-XTS online rekey on 26ai)
            - Engage DBMS_SQL_FIREWALL in BLOCK mode across APP_PROD_USER, ORDS_PUBLIC_USER, SELECT_AI_READONLY_USER
```
