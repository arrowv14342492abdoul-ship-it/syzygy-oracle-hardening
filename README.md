# `@syzygy-pqc/oracle-hardening`

**Zero-Dependency Post-Quantum & Multi-Cloud Oracle Database (11g–26ai) Security Auditor, `PQC-HNDL-RADAR` Detector, `TOPO-GUARD` Hardening Pack Compiler, `AI-VECTOR-SHIELD` & ORDS Guard, SARIF 2.1.0 & CycloneDX 1.6 DB-CBOM Generator.**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](./LICENSE)
[![Node.js >= 18](https://img.shields.io/badge/node-%3E%3D18.0.0-brightgreen.svg)](https://nodejs.org/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-success.svg)](./package.json)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-purple.svg)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
[![CycloneDX 1.6 CBOM](https://img.shields.io/badge/CycloneDX-1.6%20CBOM-orange.svg)](https://cyclonedx.org/capabilities/cbom/)

---

## Why `@syzygy-pqc/oracle-hardening`?

Enterprise Oracle estates span **7 major database versions (`11g` → `26ai`)** and **12 radically different deployment topologies** (from on-prem Linux/Windows, RAC, Data Guard, and Exadata/Exascale to AWS RDS, OCI Autonomous Database, Oracle Database@AWS/Azure/GCP, Kubernetes `OraOperator v2.2`, and air-gapped SCIF HSMs). Generic hardening scripts routinely **break managed cloud databases** by emitting illegal `SYSDBA` or OS `sqlnet.ora` edits on AWS RDS/OCI ADB, or silently leave **Post-Quantum Harvest-Now-Decrypt-Later (HNDL)** footguns open.

`@syzygy-pqc/oracle-hardening` solves this with **zero runtime dependencies**, **100% offline execution**, and **strict non-destructive SQL guarantees**:

- **69 Deterministic Audit Rules across 8 Domains** (`PQC-HNDL-RADAR`, `NETWORK-TNS`, `AUTH-PRIVILEGES`, `AUDITING-WORM`, `AI-VECTOR-SHIELD` & ORDS, `CLOUD-MULTICLOUD`, `ENGINEERED-K8S`, `EMERGENCY-PAC`).
- **`PQC-HNDL-RADAR`**: Catches the 4 deadliest Oracle PQC migration footguns — `listener.ora` vs `sqlnet.ora` parity drift, TLS 1.2 classical ECDHE silent downgrade, false Oracle NNE Diffie-Hellman quantum-safety assumptions, and deprecated `SSL_*` / `WALLET_LOCATION` directives in `19.32` / `26ai` — plus missing `TLS_KEY_EXCHANGE_GROUPS=hybrid|ml-kem`, weak `AES128`/`AES196` TDE, and legacy `10G` password verifiers.
- **`TOPO-GUARD` Compiler**: Compiles version-exact & topology-exact hardening packs (`00_preflight_readonly_audit.sql`, `01_apply_hardening.sql`, `02_rollback_hardening.sql`, topology IaC/ORA/K8s/Exadata configs, ORDS `CVE-2026-114857` hardened `pool.xml`, and a `SHA-512` + `SHA3-512` `manifest.json`) across all **84 version × topology combinations** with zero `SYSDBA` leaks on RDS or OCI ADB.
- **`AI-VECTOR-SHIELD` & ORDS Guard**: Enforces Oracle `23ai`/`26ai` `DBMS_SQL_FIREWALL` allow-list blocking, `DBMS_CLOUD_AI` Select AI least-privilege `object_list`, `DBMS_VECTOR.LOAD_ONNX_MODEL` SHA-512 pinning, `VECTOR_MEMORY_SIZE` caps, `DBMS_RLS` VPD tenant isolation on `VECTOR` tables, and `CVE-2026-114857` ORDS PL/SQL Gateway disablement.
- **`RANSOM-BREAKER` Emergency Containment**: Generates topology-safe incident containment SQL, Linux/PowerShell network isolation scripts, and WORM Object Lock `COMPLIANCE`-mode RMAN PITR templates.
- **Native GitHub Code Scanning & CBOM Standards**: Outputs schema-valid **SARIF 2.1.0** and **CycloneDX 1.6 DB-CBOM** with `cryptoProperties`.

---

## Architecture

```mermaid
flowchart TD
    IN["Oracle Configs & Artifacts (sqlnet.ora, listener.ora, SQL JSON Snapshot, Terraform, OCI/Azure/GCP JSON, K8s OraOperator YAML, Exadata, ORDS XML, RMAN)"] --> CTX["TOPO-GUARD Context & Version/Topology Auto-Detector (7 Versions x 12 Topologies)"]
    CTX --> ENGINE["69-Rule Deterministic Engine"]
    ENGINE --> PQC["PQC-HNDL-RADAR (ML-KEM / TLS 1.3 Parity / NNE DH / TDE / 10G)"]
    ENGINE --> AI["AI-VECTOR-SHIELD & ORDS (SQL Firewall / Select AI / ONNX SHA-512 / VPD / CVE-2026-114857)"]
    ENGINE --> CLD["Cloud, Multi-Cloud, Exadata, RAC, Data Guard, K8s & RANSOM-BREAKER"]

    PQC --> SARIF["SARIF 2.1.0 (GitHub Code Scanning)"]
    AI --> SARIF
    CLD --> SARIF

    PQC --> CBOM["CycloneDX 1.6 DB-CBOM (cryptoProperties & CVEs)"]
    ENGINE --> RPT["Text / Markdown / JSON Reports"]

    CTX --> COMP["TOPO-GUARD Compiler (generate / emergency / collect-sql)"]
    COMP --> PACK["Non-Destructive Hardening Pack + Topology IaC + SHA-512/SHA3-512 manifest.json"]
```

---

## 10-Second Quickstart

Requires **Node.js >= 18** (zero npm dependencies installed).

```bash
# Install globally (or execute via node)
npm install -g @syzygy-pqc/oracle-hardening

# 1. Run full 69-rule security audit (exit code 2 if CRITICAL findings detected)
syzygy-oracle-hardening audit ./oracle-configs --version 19c --fail-on critical

# 2. Run focused PQC-HNDL-RADAR scan (ML-KEM, TLS 1.3 parity, NNE DH, TDE, 10G)
syzygy-oracle-hardening pqc-check ./network/admin --version 26ai --fail-on high

# 3. Compile a TOPO-GUARD hardening pack with SHA-512 & SHA3-512 manifest.json
syzygy-oracle-hardening generate --version 26ai --topology aws-rds-oracle --out ./rds-26ai-pack

# 4. Emit a CycloneDX 1.6 DB-CBOM with cryptoProperties
syzygy-oracle-hardening cbom ./oracle-configs --out oracle-cbom-1.6.json

# 5. Generate a topology-safe RANSOM-BREAKER emergency containment & WORM RMAN PITR playbook
syzygy-oracle-hardening emergency --version 19c --topology oci-autonomous --out ./ir-playbook

# 6. Generate a 100% read-only SQL*Plus / SQLcl JSON snapshot collector
syzygy-oracle-hardening collect-sql --version 23ai --topology exadata-exascale --out ./collector.sql
```

---

## 7-Version × 12-Topology Capability & Safety Matrix

### Supported Oracle Database Versions (7)

| Version | Audit Mode | PDB Lockdown | Blockchain `SHA2_512` | `DBMS_SQL_FIREWALL` & AI Vector | TLS 1.3 PQC (`pqcMinRu`) | ML-DSA-87 Certs | TDE Cipher | Max Password Bytes |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- | :---: |
| **`11g`** | Traditional (`AUDIT_TRAIL=OS`) + COST | No | No | No | Proxy (`null`) | No | `AES256` | `30` |
| **`12c`** | Pure Unified Auditing + VNCR | Yes | No | No | Proxy (`null`) | No | `AES256` | `30` |
| **`18c`** | Pure Unified Auditing + `WALLET_ROOT` | Yes | No | No | Proxy (`null`) | No | `AES256` | `30` |
| **`19c`** | Pure Unified Auditing + `WALLET_ROOT` | Yes | No | No | **Yes (`19.32`)** | **Yes** | `AES256` | `30` |
| **`21c`** | Pure Unified Auditing | Yes | **Yes** | No | Upgrade (`null`) | No | `AES256` | `30` |
| **`23ai`** | Pure Unified Auditing + Schema Privs | Yes | **Yes** | **Yes** | **Yes (`23.26`)** | **Yes** | `AES256` | **`1024`** |
| **`26ai`** | Pure Unified Auditing + Schema Privs | Yes | **Yes** | **Yes** | **Yes (`26.0`)** | **Yes** | **`AES-256-XTS`** | **`1024`** |

### Supported Production Deployment Topologies (12)

| Topology ID | Privilege Control Plane | `hasSysdba` | OS `sqlnet.ora` | Primary KMS / HSM | Generated Config / IaC Artifacts |
| :--- | :--- | :---: | :---: | :--- | :--- |
| **`onprem-linux`** | Self-Managed DBA | Yes | Yes | OKV / PKCS#11 HSM | `sqlnet.ora`, `listener.ora`, `ords_hardening_pool.xml` |
| **`onprem-windows`** | Self-Managed DBA | Yes | Yes | Windows CNG / OKV / HSM | `sqlnet.ora`, `listener.ora`, `ords_hardening_pool.xml` |
| **`rac-cluster`** | Clusterware / `srvctl` | Yes | Yes | Clustered OKV / HSM | `sqlnet.ora`, `listener.ora`, `rac_scan_interconnect_hardening.sh` |
| **`dataguard-adg`** | Data Guard Broker | Yes | Yes | Synced Primary-Standby OKV | `sqlnet.ora`, `listener.ora`, `dataguard_tcps_redo.dgmgrl` |
| **`exadata-exascale`** | CellCLI / DBMCLI / ExaCLI | Yes | Yes | OKV / Exadata KMIP | `sqlnet.ora`, `listener.ora`, `exadata_cellcli_hardening.sh` |
| **`oci-autonomous`** | `ADMIN` + `DBMS_CLOUD_ADMIN` | **No** | **No** | OCI Vault HSM (CMEK) | `oci_adb_security.json` *(zero `SYSDBA` / zero OS `.ora`)* |
| **`aws-rds-oracle`** | Master + `rdsadmin.rdsadmin_util` | **No** | **No** | AWS KMS + TDE Option | `rds_option_group.tf` *(zero `SYSDBA` / zero OS `.ora`)* |
| **`oracle-db-at-aws`** | ODB VM + AWS IAM | Yes | Yes | AWS KMS Multi-Region + OCI Vault | `oracle_db_at_aws_kms.tf`, `sqlnet.ora`, `listener.ora` |
| **`oracle-db-at-azure`** | Per-VM Azure Arc + PLS | Yes | Yes | Azure Key Vault Managed HSM | `azure_arc_managed_hsm.json`, `sqlnet.ora`, `listener.ora` |
| **`oracle-db-at-gcp`** | GCP ODB Network + VPC-SC | Yes | Yes | Google Cloud EKM / CMEK | `gcp_odb_ekm.tf`, `sqlnet.ora`, `listener.ora` |
| **`kubernetes-oraoperator`** | OraOperator v2.2 CRD | Yes | Yes | ExternalSecrets / Vault CSI | `k8s_oraoperator_hardened.yaml`, `sqlnet.ora`, `listener.ora` |
| **`hybrid-scif-hsm`** | Air-Gapped FIPS 140-3 L4 | Yes | Yes | Air-Gapped FIPS 140-3 L4 HSM | `scif_pkcs11_hsm_tde.conf`, `sqlnet.ora`, `listener.ora` |

---

## GitHub Actions & SARIF 2.1.0 Code Scanning

Drop this workflow into `.github/workflows/oracle-security-audit.yml` to run automated Oracle hardening audits, publish findings directly to the **GitHub Security → Code Scanning** tab, and upload a CycloneDX 1.6 DB-CBOM artifact:

```yaml
name: Oracle Hardening & PQC Audit

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  oracle-pqc-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-node@v4
        with:
          node-version: '22'

      - name: Run Syzygy Oracle Hardening Audit & DB-CBOM
        id: oracle_audit
        uses: arrowv14342492abdoul-ship-it/syzygy-oracle-hardening@v2
        with:
          path: ./oracle-infra
          oracle-version: '19c'
          topology: 'auto'
          pqc-mode: 'hybrid'
          sarif-output: 'syzygy-oracle-hardening.sarif'
          cbom-output: 'syzygy-oracle-cbom-1.6.json'
          fail-on: 'critical'

      - name: Upload SARIF 2.1.0 to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ${{ steps.oracle_audit.outputs.sarif-path }}

      - name: Upload CycloneDX 1.6 DB-CBOM Artifact
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: oracle-cyclonedx-1.6-cbom
          path: ${{ steps.oracle_audit.outputs.cbom-path }}
```

---

## Programmatic ESM API

```js
import {
  auditFiles,
  runPqcHndlRadar,
  generateHardeningPack,
  generateEmergencyPlaybook,
  generateReadOnlyCollectorSql,
  formatSarif210,
  formatCycloneDx16Cbom,
  listRules,
} from '@syzygy-pqc/oracle-hardening';

// 1. Audit in-memory Oracle configuration files
const result = auditFiles(
  {
    'network/sqlnet.ora': 'TLS_VERSION = 1.2\nSQLNET.ENCRYPTION_SERVER = REQUIRED\n',
    'network/listener.ora': 'TLS_VERSION = 1.3\nTLS_KEY_EXCHANGE_GROUPS = (X25519MLKEM768)\n',
  },
  { version: '19c', topology: 'onprem-linux', pqcMode: 'hybrid' }
);

console.log('Hardening Score:', result.summary.hardeningScore);
console.log('PQC Readiness:', result.summary.pqcReadinessScore);
console.log('Parity Drift:', result.pqcHndlRadar.listenerSqlnetParityDrift); // true

// 2. Generate SARIF 2.1.0 and CycloneDX 1.6 DB-CBOM
const sarif = formatSarif210(result);
const cbom = formatCycloneDx16Cbom(result);

// 3. Compile a topology-safe Oracle 26ai pack for AWS RDS (zero SYSDBA)
const rdsPack = generateHardeningPack({
  version: '26ai',
  topology: 'aws-rds-oracle',
  pqcMode: 'hybrid',
});
console.log('Generated files:', Object.keys(rdsPack.files));
```

---

## Active CVE & Compliance Framework Coverage

### Tracked Oracle CVEs

| CVE | Published | CVSS | Component | Deterministic Detection |
| :--- | :--- | :---: | :--- | :--- |
| **`CVE-2026-114857`** | Nov 2026 | **8.8** | ORDS PL/SQL Gateway | `ORCL-AI-007`, `ORCL-AI-008` |
| **`CVE-2026-71100`** | Aug 2026 | **7.5** | Oracle Net Services (19c/21c/23ai) | `ORCL-NET-002`, `ORCL-NET-006`, `ORCL-NET-009`, `ORCL-PQC-010` |
| **`CVE-2025-12383`** | Oct 2025 | **8.1** | Oracle FPP / Grid Infrastructure | `ORCL-EMR-006` |
| **`CVE-2025-9230`** | Sep 2025 | **7.4** | Bundled OpenSSL (< 3.5) | `ORCL-EMR-006`, `ORCL-PQC-010` |
| **`CVE-2012-1675`** | Apr 2012 | **7.5** | TNS Listener Poisoning (VNCR / COST) | `ORCL-NET-001` |

### Mapped Compliance Frameworks (10)

`CIS Oracle Database 19c Benchmark v2.0.0` · `CIS OCI Foundations Benchmark v3.1.0` · `DISA STIG Oracle 19c/23ai` · `NSA CNSA 2.0` · `EU DORA` · `EU NIS2` · `GDPR Art. 32` · `PCI-DSS 4.0` · `HIPAA` · `SOX`

---

## Non-Destructive Safety Guarantee

Every generated SQL script (`00_preflight_readonly_audit.sql`, `01_apply_hardening.sql`, `02_rollback_hardening.sql`, `emergency_containment.sql`, `syzygy_readonly_collector.sql`) strictly enforces non-destructive controls. Zero `DROP TABLE`, `TRUNCATE TABLE`, or broad `DELETE` statements are ever emitted.

---

## License & Maintainers

Licensed under the **[Apache License, Version 2.0](./LICENSE)**.

Authored and maintained by **Syzygy Holdings B.V. (Standalone EU Entity)** & **Syzygy Defense, Inc. (Standalone US Entity)**.
