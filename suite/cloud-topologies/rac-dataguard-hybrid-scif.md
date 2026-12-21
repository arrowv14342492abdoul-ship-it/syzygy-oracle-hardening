<!-- SPDX-License-Identifier: Apache-2.0 -->
# Oracle RAC, Data Guard / ADG, Hybrid Multi-Cloud OKV ↔ Cloud KMS & Air-Gapped SCIF Security Runbook

**Maintainers:**
- **Syzygy Holdings B.V.** (Standalone EU Entity)
- **Syzygy Defense, Inc.** (Standalone US Entity)

**License:** Apache-2.0 (Public Universal Hardening Runbook — Zero Secrets, Zero Proprietary Credentials)
**Applicable Versions:** Oracle Database `19c` (`19.32+`), `21c`, `23ai`, and Oracle AI Database `26ai`

---

## 1. Oracle Real Application Clusters (RAC) Hardening

Oracle RAC expands the attack surface across multiple database nodes, Grid Infrastructure (`$GRID_HOME`), SCAN listeners, and the high-speed Cache Fusion cluster interconnect.

### 1.1 SCAN Listener TCPS `:2484` & PQC TLS 1.3 Parity
1. Configure **BOTH** `$GRID_HOME/network/admin/listener.ora` (serving `LISTENER` and `LISTENER_SCAN1..3`) **AND** `$ORACLE_HOME/network/admin/sqlnet.ora` on every cluster node with identical PQC TLS 1.3 parameters because `tnslsnr` does **NOT** read `sqlnet.ora`:
   - `TLS_VERSION = 1.3`
   - `TLS_CIPHER_SUITES = (TLS_AES_256_GCM_SHA384)`
   - `TLS_KEY_EXCHANGE_GROUPS = hybrid` (or `pqc` inside closed SCIFs)
   - `SSL_CLIENT_AUTHENTICATION = TRUE`
   - `SSL_SERVER_DN_MATCH = ON`
   - `WALLET_ROOT = /opt/oracle/admin/orcl/wallet_root`
2. Restrict SCAN and node listener registration strictly via VNCR (`VALID_NODE_CHECKING_REGISTRATION_LISTENER_SCAN1 = SUBNET` / `ON` and `REGISTRATION_INVITED_NODES_LISTENER_SCAN1` limited to RAC VIPs/node IPs) to neutralize `CVE-2012-1675`.
3. Disable unencrypted port `1521` on SCAN endpoints via `srvctl modify scan_listener -p TCPS:2484`.

### 1.2 Encrypted Private Cluster Interconnect VLAN Isolation
- Isolate Cache Fusion (`GCS`/`GES`) traffic on a dedicated, non-routable private Cluster Interconnect VLAN (`CLUSTER_INTERCONNECTS`) physically or cryptographically segregated from client and backup networks.
- Enforce link-layer **IEEE 802.1AE MACsec-256-GCM** or host-to-host **IPsec (IKEv2 + ML-KEM-1024 hybrid)** across the private interconnect fabric (or isolated RoCEv2 VLAN PKEY partitions on Exadata) so inter-node block transfers cannot be eavesdropped or injected.
- Lock down Cluster Synchronization Services (`oifcfg getif`) and prohibit route forwarding (`net.ipv4.ip_forward = 0`) on all interconnect NICs.

### 1.3 Oracle `19.32` Next-Gen Cryptographic Provider Zero-Downtime Rolling Restart
When upgrading an Oracle 19c RAC cluster to Release Update `19.32+` and activating the **Next-Gen Cryptographic Provider** (`DBFIPS_140 = TRUE` + PQC TLS 1.3 `TLS_KEY_EXCHANGE_GROUPS = hybrid`), perform a strict **node-by-node rolling restart** so service availability is uninterrupted:
1. Update `sqlnet.ora` and `listener.ora` in `$GRID_HOME` and `$ORACLE_HOME` on **all** nodes first, verifying `WALLET_ROOT` permissions (`0600` owned by `oracle`/`grid`).
2. Drain application connections on Node 1 (`srvctl relocate service -db orcl -oldinst orcl1 -newinst orcl2`).
3. Restart Node 1 instance and local listener:
   ```bash
   srvctl stop instance -db orcl -instance orcl1 -stopoption immediate
   srvctl stop listener -node racnode1
   srvctl start listener -node racnode1
   srvctl start instance -db orcl -instance orcl1
   ```
4. Verify TLS 1.3 hybrid handshake on Node 1 via `v$session_connect_info` and `lsnrctl status`.
5. Repeat sequentially for Node 2..N, then roll `LISTENER_SCAN1`, `LISTENER_SCAN2`, and `LISTENER_SCAN3` one by one (`srvctl stop scan_listener -scannumber 1 && srvctl start scan_listener -scannumber 1`).

---

## 2. Oracle Data Guard & Active Data Guard (ADG) Hardening

### 2.1 TCPS `:2484` PQC Encrypted Redo Transport
- Never transmit Oracle redo logs in cleartext or over classical NNE across WANs.
- Configure `LOG_ARCHIVE_DEST_2` to use a TCPS `:2484` TNS alias enforcing TLS 1.3 + `TLS_KEY_EXCHANGE_GROUPS = hybrid` and explicit `SSL_SERVER_CERT_DN` verification:
  ```sql
  ALTER SYSTEM SET LOG_ARCHIVE_DEST_2 =
    'SERVICE=orcl_stby_tcps ASYNC VALID_FOR=(ONLINE_LOGFILES,PRIMARY_ROLE) DB_UNIQUE_NAME=orcl_stby REOPEN=15 NET_TIMEOUT=30'
    SCOPE=BOTH;
  ```
- Pair primary and standby `tnsnames.ora` aliases with `(SECURITY=(SSL_SERVER_DN_MATCH=ON)(SSL_SERVER_CERT_DN="CN=orcl-stby.syzygy.internal,O=Syzygy"))`.
- Protect Active Data Guard read-only offload workloads with `DBMS_SQL_FIREWALL` and `SYZ_VPD_RAG_TENANT_ISOLATION` synchronized from the primary catalog.

### 2.2 Oracle `26ai` TDE Rekey Synchronization (`AES-256-XTS`)
- Before executing `ALTER TABLESPACE <ts> ENCRYPTION ONLINE USING 'AES256' REKEY;` on the Primary:
  1. Confirm `STANDBY_FILE_MANAGEMENT = 'AUTO'` and `DG_BROKER_START = TRUE` on Primary and all Physical Standbys.
  2. Verify every Standby sees the exact new Master Encryption Key (MEK) UUID in `v$encryption_keys` (automatically satisfied when using shared Oracle Key Vault / synchronized Cloud KMS HSM replicas; for file-based wallets, copy the updated `ewallet.p12` / `cwallet.sso` to every standby **before** rotating or rekeying!).
  3. Confirm MRP (`Managed Recovery Process`) lag is `< 5s` via `DGMGRL SHOW DATABASE VERBOSE orcl_stby` to avoid `ORA-28374: typed master key not found in wallet` apply stalls during rekey.

### 2.3 Fast-Start Failover (FSFO) Observer mTLS Hardening
- Host the **DGMGRL FSFO Observer** on an independent third fault-domain host (never co-located with Primary or Standby).
- Authenticate the Observer to both Primary and Standby exclusively over **TCPS `:2484` with mutual TLS (mTLS)** client certificates stored in an isolated Oracle Wallet (`WALLET_ROOT`) — zero plaintext SYS/SYSDG passwords in Observer startup scripts!
- Enforce `FastStartFailoverLagLimit = 30`, `FastStartFailoverThreshold = 30`, and `ObserverOverride = FALSE` to prevent split-brain or spoofed failover triggers.

---

## 3. Hybrid Multi-Cloud Key Custody (Oracle Key Vault ↔ Cloud KMS)

Enterprise estates spanning on-premises Exadata, OCI, AWS, Azure, and Google Cloud frequently integrate **Oracle Key Vault (OKV)** in an active-active HA cluster with cloud-native HSMs (**OCI Vault Dedicated HSM**, **AWS KMS**, **Azure Key Vault Managed HSM**, and **Google Cloud KMS / EKM**).

### 3.1 Architecture Guardrails
- Deploy OKV in a multi-master HA cluster with TLS 1.3 client certificates enrolled per database endpoint and automated encrypted backup to immutable WORM object storage.
- Enforce strict separation of duties: OKV Key Administrators cannot query application tablespaces, and DBAs cannot export raw MEK plaintext outside HSM boundaries.
- Replicate Cloud KMS / Managed HSM security domains at the vault level across primary and standby DR regions so Data Guard switchovers never lose key availability.

### 3.2 CRITICAL OPERATIONAL BLOCKER: `dbaascli` OKV Remote PDB Clone Guardrail
> **DOCUMENTED BLOCKER (`dbaascli` OKV Remote PDB Clone):**
> Executing `dbaascli pdb remoteClone` (or remote PDB hot-cloning across OCI ExaCS / ExaCC / Cloud@Customer CDBs) **FAILS** when the source or target CDB uses **Oracle Key Vault (OKV)** as its active TDE keystore without synchronized OKV endpoint-group membership and key export staging!
>
> **Mandatory Mitigation Procedure:**
> 1. **Never** run an unplanned `dbaascli pdb remoteClone` directly against an OKV-backed CDB without pre-validating OKV endpoint-group authorization on both source and destination CDBs.
> 2. Verify both source and target CDBs share the authorized OKV virtual wallet / endpoint group, OR stage PDB TDE key export into a temporary local auto-login keystore (`ADMINISTER KEY MANAGEMENT EXPORT ENCRYPTION KEYS WITH SECRET ... TO '/secure/tmp/pdb_key.exp'`) strictly for the clone window, then immediately import into the target OKV virtual wallet and securely shred the temporary export file (`shred -u`).
> 3. Run `ADMINISTER KEY MANAGEMENT SET KEYSTORE OPEN` / `v$encryption_keys` verification on the cloned PDB before opening `READ WRITE` to prevent `ORA-28374` corruption or outage.

---

## 4. Air-Gapped SCIF / Sovereign Classified Enclave Profile

For disconnected defense, intelligence, and critical-infrastructure **Sensitive Compartmented Information Facilities (SCIFs)** with zero internet or public cloud connectivity:

### 4.1 Strict `FIPS 140-3` & Pure `ML-KEM` Transport (`CNSA 2.0`)
- Activate Oracle 26ai / 19.32 Next-Gen Cryptographic Provider in mandatory **`FIPS 140-3`** validated mode (`DBFIPS_140 = TRUE`, OS kernel booted with `fips=1`).
- Replace `TLS_KEY_EXCHANGE_GROUPS = hybrid` with **pure post-quantum `ML-KEM`** (`TLS_KEY_EXCHANGE_GROUPS = pqc`, selecting `ML-KEM-1024` / CNSA 2.0 Category 5) in **both** `sqlnet.ora` and `listener.ora` once all enclave clients run Oracle 26ai / 19.32+ drivers.
- Enforce mutual TLS (mTLS) backed by an internal air-gapped offline Root CA + ML-DSA-87 / CNSA 2.0 hardware-signed certificates with local OCSP / offline CRL distribution.

### 4.2 Thales Luna 8 HSM Direct PKCS#11 Custody
- Bind Oracle TDE directly to an on-premises **Thales Luna 8 HSM** (`FIPS 140-3 Level 3`) via `PKCS#11` (`TDE_CONFIGURATION = 'KEYSTORE_CONFIGURATION=HSM'`, `WALLET_ROOT` pointing to `/opt/oracle/extapi/64/hsm/safenet/libCryptoki2_64.so`).
- Require **M-of-N PED quorum authentication** (e.g., 3-of-5 physical cryptographic keys) for HSM partition initialization, key export, or emergency master key revocation.
- Enforce **Zero Network Egress**: disable all cloud metadata endpoints (`169.254.169.254`), revoke all outbound `dba_host_aces`, disable `DBMS_CLOUD_AI` external provider URLs (hosting vetted ONNX embedding models exclusively locally after SHA-512 verification via `syz_verify_and_load_onnx_model` in `database/26ai_pqc_ai_vector_hardening.sql`), and stream Unified Audit logs over isolated optical data diodes to the SCIF SIEM.
