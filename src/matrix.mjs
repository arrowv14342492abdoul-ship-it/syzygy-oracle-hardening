/**
 * @fileoverview Canonical Oracle Database version capability matrix (11g–26ai),
 * 20-topology production deployment TOPO-GUARD constraint registry, 15-CVE late-2026
 * verified Oracle security registry, 14 global regulatory/compliance framework definitions,
 * 12 rule categories, and canonical v3.1 JSON URI envelope builder.
 *
 * Zero external dependencies — pure Node.js (>=22) ESM.
 * Copyright 2026 Syzygy Holdings B.V. (Standalone EU Entity) & Syzygy Defense, Inc. (Standalone US Entity).
 * Licensed under the Apache License, Version 2.0.
 */

export const PACKAGE_NAME = '@syzygy-pqc/oracle-hardening';
export const PACKAGE_VERSION = '3.1.0';
export const PACKAGE_AUTHOR =
  'Syzygy Holdings B.V. (Standalone EU Entity) & Syzygy Defense, Inc. (Standalone US Entity)';

export const V3_SCHEMA_BASE_URI = 'https://syzygy-pqc.dev/schemas/oracle-shield-v3';

export const SEVERITY_LEVELS = Object.freeze(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']);

export const SEVERITY_RANK = Object.freeze({
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
  INFO: 0,
});

/**
 * Canonical 12 rule categories (8 preserved from v2.0 + 4 v3.0 pillar categories).
 */
export const RULE_CATEGORIES = Object.freeze([
  'PQC-HNDL-RADAR',
  'NETWORK-TNS',
  'AUTH-PRIVILEGES',
  'AUDITING-WORM',
  'AI-VECTOR-SHIELD',
  'CLOUD-MULTICLOUD',
  'ENGINEERED-K8S',
  'EMERGENCY-PAC',
  'WIRE-TRUST-PROBER',
  'ATTACK-PATH-CBAC',
  'AI-AGENT-SANDBOX',
  'PARITY-SOVEREIGN-RESILIENCE',
]);

/**
 * Canonical 7-version Oracle Database security & cryptographic capability matrix.
 * Updated Dec 2026 safe baselines: 19.33+Dec2026CSPU, 21.24+Dec2026CSPU, 23.26.4+Dec2026CSPU.
 * V$DATABASE_KEY_INFO.CIPHERMODE / V$ENCRYPTED_TABLESPACES.CIPHERMODE strictly gated to >=23ai.
 */
export const ORACLE_VERSIONS = Object.freeze({
  '11g': Object.freeze({
    id: '11g',
    displayName: 'Oracle Database 11g Release 2 (11.2.0.4)',
    numericMajor: 11,
    releaseTrack: 'Legacy Sustaining Support (EOL)',
    supportsUnifiedAudit: false,
    supportsPdbLockdown: false,
    supportsBlockchainTables: false,
    supportsSqlFirewall: false,
    supportsSchemaPrivileges: false,
    supportsAiVector: false,
    supportsTls13Pqc: false,
    supportsMlDsaCerts: false,
    supportsAes256XtsTde: false,
    supportsCipherModeColumn: false,
    supportsWalletRoot: false,
    supportsVncr: false,
    supportsSchemaOnlyAccounts: false,
    maxPasswordBytes: 30,
    pqcMinRu: null,
    minSafePatchBaseline: '11.2.0.4 Sustaining + Mandatory LEGACY-AIRBAG CMAN 26ai / Sidecar Bridge',
    requiresDec2026Cspu: false,
    tlsKexGroupDefault: null,
    tdeSqlAlgorithmToken: 'AES256',
    minAllowedLogonVersion: '11',
    auditMode: 'TRADITIONAL',
    tdeCipherDefault: 'AES256',
    pqcMitigationStrategy:
      'Terminate FIPS 203 ML-KEM-1024 TLS 1.3 at a CMAN 26ai or OpenSSL 3.5 sidecar bridge (LEGACY-AIRBAG v3), disable XDB HTTP/HTTPS ports, and plan upgrade to 19c (19.33+Dec2026CSPU) or 26ai (23.26.4+Dec2026CSPU).',
  }),
  '12c': Object.freeze({
    id: '12c',
    displayName: 'Oracle Database 12c Release 2 (12.2.0.1)',
    numericMajor: 12,
    releaseTrack: 'Sustaining Support (EOL)',
    supportsUnifiedAudit: true,
    supportsPdbLockdown: true,
    supportsBlockchainTables: false,
    supportsSqlFirewall: false,
    supportsSchemaPrivileges: false,
    supportsAiVector: false,
    supportsTls13Pqc: false,
    supportsMlDsaCerts: false,
    supportsAes256XtsTde: false,
    supportsCipherModeColumn: false,
    supportsWalletRoot: false,
    supportsVncr: true,
    supportsSchemaOnlyAccounts: false,
    maxPasswordBytes: 30,
    pqcMinRu: null,
    minSafePatchBaseline: '12.2.0.1 Sustaining + Mandatory LEGACY-AIRBAG CMAN 26ai / Sidecar Bridge',
    requiresDec2026Cspu: false,
    tlsKexGroupDefault: null,
    tdeSqlAlgorithmToken: 'AES256',
    minAllowedLogonVersion: '12a',
    auditMode: 'UNIFIED',
    tdeCipherDefault: 'AES256',
    pqcMitigationStrategy:
      'Enforce TLS 1.2 AES-256-GCM behind a CMAN 26ai / OpenSSL 3.5 ML-KEM-1024 perimeter bridge, disable XDB HTTP/HTTPS dispatchers, and upgrade to 19c (19.33+Dec2026CSPU) or 26ai (23.26.4+Dec2026CSPU).',
  }),
  '18c': Object.freeze({
    id: '18c',
    displayName: 'Oracle Database 18c (18.3+)',
    numericMajor: 18,
    releaseTrack: 'Innovation Release (EOL)',
    supportsUnifiedAudit: true,
    supportsPdbLockdown: true,
    supportsBlockchainTables: false,
    supportsSqlFirewall: false,
    supportsSchemaPrivileges: false,
    supportsAiVector: false,
    supportsTls13Pqc: false,
    supportsMlDsaCerts: false,
    supportsAes256XtsTde: false,
    supportsCipherModeColumn: false,
    supportsWalletRoot: true,
    supportsVncr: true,
    supportsSchemaOnlyAccounts: true,
    maxPasswordBytes: 30,
    pqcMinRu: null,
    minSafePatchBaseline: '18c EOL + Mandatory LEGACY-AIRBAG CMAN 26ai / Sidecar Bridge',
    requiresDec2026Cspu: false,
    tlsKexGroupDefault: null,
    tdeSqlAlgorithmToken: 'AES256',
    minAllowedLogonVersion: '12a',
    auditMode: 'UNIFIED',
    tdeCipherDefault: 'AES256',
    pqcMitigationStrategy:
      'Migrate WALLET_LOCATION to WALLET_ROOT, front with LEGACY-AIRBAG CMAN 26ai ML-KEM bridge, and upgrade to 19c (19.33+Dec2026CSPU) or 26ai (23.26.4+Dec2026CSPU).',
  }),
  '19c': Object.freeze({
    id: '19c',
    displayName: 'Oracle Database 19c Long-Term Release (RU 19.33 + Dec 2026 CSPU)',
    numericMajor: 19,
    releaseTrack: 'Long-Term Support (LTS)',
    supportsUnifiedAudit: true,
    supportsPdbLockdown: true,
    supportsBlockchainTables: false,
    supportsSqlFirewall: false,
    supportsSchemaPrivileges: false,
    supportsAiVector: false,
    supportsTls13Pqc: true,
    supportsMlDsaCerts: true,
    supportsAes256XtsTde: false,
    supportsCipherModeColumn: false,
    supportsWalletRoot: true,
    supportsVncr: true,
    supportsSchemaOnlyAccounts: true,
    maxPasswordBytes: 30,
    pqcMinRu: '19.33',
    minSafePatchBaseline: '19.33+Dec2026CSPU',
    requiresDec2026Cspu: true,
    tlsKexGroupDefault: '(hybrid,ml-kem)',
    tdeSqlAlgorithmToken: 'AES256',
    minAllowedLogonVersion: '12a',
    auditMode: 'UNIFIED',
    tdeCipherDefault: 'AES256',
    pqcMitigationStrategy:
      'Apply RU 19.33 (already fixes CVE-2026-127507 Oracle24Shell 9.8) + Dec 15 2026 CSPU overlay (fixes CVE-2026-127506 9.9), switch crypto_provider off legacy MES, migrate pre-19.22 3DES wallets to AES PBES2, enforce WALLET_ROOT, TLS_VERSION=1.3, TLS_KEY_EXCHANGE_GROUPS=(hybrid,ml-kem), TLS_AES_256_GCM_SHA384, and AES256 TDE.',
  }),
  '21c': Object.freeze({
    id: '21c',
    displayName: 'Oracle Database 21c Innovation Release (RU 21.24 + Dec 2026 CSPU)',
    numericMajor: 21,
    releaseTrack: 'Innovation Release',
    supportsUnifiedAudit: true,
    supportsPdbLockdown: true,
    supportsBlockchainTables: true,
    supportsSqlFirewall: false,
    supportsSchemaPrivileges: false,
    supportsAiVector: false,
    supportsTls13Pqc: false,
    supportsMlDsaCerts: false,
    supportsAes256XtsTde: false,
    supportsCipherModeColumn: false,
    supportsWalletRoot: true,
    supportsVncr: true,
    supportsSchemaOnlyAccounts: true,
    maxPasswordBytes: 30,
    pqcMinRu: null,
    minSafePatchBaseline: '21.24+Dec2026CSPU',
    requiresDec2026Cspu: true,
    tlsKexGroupDefault: null,
    tdeSqlAlgorithmToken: 'AES256',
    minAllowedLogonVersion: '12a',
    auditMode: 'UNIFIED',
    tdeCipherDefault: 'AES256',
    pqcMitigationStrategy:
      'Apply 21.24 + Dec 15 2026 CSPU overlay (fixes CVE-2026-127506 9.9 & CVE-2026-127507 9.8 on 21.24), terminate ML-KEM-1024 via LEGACY-AIRBAG CMAN 26ai bridge, leverage SHA2_512 Blockchain Tables, and upgrade to 26ai (23.26.4+Dec2026CSPU).',
  }),
  '23ai': Object.freeze({
    id: '23ai',
    displayName: 'Oracle Database 23ai / 26ai Train (RU 23.26.4 + Dec 2026 CSPU)',
    numericMajor: 23,
    releaseTrack: 'Long-Term Support (LTS)',
    supportsUnifiedAudit: true,
    supportsPdbLockdown: true,
    supportsBlockchainTables: true,
    supportsSqlFirewall: true,
    supportsSchemaPrivileges: true,
    supportsAiVector: true,
    supportsTls13Pqc: true,
    supportsMlDsaCerts: true,
    supportsAes256XtsTde: true,
    supportsCipherModeColumn: true,
    supportsWalletRoot: true,
    supportsVncr: true,
    supportsSchemaOnlyAccounts: true,
    maxPasswordBytes: 1024,
    pqcMinRu: '23.26.4',
    minSafePatchBaseline: '23.26.4+Dec2026CSPU',
    requiresDec2026Cspu: true,
    tlsKexGroupDefault: '(hybrid,ml-kem)',
    tdeSqlAlgorithmToken: 'AES256',
    minAllowedLogonVersion: '12a',
    auditMode: 'UNIFIED',
    tdeCipherDefault: 'AES-256-XTS',
    pqcMitigationStrategy:
      'Apply RU 23.26.4 (already fixes CVE-2026-127507 Oracle24Shell 9.8) + Dec 15 2026 CSPU overlay (clears CVE-2026-127506 9.9 & CVE-2026-127508 7.1), enforce TLS_VERSION=1.3 & TLS_KEY_EXCHANGE_GROUPS=(hybrid,ml-kem), Deep Data Security, DBMS_SQL_FIREWALL allow-list blocking, and AI-VECTOR-SHIELD.',
  }),
  '26ai': Object.freeze({
    id: '26ai',
    displayName: 'Oracle AI Database 26ai (RU 23.26.4 + Dec 2026 CSPU · Native CNSA 2.0 PQC)',
    numericMajor: 26,
    releaseTrack: 'Long-Term Support (Current Flagship LTS)',
    supportsUnifiedAudit: true,
    supportsPdbLockdown: true,
    supportsBlockchainTables: true,
    supportsSqlFirewall: true,
    supportsSchemaPrivileges: true,
    supportsAiVector: true,
    supportsTls13Pqc: true,
    supportsMlDsaCerts: true,
    supportsAes256XtsTde: true,
    supportsCipherModeColumn: true,
    supportsWalletRoot: true,
    supportsVncr: true,
    supportsSchemaOnlyAccounts: true,
    maxPasswordBytes: 1024,
    pqcMinRu: '23.26.4',
    minSafePatchBaseline: '23.26.4+Dec2026CSPU',
    requiresDec2026Cspu: true,
    tlsKexGroupDefault: '(hybrid,ml-kem)',
    tdeSqlAlgorithmToken: 'AES256',
    minAllowedLogonVersion: '12a',
    auditMode: 'UNIFIED',
    tdeCipherDefault: 'AES-256-XTS',
    pqcMitigationStrategy:
      'Enforce RU 23.26.4 + Dec 15 2026 CSPU, native TLS 1.3 TLS_KEY_EXCHANGE_GROUPS=(hybrid,ml-kem) or (ml-kem), ML-DSA-87 certificates, AES256 XTS TDE (COMPATIBLE>=23.0.0), 1024-byte passphrases, Deep Data Security, DBMS_SQL_FIREWALL, and AI-VECTOR-SHIELD.',
  }),
});

/**
 * Canonical 20-topology production deployment TOPO-GUARD constraint matrix
 * (12 preserved from v2.0 + 8 new enterprise/cloud/replication/resilience topologies).
 * Enforces zero illegal SYSDBA, OS sqlnet.ora, Dom0/CellCLI, write-DDL, or destructive-DDL leaks.
 */
export const DEPLOYMENT_TOPOLOGIES = Object.freeze({
  // --- 12 Existing Topologies (Preserved IDs for 100% v2.0 Backwards Compatibility) ---
  'onprem-linux': Object.freeze({
    id: 'onprem-linux',
    displayName: 'On-Premises Linux (OEL / RHEL)',
    tier: 'self-managed',
    hasSysdba: true,
    hasOsSqlnetAccess: true,
    usesRdsAdmin: false,
    usesDbmsCloudAdmin: false,
    hasCustomerDom0Access: true,
    readOnlyReplica: false,
    usesRestApiControlPlane: false,
    supportsRetentionComplianceLock: false,
    supportsRdsCustomMigrationSource: false,
    controlPlaneTools: ['sqlplus', 'lsnrctl', 'orapki', 'ahfctl', 'tfactl'],
    kmsProvider: 'Oracle Key Vault (OKV) / PKCS#11 HSM',
    networkControlPlane: 'Linux nftables / firewalld + TNS VNCR / COST',
    emergencyIsoMethod:
      'nftables/iptables drop :1521/:2484, lsnrctl stop, ALTER SYSTEM ENABLE RESTRICTED SESSION, ADMINISTER KEY MANAGEMENT SET KEYSTORE CLOSE',
  }),
  'onprem-windows': Object.freeze({
    id: 'onprem-windows',
    displayName: 'On-Premises Windows Server',
    tier: 'self-managed',
    hasSysdba: true,
    hasOsSqlnetAccess: true,
    usesRdsAdmin: false,
    usesDbmsCloudAdmin: false,
    hasCustomerDom0Access: true,
    readOnlyReplica: false,
    usesRestApiControlPlane: false,
    supportsRetentionComplianceLock: false,
    supportsRdsCustomMigrationSource: false,
    controlPlaneTools: ['sqlplus', 'lsnrctl', 'orapki'],
    kmsProvider: 'Windows CNG / Oracle Key Vault (OKV) / PKCS#11 HSM',
    networkControlPlane: 'Windows Defender Firewall + TNS VNCR / COST',
    emergencyIsoMethod:
      'New-NetFirewallRule block TCP :1521/:2484, Stop-Service OracleOraDB*TNSListener, RESTRICTED SESSION, TDE keystore close',
  }),
  'rac-cluster': Object.freeze({
    id: 'rac-cluster',
    displayName: 'Oracle Real Application Clusters (RAC)',
    tier: 'engineered',
    hasSysdba: true,
    hasOsSqlnetAccess: true,
    usesRdsAdmin: false,
    usesDbmsCloudAdmin: false,
    hasCustomerDom0Access: true,
    readOnlyReplica: false,
    usesRestApiControlPlane: false,
    supportsRetentionComplianceLock: false,
    supportsRdsCustomMigrationSource: false,
    controlPlaneTools: ['srvctl', 'crsctl', 'oifcfg', 'ahfctl', 'tfactl'],
    kmsProvider: 'Clustered Oracle Key Vault (OKV) / PKCS#11 HSM',
    networkControlPlane: 'SCAN TCPS VIP + Dedicated Non-Routable Private Interconnect VLAN + VNCR',
    emergencyIsoMethod:
      'srvctl stop scan_listener, srvctl stop listener, cluster-wide RESTRICTED SESSION (GV$SESSION), OKV TDE keystore close',
  }),
  'dataguard-adg': Object.freeze({
    id: 'dataguard-adg',
    displayName: 'Oracle Data Guard / Active Data Guard (ADG)',
    tier: 'engineered',
    hasSysdba: true,
    hasOsSqlnetAccess: true,
    usesRdsAdmin: false,
    usesDbmsCloudAdmin: false,
    hasCustomerDom0Access: true,
    readOnlyReplica: false,
    usesRestApiControlPlane: false,
    supportsRetentionComplianceLock: false,
    supportsRdsCustomMigrationSource: false,
    controlPlaneTools: ['dgmgrl', 'sqlplus', 'lsnrctl'],
    kmsProvider: 'Synchronized OKV Primary-Standby TDE Keystore',
    networkControlPlane: 'TCPS Mutual-TLS Redo Transport VLAN + Data Guard Broker',
    emergencyIsoMethod:
      'dgmgrl defer log_archive_dest_2 to preserve clean standby, firewall isolate primary, close primary TDE keystore',
  }),
  'exadata-exascale': Object.freeze({
    id: 'exadata-exascale',
    displayName: 'Oracle Exadata / Exascale (X11M)',
    tier: 'engineered',
    hasSysdba: true,
    hasOsSqlnetAccess: true,
    usesRdsAdmin: false,
    usesDbmsCloudAdmin: false,
    hasCustomerDom0Access: true,
    readOnlyReplica: false,
    usesRestApiControlPlane: false,
    supportsRetentionComplianceLock: false,
    supportsRdsCustomMigrationSource: false,
    controlPlaneTools: ['cellcli', 'dbmcli', 'exacli', 'dcli', 'ahfctl'],
    kmsProvider: 'Oracle Key Vault (OKV) / Exadata KMIP HSM',
    networkControlPlane: 'Exadata RoCEv2 RDMA Private Fabric + ExaCLI TLS + Cell Firewall',
    emergencyIsoMethod:
      'dcli host firewall block + CellCLI quarantine + Exadata DBMCLI/CellCLI session isolation + OKV keystore close',
  }),
  'oci-autonomous': Object.freeze({
    id: 'oci-autonomous',
    displayName: 'OCI Autonomous Database (ADB-S / ADB-D)',
    tier: 'managed-cloud',
    hasSysdba: false,
    hasOsSqlnetAccess: false,
    usesRdsAdmin: false,
    usesDbmsCloudAdmin: true,
    hasCustomerDom0Access: false,
    readOnlyReplica: false,
    usesRestApiControlPlane: true,
    supportsRetentionComplianceLock: true,
    supportsRdsCustomMigrationSource: false,
    controlPlaneTools: ['oci-cli', 'DBMS_CLOUD_ADMIN'],
    kmsProvider: 'OCI Vault (Customer-Managed HSM CMEK)',
    networkControlPlane: 'OCI VCN Private Endpoint + NSG + Mandatory mTLS / Strict ACL',
    emergencyIsoMethod:
      'OCI VCN NSG/ACL deny-all + ADMIN DBMS_CLOUD_ADMIN lock + ALTER USER ACCOUNT LOCK + OCI Vault key disable',
  }),
  'aws-rds-oracle': Object.freeze({
    id: 'aws-rds-oracle',
    displayName: 'Amazon RDS for Oracle',
    tier: 'managed-cloud',
    hasSysdba: false,
    hasOsSqlnetAccess: false,
    usesRdsAdmin: true,
    usesDbmsCloudAdmin: false,
    hasCustomerDom0Access: false,
    readOnlyReplica: false,
    usesRestApiControlPlane: true,
    supportsRetentionComplianceLock: true,
    supportsRdsCustomMigrationSource: false,
    controlPlaneTools: ['aws-cli', 'rdsadmin.rdsadmin_util', 'terraform'],
    kmsProvider: 'AWS KMS (RDS Storage Encryption + Oracle TDE Option)',
    networkControlPlane: 'AWS VPC Security Group (Block :1521) + RDS SSL/NNE Option Group',
    emergencyIsoMethod:
      'aws ec2 revoke-security-group-ingress + rdsadmin.rdsadmin_util.disconnect/kill + ALTER USER ACCOUNT LOCK + AWS Backup Vault Lock',
  }),
  'oracle-db-at-aws': Object.freeze({
    id: 'oracle-db-at-aws',
    displayName: 'Oracle Database@AWS (ExaDB-D / ADB-D)',
    tier: 'multicloud',
    hasSysdba: true,
    hasOsSqlnetAccess: true,
    usesRdsAdmin: false,
    usesDbmsCloudAdmin: false,
    hasCustomerDom0Access: false,
    readOnlyReplica: false,
    usesRestApiControlPlane: true,
    supportsRetentionComplianceLock: true,
    supportsRdsCustomMigrationSource: false,
    controlPlaneTools: ['aws-odb', 'oci-cli', 'terraform', 'sqlplus'],
    kmsProvider: 'AWS KMS Single-Region CMEK (opt-in MRK) + OCI Vault',
    networkControlPlane: 'AWS VPC ODB Network (aws_odb_network) + Direct Interconnect + Security Group + TCPS',
    emergencyIsoMethod:
      'Revoke AWS ODB Network Security Group ingress + AWS KMS key grant revocation + RESTRICTED SESSION + TDE keystore close',
  }),
  'oracle-db-at-azure': Object.freeze({
    id: 'oracle-db-at-azure',
    displayName: 'Oracle Database@Azure (ExaDB-D / BaseDB)',
    tier: 'multicloud',
    hasSysdba: true,
    hasOsSqlnetAccess: true,
    usesRdsAdmin: false,
    usesDbmsCloudAdmin: false,
    hasCustomerDom0Access: false,
    readOnlyReplica: false,
    usesRestApiControlPlane: true,
    supportsRetentionComplianceLock: true,
    supportsRdsCustomMigrationSource: false,
    controlPlaneTools: ['az-cli', 'oci-cli', 'terraform', 'sqlplus'],
    kmsProvider: 'Azure Key Vault Managed HSM (Zero Public Endpoint)',
    networkControlPlane: 'Azure VNet Delegated Subnet + Per-VM Azure Arc + Private Link Scope + NSG',
    emergencyIsoMethod:
      'Azure NSG deny-all on delegated subnet + Managed HSM key disable + Azure Arc Defender isolate + TDE keystore close',
  }),
  'oracle-db-at-gcp': Object.freeze({
    id: 'oracle-db-at-gcp',
    displayName: 'Oracle Database@Google Cloud (ExaDB-D / BaseDB)',
    tier: 'multicloud',
    hasSysdba: true,
    hasOsSqlnetAccess: true,
    usesRdsAdmin: false,
    usesDbmsCloudAdmin: false,
    hasCustomerDom0Access: false,
    readOnlyReplica: false,
    usesRestApiControlPlane: true,
    supportsRetentionComplianceLock: true,
    supportsRdsCustomMigrationSource: false,
    controlPlaneTools: ['gcloud', 'oci-cli', 'terraform', 'sqlplus'],
    kmsProvider: 'Google Cloud KMS / Cloud EKM (CMEK)',
    networkControlPlane: 'GCP VPC ODB Network + Private Service Connect + VPC Firewall + VPC-SC',
    emergencyIsoMethod:
      'GCP VPC Firewall deny-all + Cloud EKM external key access revoke + RESTRICTED SESSION + TDE keystore close',
  }),
  'kubernetes-oraoperator': Object.freeze({
    id: 'kubernetes-oraoperator',
    displayName: 'Kubernetes Oracle AI Database Operator (OraOperator v2.3+)',
    tier: 'kubernetes',
    hasSysdba: true,
    hasOsSqlnetAccess: true,
    usesRdsAdmin: false,
    usesDbmsCloudAdmin: false,
    hasCustomerDom0Access: false,
    readOnlyReplica: false,
    usesRestApiControlPlane: true,
    supportsRetentionComplianceLock: false,
    supportsRdsCustomMigrationSource: false,
    controlPlaneTools: ['kubectl', 'helm', 'cert-manager'],
    kmsProvider: 'External Secrets Operator / HashiCorp Vault CSI / OKV (Zero Raw Git Secrets)',
    networkControlPlane: 'Kubernetes Default-Deny NetworkPolicy + WATCH_NAMESPACE RBAC + OraOperator v4 CRDs',
    emergencyIsoMethod:
      'kubectl apply default-deny NetworkPolicy + cordon/isolate Oracle pod + RESTRICTED SESSION + Vault CSI lease revoke',
  }),
  'hybrid-scif-hsm': Object.freeze({
    id: 'hybrid-scif-hsm',
    displayName: 'Air-Gapped Sovereign HSM / FIPS 140-3 Level 4 Enclave',
    tier: 'sovereign',
    hasSysdba: true,
    hasOsSqlnetAccess: true,
    usesRdsAdmin: false,
    usesDbmsCloudAdmin: false,
    hasCustomerDom0Access: true,
    readOnlyReplica: false,
    usesRestApiControlPlane: false,
    supportsRetentionComplianceLock: true,
    supportsRdsCustomMigrationSource: false,
    controlPlaneTools: ['sqlplus', 'lsnrctl', 'orapki', 'pkcs11-tool'],
    kmsProvider: 'Air-Gapped FIPS 140-3 Level 4 PKCS#11 HSM (CNSA 2.0)',
    networkControlPlane: 'Hardware Unidirectional Gateway + Air-Gapped VLAN + MACsec + ML-KEM TCPS',
    emergencyIsoMethod:
      'Hardware HSM lock slot + air-gap link drop + lsnrctl stop + TDE keystore close + WORM Compliance lock',
  }),

  // --- 8 New Enterprise Topologies (#13–#20) ---
  'globally-distributed-raft': Object.freeze({
    id: 'globally-distributed-raft',
    displayName: 'Oracle Globally Distributed AI Database (Sharding + RAFT Replication)',
    tier: 'distributed',
    hasSysdba: true,
    hasOsSqlnetAccess: true,
    usesRdsAdmin: false,
    usesDbmsCloudAdmin: false,
    hasCustomerDom0Access: true,
    readOnlyReplica: false,
    usesRestApiControlPlane: false,
    supportsRetentionComplianceLock: false,
    supportsRdsCustomMigrationSource: false,
    controlPlaneTools: ['gdsctl', 'sqlplus', 'lsnrctl'],
    kmsProvider: 'Synchronized Multi-Region OKV / Federated HSM Keystore',
    networkControlPlane: 'Shard Director (GSM) TCPS mTLS + GDSCTL VNCR + Encrypted RAFT Consensus Links',
    emergencyIsoMethod:
      'gdsctl stop gsm + isolate compromised shard director VLAN + defer RAFT replication unit + shard RESTRICTED SESSION',
  }),
  'true-cache': Object.freeze({
    id: 'true-cache',
    displayName: 'Oracle True Cache (In-Memory Read-Only Cache Tier)',
    tier: 'engineered',
    hasSysdba: true,
    hasOsSqlnetAccess: true,
    usesRdsAdmin: false,
    usesDbmsCloudAdmin: false,
    hasCustomerDom0Access: true,
    readOnlyReplica: true,
    usesRestApiControlPlane: false,
    supportsRetentionComplianceLock: false,
    supportsRdsCustomMigrationSource: false,
    controlPlaneTools: ['sqlplus', 'lsnrctl'],
    kmsProvider: 'Primary-Synchronized OKV / TDE Wallet (Zero Independent Write Keystore)',
    networkControlPlane: 'Primary-to-True-Cache TCPS ML-KEM Redo & Block-Fetch (FCH/RFS) Private VLAN',
    emergencyIsoMethod:
      'Stop True Cache listener + firewall isolate cache node + purge in-memory buffer cache via shutdown immediate (DDL stays on Primary)',
  }),
  'goldengate-xstream': Object.freeze({
    id: 'goldengate-xstream',
    displayName: 'Oracle GoldenGate Microservices (23ai/26ai) & XStream CDC',
    tier: 'replication',
    hasSysdba: false,
    hasOsSqlnetAccess: true,
    usesRdsAdmin: false,
    usesDbmsCloudAdmin: false,
    hasCustomerDom0Access: false,
    readOnlyReplica: false,
    usesRestApiControlPlane: true,
    supportsRetentionComplianceLock: false,
    supportsRdsCustomMigrationSource: false,
    controlPlaneTools: ['adminclient', 'oggca', 'curl-rest-v2'],
    kmsProvider: 'Oracle Key Vault (OKV) / OCI Vault MASTERKEY + ENCRYPTTRAIL AES256',
    networkControlPlane: 'mTLS Reverse Proxy (Eclipse Jetty CVE-2026-2332 shield) + Target-Initiated wss:// Distribution Paths',
    emergencyIsoMethod:
      'PATCH /services/v2/extracts stop + revoke Distribution/Receiver Certificate ACL + freeze XStream outbound server',
  }),
  'exadb-cc-opctl': Object.freeze({
    id: 'exadb-cc-opctl',
    displayName: 'Oracle Exadata Cloud@Customer (ExaDB-C@C X11M) + Operator Access Control',
    tier: 'engineered-cloud',
    hasSysdba: true,
    hasOsSqlnetAccess: true,
    usesRdsAdmin: false,
    usesDbmsCloudAdmin: false,
    hasCustomerDom0Access: false,
    readOnlyReplica: false,
    usesRestApiControlPlane: true,
    supportsRetentionComplianceLock: true,
    supportsRdsCustomMigrationSource: false,
    controlPlaneTools: ['oci-opctl', 'dbaascli', 'exacli', 'terraform'],
    kmsProvider: 'External Customer OKV / PKCS#11 HSM Split-Trust (Zero Oracle Operator Key Access)',
    networkControlPlane: '100 GbE RoCEv2 Isolated VLAN + Mandatory OCI Operator Access Control (OpCtl) Approval Gate',
    emergencyIsoMethod:
      'Revoke active OCI OpCtl Access Requests + Guest VM nftables drop :1521/:2484 + RESTRICTED SESSION + external OKV keystore close',
  }),
  'zdlra-cyber-vault': Object.freeze({
    id: 'zdlra-cyber-vault',
    displayName: 'Zero Data Loss Recovery Appliance (ZDLRA) & Air-Gapped Cyber Vault / IRE',
    tier: 'resilience',
    hasSysdba: false,
    hasOsSqlnetAccess: true,
    usesRdsAdmin: false,
    usesDbmsCloudAdmin: false,
    hasCustomerDom0Access: false,
    readOnlyReplica: false,
    usesRestApiControlPlane: true,
    supportsRetentionComplianceLock: true,
    supportsRdsCustomMigrationSource: false,
    controlPlaneTools: ['racli', 'rman', 'DBMS_RA'],
    kmsProvider: 'Air-Gapped IRE Oracle Key Vault (OKV) Mirror + RMAN AES256 Backup Encryption',
    networkControlPlane: 'Unidirectional / Pull-Window Cyber Vault Replication Link + Isolated IRE DNS/Identity Plane',
    emergencyIsoMethod:
      'Sever Cyber Vault replication window (air-gap seal) + verify COMPLIANCE retention lock + initiate IRE Clean-Room Restore Validation',
  }),
  'cman-dmz-proxy': Object.freeze({
    id: 'cman-dmz-proxy',
    displayName: 'Oracle Connection Manager (CMAN 26ai) & Traffic Director DMZ Proxy',
    tier: 'network-proxy',
    hasSysdba: false,
    hasOsSqlnetAccess: true,
    usesRdsAdmin: false,
    usesDbmsCloudAdmin: false,
    hasCustomerDom0Access: true,
    readOnlyReplica: false,
    usesRestApiControlPlane: false,
    supportsRetentionComplianceLock: false,
    supportsRdsCustomMigrationSource: false,
    controlPlaneTools: ['cmctl', 'orapki'],
    kmsProvider: 'Dedicated CMAN WALLET_LOCATION / FIPS 140-3 Hardware PKCS#11 Token',
    networkControlPlane: 'DMZ RULE_LIST + IP_RATE_INTERVAL/COUNT/BLOCK DoS Throttling + Frontend ML-KEM-1024 TLS 1.3',
    emergencyIsoMethod:
      'cmctl shutdown / switch RULE_LIST to deny-all + nftables drop DMZ ingress (zero DB DDL emitted on proxy tier)',
  }),
  'iceberg-vector-lakehouse': Object.freeze({
    id: 'iceberg-vector-lakehouse',
    displayName: 'Apache Iceberg AI Lakehouse (DBMS_DCAT / External VECTOR) & Federation',
    tier: 'lakehouse',
    hasSysdba: false,
    hasOsSqlnetAccess: false,
    usesRdsAdmin: false,
    usesDbmsCloudAdmin: true,
    hasCustomerDom0Access: false,
    readOnlyReplica: false,
    usesRestApiControlPlane: true,
    supportsRetentionComplianceLock: true,
    supportsRdsCustomMigrationSource: false,
    controlPlaneTools: ['DBMS_DCAT', 'DBMS_CLOUD', 'oci-cli'],
    kmsProvider: 'Object-Storage SSE-KMS CMEK + OCI Vault / External Catalog Short-Lived OAuth2 Tokens',
    networkControlPlane: 'HTTPS TLS 1.3 Iceberg REST Catalog (Polaris/Unity/Glue) + Strict DBA_HOST_ACES Egress Allowlist',
    emergencyIsoMethod:
      'Revoke DBA_CREDENTIALS catalog tokens + lock DBA_HOST_ACES egress + freeze Iceberg bucket Object Lock / WORM versioning',
  }),
  'oci-basedb-ocvs-ec2': Object.freeze({
    id: 'oci-basedb-ocvs-ec2',
    displayName: 'OCI BaseDB (VM/BM), Oracle Cloud VMware (OCVS) & AWS EC2 BYOL / RDS Custom 2027 Target',
    tier: 'cloud-iaas',
    hasSysdba: true,
    hasOsSqlnetAccess: true,
    usesRdsAdmin: false,
    usesDbmsCloudAdmin: false,
    hasCustomerDom0Access: true,
    readOnlyReplica: false,
    usesRestApiControlPlane: true,
    supportsRetentionComplianceLock: true,
    supportsRdsCustomMigrationSource: true,
    controlPlaneTools: ['oci-cli', 'aws-cli', 'terraform', 'ansible', 'dbaascli', 'sqlplus'],
    kmsProvider: 'OCI Vault HSM CMEK / AWS KMS Single-Region CMEK / OKV',
    networkControlPlane: 'Private VCN/VPC Subnet + NSG/SG TCPS :2484 Only + NSX-T Micro-Segmentation (OCVS) + IMDSv2 (EC2)',
    emergencyIsoMethod:
      'Cloud NSG/SG/NSX-T deny-all + RESTRICTED SESSION + TDE keystore close + WORM Backup Vault Lock verification',
  }),
});

/**
 * Canonical 15 first-class Oracle Database & Ecosystem CVE Registry
 * (4 verified baseline CVEs + 11 late-2026 verified CVEs, plus nested companion CVEs).
 * Note: Third-party Eclipse Jersey CVE-2025-12383 (Oracle VEX: vulnerable_code_not_in_execute_path)
 * was removed in v3.1.0 to eliminate misattribution to Oracle FPP/Grid Infrastructure.
 */
export const ORACLE_CVE_REGISTRY = Object.freeze({
  // --- 4 Verified Baseline CVEs ---
  'CVE-2026-71100': Object.freeze({
    id: 'CVE-2026-71100',
    published: '2026-08-18',
    cvss: 5.3,
    severity: 'MEDIUM',
    component: 'Oracle Database Server — RDBMS (via Oracle Net)',
    affectedVersions: ['19c', '21c', '23ai', '26ai'],
    companionCves: [],
    summary:
      'Unauthenticated improper access control / information disclosure in the RDBMS component over Oracle Net affecting 19.3–19.32, 21.3–21.23, and 23.4.0–23.26.3 (Aug 2026 CSPU).',
    remediation:
      'Apply Oracle RU >= 19.33 / 21.24 / 23.26.4 (+ Dec 2026 CSPU overlay), disable plaintext TCP port 1521, enforce TCPS TLS 1.3 with TLS_CLIENT_AUTHENTICATION=TRUE, TCP.VALIDNODE_CHECKING=YES, and SEC_RETURN_SERVER_RELEASE_BANNER=FALSE.',
  }),
  'CVE-2026-114857': Object.freeze({
    id: 'CVE-2026-114857',
    published: '2026-11',
    cvss: 8.8,
    severity: 'CRITICAL',
    component: 'Oracle REST Data Services (ORDS) PL/SQL Gateway',
    affectedVersions: ['19c', '21c', '23ai', '26ai'],
    companionCves: [],
    summary:
      'High-impact ORDS PL/SQL Gateway takeover allowing arbitrary PL/SQL procedure execution and database privilege escalation when legacy gateway mode is enabled.',
    remediation:
      'Immediately set plsql.gateway.mode=disabled in ORDS pool.xml/settings.xml, enforce OAuth2/JWT authentication, restrict CORS origins, and apply the Nov 2026+ ORDS security patch.',
  }),
  'CVE-2025-9230': Object.freeze({
    id: 'CVE-2025-9230',
    published: '2025-09',
    cvss: 7.4,
    severity: 'HIGH',
    component: 'OpenSSL (Bundled TLS / Wallet Crypto Provider)',
    affectedVersions: ['11g', '12c', '18c', '19c', '21c', '23ai'],
    companionCves: [],
    summary:
      'OpenSSL out-of-bounds read/write in password-based CMS/PKCS encryption affecting unpatched Oracle TLS/wallet distributions.',
    remediation:
      'Upgrade to Oracle RU containing OpenSSL 3.5+ PQC-hardened libraries (19.33+Dec2026CSPU / 23.26.4+Dec2026CSPU) and migrate legacy PKCS#12 3DES PBE wallets to AES-256 PBES2.',
  }),
  'CVE-2012-1675': Object.freeze({
    id: 'CVE-2012-1675',
    published: '2012-04',
    cvss: 7.5,
    severity: 'CRITICAL',
    component: 'Oracle TNS Listener Remote Registration',
    affectedVersions: ['11g', '12c', '18c', '19c', '21c', '23ai', '26ai'],
    companionCves: [],
    summary:
      'TNS Listener Poisoning allowing remote unauthenticated attackers to register rogue database instances and intercept credentials/queries.',
    remediation:
      'Configure VALID_NODE_CHECKING_REGISTRATION_<LISTENER>=SUBNET (or LOCAL) on 12c–26ai, or COST SECURE_REGISTER_<LISTENER>=(IPC) on 11g.',
  }),

  // --- 11 Late-2026 Verified First-Class CVEs (Oct–Dec 2026 CPU / CSPU / Security Alerts) ---
  'CVE-2026-127506': Object.freeze({
    id: 'CVE-2026-127506',
    published: '2026-12-15',
    cvss: 9.9,
    severity: 'CRITICAL',
    component: 'Oracle Database Server — Oracle Text over Oracle Net',
    affectedVersions: ['19c', '21c', '23ai', '26ai'],
    companionCves: ['CVE-2026-114819'],
    summary:
      'CVSS 9.9 scope-changing takeover of Oracle Text over Oracle Net requiring only CREATE SESSION privilege; affects bare 19.3–19.33, 21.3–21.24, and 23.4.0–23.26.4 lacking the Dec 15 2026 CSPU overlay (MOS KB942841).',
    remediation:
      'Immediately apply the Dec 15 2026 CSPU overlay on top of RU 19.33 / 21.24 / 23.26.4 (MOS KB942841), restrict Oracle Text CTXSYS access, and enforce TCPS mTLS + SQL Firewall.',
  }),
  'CVE-2026-127507': Object.freeze({
    id: 'CVE-2026-127507',
    published: '2026-12-15',
    cvss: 9.8,
    severity: 'CRITICAL',
    component: 'Oracle Database Server — XML Database (XDB) ("Oracle24Shell")',
    affectedVersions: ['11g', '12c', '18c', '19c', '21c', '23ai', '26ai'],
    companionCves: ['CVE-2026-127508'],
    summary:
      '24-year-old pre-authentication RCE in Oracle XML Database (XDB) reachable via HTTPS or TCP :1521 listener using PRESENTATION=HTTP/HTTPS with SESSION=RAW. Affects 19.3–19.32, 21.3–21.24, 23.4.0–23.26.3, and EOL 11g–18c (already fixed in Oct 2026 RUs 19.33 & 23.26.4; Dec 15 2026 CSPU also fixes companion CVE-2026-127508 on 23.26.4 and CVE-2026-127507 on 21.24).',
    remediation:
      'Upgrade to 19.33 / 23.26.4 (fixes CVE-2026-127507) + Dec 15 2026 CSPU overlay (fixes 21.24 + CVE-2026-127506/127508 per MOS KB942841), remove XDB HTTP/HTTPS DISPATCHERS, disable DBMS_XDB_CONFIG HTTP/HTTPS ports, and block plaintext :1521.',
  }),
  'CVE-2026-75803': Object.freeze({
    id: 'CVE-2026-75803',
    published: '2026-08-25',
    cvss: 9.1,
    severity: 'CRITICAL',
    component: 'Oracle Database Server & Client — Bundled OpenSSL (ChaCha20-Poly1305 / AES-OCB)',
    affectedVersions: ['19c', '21c', '23ai', '26ai'],
    companionCves: [],
    summary:
      'Critical OpenSSL ChaCha20-Poly1305 and AES-OCB empty-ciphertext decryption vulnerability (NVD CVSS 9.1, published Aug 25 2026; addressed in Oracle Oct 2026 CPU) affecting both Oracle Database Server (19.3–19.32, 21.3–21.23, 23.4.0–23.26.3) and client-only Instant Client/OCI installations.',
    remediation:
      'Patch both database servers and all client/mid-tier Oracle Homes to Oct/Dec 2026 CPU/CSPU (19.33+Dec2026CSPU / 23.26.4+Dec2026CSPU) with patched OpenSSL 3.5+ provider.',
  }),
  'CVE-2026-101521': Object.freeze({
    id: 'CVE-2026-101521',
    published: '2026-10-20',
    cvss: 9.8,
    severity: 'CRITICAL',
    component: 'Oracle APEX (HTTPS Application Express Tier)',
    affectedVersions: ['19c', '21c', '23ai', '26ai'],
    companionCves: [],
    summary:
      'Unauthenticated remote takeover of Oracle APEX over HTTPS (AV:N/AC:L/PR:N/UI:N) affecting APEX 24.1.0–24.1.21, 24.2.0–24.2.20, and 26.1.0–26.1.4.',
    remediation:
      'Apply the October 2026 APEX Patch Set Exception / upgrade to APEX 24.1.22+, 24.2.21+, or 26.1.5+ / 26.2+, enforce OAuth2 OBO, and isolate ORDS/APEX management paths.',
  }),
  'CVE-2026-127505': Object.freeze({
    id: 'CVE-2026-127505',
    published: '2026-12-15',
    cvss: 9.1,
    severity: 'CRITICAL',
    component: 'Oracle Autonomous Database Serverless (ADBS Docker Image)',
    affectedVersions: ['26ai'],
    companionCves: [],
    summary:
      'Scope-changing takeover of Oracle Autonomous Database Serverless (ADBS) Docker Image (26.9.4.1-26ai and 26.9.4.2) over Oracle Net disclosed in the Dec 15 2026 CSPU.',
    remediation:
      'Pull and redeploy patched ADBS container images (> 26.9.4.2 with Dec 15 2026 CSPU) and restrict container Oracle Net ingress via default-deny NetworkPolicy and mTLS.',
  }),
  'CVE-2026-91403': Object.freeze({
    id: 'CVE-2026-91403',
    published: '2026-10-21',
    cvss: 9.1,
    severity: 'CRITICAL',
    component: 'Oracle RDBMS Java / Java SE / GraalVM (eMudhra Intermediate CA Distrust)',
    affectedVersions: ['11g', '12c', '18c', '19c', '21c', '23ai', '26ai'],
    companionCves: [],
    summary:
      'Security Alert distrusting compromised eMudhra intermediate CA certificates across Oracle JDK/RDBMS trust stores; superseded 3 days later by full root removal (CVE-2026-114820).',
    remediation:
      'Verify full root CA removal per CVE-2026-114820 across all ORACLE_HOME JDK cacerts, ORDS/OEM/AHF JVMs, and Oracle wallets — never stop at intermediate-only CVE-2026-91403 remediation.',
  }),
  'CVE-2026-114820': Object.freeze({
    id: 'CVE-2026-114820',
    published: '2026-10-24',
    cvss: 8.1,
    severity: 'CRITICAL',
    component: 'Oracle RDBMS Java / Oracle Wallets (eMudhra Root CA Removal)',
    affectedVersions: ['11g', '12c', '18c', '19c', '21c', '23ai', '26ai'],
    companionCves: [],
    summary:
      'Full removal of compromised eMudhra / emSign root CA certificates from Oracle RDBMS Java trust stores and wallet bundles after intermediate-only distrust was bypassed.',
    remediation:
      'Audit all JKS/PKCS12 cacerts and Oracle wallets with trust-scan, purge eMudhra/emSign roots via keytool -delete / orapki wallet remove -trusted_cert, and pin private SPKI roots.',
  }),
  'CVE-2026-91517': Object.freeze({
    id: 'CVE-2026-91517',
    published: '2026-10-20',
    cvss: 8.0,
    severity: 'HIGH',
    component: 'Oracle Enterprise Manager Management Pack for GoldenGate (13.4–13.5)',
    affectedVersions: ['19c', '21c', '23ai', '26ai'],
    companionCves: ['CVE-2026-45205'],
    summary:
      'Control-plane compromise in EM Management Pack for GoldenGate (13.4.1.0.1–13.5.2.0.6, CVSS 8.0). Note: bundled companion CVE-2026-45205 is a lower-severity third-party Apache Commons Configuration 2.2–2.14 cyclic YAML StackOverflowError DoS (CWE-674, CVSS 5.3 MEDIUM, May 2026) affecting GoldenGate Stream Analytics.',
    remediation:
      'Apply Oct 2026 CPU to OEM / EM GoldenGate plugin, upgrade Apache Commons Configuration >= 2.15.0 in Stream Analytics, upgrade to OEM 24ai (24.1+) with TLS 1.3 mTLS, and isolate management VLANs.',
  }),
  'CVE-2026-101452': Object.freeze({
    id: 'CVE-2026-101452',
    published: '2026-10-20',
    cvss: 7.8,
    severity: 'HIGH',
    component: 'Oracle Autonomous Health Framework (AHF 26.3–26.8 — Instant Diagnostic Replay)',
    affectedVersions: ['11g', '12c', '18c', '19c', '21c', '23ai', '26ai'],
    companionCves: [],
    summary:
      'Local low-privilege takeover in AHF Instant Diagnostic Replay running under root-privileged oracle-tfa.service across Linux, RAC, and Exadata nodes.',
    remediation:
      'Upgrade AHF >= 26.9, revoke unnecessary non-root tfactl access roles (platinum, privileged-compliance-checks), and confine oracle-tfa.service via systemd drop-in or non-root mode.',
  }),
  'CVE-2026-101478': Object.freeze({
    id: 'CVE-2026-101478',
    published: '2026-10-20',
    cvss: 7.8,
    severity: 'HIGH',
    component: 'Oracle Autonomous Health Framework (AHF — Trace File Analyzer)',
    affectedVersions: ['11g', '12c', '18c', '19c', '21c', '23ai', '26ai'],
    companionCves: [],
    summary:
      'Local privilege escalation in Trace File Analyzer (TFA) allowing a low-privileged local user to escalate via root-privileged TFA IPC/file handling.',
    remediation:
      'Upgrade AHF >= 26.9 immediately, prune tfactl access lsusers allowlists, and apply strict root-daemon filesystem confinement.',
  }),
  'CVE-2026-2332': Object.freeze({
    id: 'CVE-2026-2332',
    published: '2026-10-20',
    cvss: 7.5,
    severity: 'HIGH',
    component: 'Oracle GoldenGate Microservices (Eclipse Jetty HTTP Engine)',
    affectedVersions: ['19c', '21c', '23ai', '26ai'],
    companionCves: [],
    summary:
      'HTTP request smuggling in bundled Eclipse Jetty affecting GoldenGate Microservices REST, Admin, Distribution, and Receiver endpoints (19.1–19.32, 21.3–21.23, 23.4–23.26.3).',
    remediation:
      'Apply Oct 2026 GoldenGate RU, front Microservices with strict mTLS reverse proxy normalizing HTTP/1.1 headers, enforce Certificate ACLs, and use Target-Initiated wss:// paths.',
  }),
});

/**
 * Canonical 14-framework global compliance & regulatory mapping registry
 * (10 preserved v2.0 frameworks + 4 late-2026 standards).
 */
export const COMPLIANCE_FRAMEWORKS = Object.freeze({
  'CIS-ORACLE-19C-2.0.0': Object.freeze({
    id: 'CIS-ORACLE-19C-2.0.0',
    name: 'CIS Oracle Database 19c Benchmark v2.0.0',
    jurisdiction: 'Global',
    focus: 'Oracle 19c listener, authentication, profiles, privileges, auditing, encryption',
  }),
  'CIS-ORACLE-26AI-1.0.0': Object.freeze({
    id: 'CIS-ORACLE-26AI-1.0.0',
    name: 'CIS Oracle Database 26ai Benchmark v1.0.0 (Dec 2026 / DBSAT 26.1)',
    jurisdiction: 'Global',
    focus: '26ai mandatory multitenant PDB Lockdown, SQL Firewall, Deep Data Security, MLE JS/Wasm, CMAN 26ai, TLS 1.3 PQC',
  }),
  'CIS-OCI-3.1.0': Object.freeze({
    id: 'CIS-OCI-3.1.0',
    name: 'CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.0',
    jurisdiction: 'Global / Cloud',
    focus: 'OCI ADB mTLS, Private Endpoints, OCI Vault CMEK, BaseDB/ExaDB-C@C OpCtl, VCN ACLs, Data Safe',
  }),
  'DISA-STIG-ORACLE': Object.freeze({
    id: 'DISA-STIG-ORACLE',
    name: 'DISA STIG Oracle Database 19c / 23ai / 26ai',
    jurisdiction: 'US Federal',
    focus: 'FIPS 140-3 encryption (zero 3DES), strict STIG password policies, mandatory auditing, least privilege',
  }),
  'NSA-CNSA-2.0': Object.freeze({
    id: 'NSA-CNSA-2.0',
    name: 'NSA CNSA 2.0 Post-Quantum Cryptographic Suite',
    jurisdiction: 'US / Global PQC Standard',
    focus: 'ML-KEM-1024 (FIPS 203), ML-DSA-87 (FIPS 204), SLH-DSA-256s (FIPS 205), AES-256 / AES-256-XTS, SHA-384 / SHA-512',
  }),
  'EU-DORA': Object.freeze({
    id: 'EU-DORA',
    name: 'EU Digital Operational Resilience Act (Regulation (EU) 2022/2554)',
    jurisdiction: 'European Union',
    focus: 'ICT cryptographic resilience, Art. 11/12 clean-room restore proof, ZDLRA immutable vault, third-party cloud governance',
  }),
  'EU-NIS2': Object.freeze({
    id: 'EU-NIS2',
    name: 'EU NIS2 Directive (Directive (EU) 2022/2555)',
    jurisdiction: 'European Union',
    focus: 'State-of-the-art PQC encryption, supply-chain security, Dec 2026 CSPU remediation, incident isolation',
  }),
  'EU-CRA-2027': Object.freeze({
    id: 'EU-CRA-2027',
    name: 'EU Cyber Resilience Act (Regulation (EU) 2024/2847 — 2026/2027 Mandate)',
    jurisdiction: 'European Union',
    focus: 'Mandatory vulnerability disclosure, CycloneDX 1.6 SBOM/DB-CBOM provenance, cryptographically signed security attestations',
  }),
  'GDPR-ART-32': Object.freeze({
    id: 'GDPR-ART-32',
    name: 'EU GDPR Articles 32 & 44–49 (Security of Processing & Cross-Border Residency)',
    jurisdiction: 'European Union',
    focus: 'Pseudonymization, encryption at rest/in transit, VPD/DeepSec tenant isolation, sovereign residency fencing',
  }),
  'OWASP-LLM09-2026': Object.freeze({
    id: 'OWASP-LLM09-2026',
    name: 'OWASP Top 10 for LLM Applications — LLM09:2026 Vector & Embedding Weaknesses',
    jurisdiction: 'Global AI Security',
    focus: 'Embedding inversion defense, HNSW/PQ-HNSW cross-tenant isolation, GraphRAG ACL closure, Iceberg external VECTOR guard',
  }),
  'OWASP-AGENTIC-2026': Object.freeze({
    id: 'OWASP-AGENTIC-2026',
    name: 'OWASP Agentic AI Top 10 (2026) — Memory Poisoning & MCP Privilege Escalation',
    jurisdiction: 'Global AI Security',
    focus: 'OAuth2 OBO identity propagation, Deep Data Security silent-fallback prevention, MCP blast-radius budgets, SQL Firewall',
  }),
  'PCI-DSS-4.0': Object.freeze({
    id: 'PCI-DSS-4.0',
    name: 'Payment Card Industry Data Security Standard v4.0 / v4.0.1',
    jurisdiction: 'Global Payments',
    focus: 'Strong cryptography (TLS 1.3 / AES-256), key management, MFA/strong auth, immutable audit trails',
  }),
  HIPAA: Object.freeze({
    id: 'HIPAA',
    name: 'HIPAA Security Rule (45 CFR § 164.312)',
    jurisdiction: 'United States Healthcare',
    focus: 'ePHI encryption at rest & in transit, access controls, audit logging, integrity controls',
  }),
  SOX: Object.freeze({
    id: 'SOX',
    name: 'Sarbanes-Oxley Act Section 404 (ITGC)',
    jurisdiction: 'United States Financial',
    focus: 'Separation of duties, CBAC/privileged access auditing, pre-flight change control, tamper-evident ledgers',
  }),
});

/**
 * Build the canonical SYZ-ORACLE-SHIELD v3.0 JSON URI envelope (Lock #1).
 * Shared uniformly across all 7 v3.0 ESM modules and CLI subcommands.
 *
 * @param {string} subcommand
 * @param {Record<string, unknown>} target
 * @param {Record<string, unknown>} summary
 * @param {Array<Record<string, unknown>>} [findings]
 * @param {Record<string, unknown>} [artifacts]
 * @param {Array<string | Record<string, unknown>>} [warnings]
 */
export function buildV3Envelope(
  subcommand,
  target = {},
  summary = {},
  findings = [],
  artifacts = {},
  warnings = []
) {
  const slug = String(subcommand || 'audit')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, '-');
  return {
    schema: `${V3_SCHEMA_BASE_URI}/${slug}`,
    tool: `${PACKAGE_NAME}@${PACKAGE_VERSION}`,
    generatedAt: new Date().toISOString(),
    target,
    summary,
    findings: Array.isArray(findings) ? findings : [],
    artifacts: artifacts && typeof artifacts === 'object' ? artifacts : {},
    warnings: Array.isArray(warnings) ? warnings : [],
  };
}

/**
 * Retrieve a validated Oracle version descriptor.
 * @param {string} versionId
 */
export function getOracleVersion(versionId) {
  const key = String(versionId || '').trim().toLowerCase();
  const entry = ORACLE_VERSIONS[key];
  if (!entry) {
    throw new Error(
      `Unsupported Oracle version "${versionId}". Supported versions: ${Object.keys(ORACLE_VERSIONS).join(', ')}`
    );
  }
  return entry;
}

/**
 * Retrieve a validated deployment topology descriptor.
 * @param {string} topologyId
 */
export function getDeploymentTopology(topologyId) {
  const key = String(topologyId || '').trim().toLowerCase();
  const entry = DEPLOYMENT_TOPOLOGIES[key];
  if (!entry) {
    throw new Error(
      `Unsupported deployment topology "${topologyId}". Supported topologies: ${Object.keys(DEPLOYMENT_TOPOLOGIES).join(', ')}`
    );
  }
  return entry;
}

/**
 * List all supported Oracle versions (7).
 */
export function listOracleVersions() {
  return Object.values(ORACLE_VERSIONS);
}

/**
 * List all supported deployment topologies (20).
 */
export function listDeploymentTopologies() {
  return Object.values(DEPLOYMENT_TOPOLOGIES);
}

/**
 * List all first-class tracked Oracle CVEs (16).
 */
export function listOracleCves() {
  return Object.values(ORACLE_CVE_REGISTRY);
}

/**
 * List all supported global compliance frameworks (14).
 */
export function listComplianceFrameworks() {
  return Object.values(COMPLIANCE_FRAMEWORKS);
}

/**
 * Compare dotted Oracle Release Update version strings (e.g. "19.32" vs "19.33" or "23.26.3" vs "23.26.4").
 * @param {string} a
 * @param {string} b
 * @returns {number} -1 if a < b, 0 if equal, 1 if a > b
 */
export function compareRuVersion(a, b) {
  const pa = String(a || '0')
    .split('.')
    .map((n) => parseInt(n, 10) || 0);
  const pb = String(b || '0')
    .split('.')
    .map((n) => parseInt(n, 10) || 0);
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i += 1) {
    const va = pa[i] ?? 0;
    const vb = pb[i] ?? 0;
    if (va < vb) return -1;
    if (va > vb) return 1;
  }
  return 0;
}

/**
 * Evaluate whether an Oracle RU string + Dec 15 2026 CSPU flag meets the safe baseline
 * (bare 19.33 / 21.24 / 23.26.4 without Dec 2026 CSPU overlay still fails due to CVE-2026-127506 9.9).
 * @param {string} versionId
 * @param {string} ruVersion
 * @param {boolean} [dec2026CspuApplied]
 */
export function isDec2026CspuCompliant(versionId, ruVersion, dec2026CspuApplied = false) {
  const ver = getOracleVersion(versionId);
  if (!ver.requiresDec2026Cspu) {
    return { compliant: false, reason: `Version ${ver.id} is EOL/Sustaining and requires LEGACY-AIRBAG + upgrade.` };
  }
  const minRu = ver.id === '19c' ? '19.33' : ver.id === '21c' ? '21.24' : '23.26.4';
  if (compareRuVersion(ruVersion, minRu) < 0) {
    return {
      compliant: false,
      reason: `Release Update ${ruVersion || 'unknown'} is below minimum safe RU ${minRu} (exposed to CVE-2026-127507 9.8 & CVE-2026-127506 9.9).`,
    };
  }
  if (!dec2026CspuApplied) {
    return {
      compliant: false,
      reason: `Bare RU ${ruVersion} lacks the Dec 15 2026 CSPU overlay (MOS KB942841), remaining exposed to CVE-2026-127506 (CVSS 9.9 Oracle Text).`,
    };
  }
  return { compliant: true, reason: `Meets ${ver.minSafePatchBaseline} baseline.` };
}
