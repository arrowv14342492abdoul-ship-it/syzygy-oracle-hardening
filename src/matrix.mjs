/**
 * @fileoverview Canonical Oracle Database version capability matrix (11g–26ai),
 * 12-topology production deployment constraint registry, active Oracle CVE registry,
 * and global regulatory/compliance framework definitions.
 *
 * Zero external dependencies — pure Node.js ESM.
 * Copyright 2026 Syzygy Holdings B.V. (Standalone EU Entity) & Syzygy Defense, Inc. (Standalone US Entity).
 * Licensed under the Apache License, Version 2.0.
 */

export const PACKAGE_NAME = '@syzygy-pqc/oracle-hardening';
export const PACKAGE_VERSION = '2.0.0';
export const PACKAGE_AUTHOR =
  'Syzygy Holdings B.V. (Standalone EU Entity) & Syzygy Defense, Inc. (Standalone US Entity)';

export const SEVERITY_LEVELS = Object.freeze(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']);

export const SEVERITY_RANK = Object.freeze({
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
  INFO: 0,
});

export const RULE_CATEGORIES = Object.freeze([
  'PQC-HNDL-RADAR',
  'NETWORK-TNS',
  'AUTH-PRIVILEGES',
  'AUDITING-WORM',
  'AI-VECTOR-SHIELD',
  'CLOUD-MULTICLOUD',
  'ENGINEERED-K8S',
  'EMERGENCY-PAC',
]);

/**
 * Canonical 7-version Oracle Database security & cryptographic capability matrix.
 */
export const ORACLE_VERSIONS = Object.freeze({
  '11g': Object.freeze({
    id: '11g',
    displayName: 'Oracle Database 11g Release 2 (11.2.0.4)',
    numericMajor: 11,
    releaseTrack: 'Legacy Sustaining Support',
    supportsUnifiedAudit: false,
    supportsPdbLockdown: false,
    supportsBlockchainTables: false,
    supportsSqlFirewall: false,
    supportsSchemaPrivileges: false,
    supportsAiVector: false,
    supportsTls13Pqc: false,
    supportsMlDsaCerts: false,
    supportsAes256XtsTde: false,
    supportsWalletRoot: false,
    supportsVncr: false,
    supportsSchemaOnlyAccounts: false,
    maxPasswordBytes: 30,
    pqcMinRu: null,
    minAllowedLogonVersion: '11',
    auditMode: 'TRADITIONAL',
    tdeCipherDefault: 'AES256',
    pqcMitigationStrategy:
      'Terminate FIPS 203 ML-KEM-1024 TLS 1.3 at an adjacent PQC-capable reverse proxy/enclave and schedule upgrade to 19c (RU >= 19.32) or 26ai.',
  }),
  '12c': Object.freeze({
    id: '12c',
    displayName: 'Oracle Database 12c Release 2 (12.2.0.1)',
    numericMajor: 12,
    releaseTrack: 'Sustaining Support',
    supportsUnifiedAudit: true,
    supportsPdbLockdown: true,
    supportsBlockchainTables: false,
    supportsSqlFirewall: false,
    supportsSchemaPrivileges: false,
    supportsAiVector: false,
    supportsTls13Pqc: false,
    supportsMlDsaCerts: false,
    supportsAes256XtsTde: false,
    supportsWalletRoot: false,
    supportsVncr: true,
    supportsSchemaOnlyAccounts: false,
    maxPasswordBytes: 30,
    pqcMinRu: null,
    minAllowedLogonVersion: '12a',
    auditMode: 'UNIFIED',
    tdeCipherDefault: 'AES256',
    pqcMitigationStrategy:
      'Enforce TLS 1.2 AES-256-GCM behind a CNSA 2.0 ML-KEM perimeter tunnel and plan direct migration to 19c (RU >= 19.32) or 26ai.',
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
    supportsWalletRoot: true,
    supportsVncr: true,
    supportsSchemaOnlyAccounts: true,
    maxPasswordBytes: 30,
    pqcMinRu: null,
    minAllowedLogonVersion: '12a',
    auditMode: 'UNIFIED',
    tdeCipherDefault: 'AES256',
    pqcMitigationStrategy:
      'Migrate WALLET_LOCATION to WALLET_ROOT and upgrade to 19c (RU >= 19.32) or 26ai for native TLS 1.3 ML-KEM support.',
  }),
  '19c': Object.freeze({
    id: '19c',
    displayName: 'Oracle Database 19c Long-Term Release (RU 19.32+ PQC)',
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
    supportsWalletRoot: true,
    supportsVncr: true,
    supportsSchemaOnlyAccounts: true,
    maxPasswordBytes: 30,
    pqcMinRu: '19.32',
    minAllowedLogonVersion: '12a',
    auditMode: 'UNIFIED',
    tdeCipherDefault: 'AES256',
    pqcMitigationStrategy:
      'Apply Release Update >= 19.32, enforce WALLET_ROOT, TLS_VERSION=1.3, TLS_KEY_EXCHANGE_GROUPS=hybrid|ml-kem, TLS_AES_256_GCM_SHA384, and AES256 TDE.',
  }),
  '21c': Object.freeze({
    id: '21c',
    displayName: 'Oracle Database 21c Innovation Release',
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
    supportsWalletRoot: true,
    supportsVncr: true,
    supportsSchemaOnlyAccounts: true,
    maxPasswordBytes: 30,
    pqcMinRu: null,
    minAllowedLogonVersion: '12a',
    auditMode: 'UNIFIED',
    tdeCipherDefault: 'AES256',
    pqcMitigationStrategy:
      'Leverage SHA2_512 Blockchain Tables and upgrade to 23ai/26ai for native ML-KEM-1024, ML-DSA-87, and SQL Firewall.',
  }),
  '23ai': Object.freeze({
    id: '23ai',
    displayName: 'Oracle Database 23ai Long-Term Release',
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
    supportsAes256XtsTde: false,
    supportsWalletRoot: true,
    supportsVncr: true,
    supportsSchemaOnlyAccounts: true,
    maxPasswordBytes: 1024,
    pqcMinRu: '23.26',
    minAllowedLogonVersion: '12a',
    auditMode: 'UNIFIED',
    tdeCipherDefault: 'AES256',
    pqcMitigationStrategy:
      'Apply RU >= 23.26 (or transition to 26ai RU 26.0+), enforce TLS 1.3 hybrid ML-KEM, DBMS_SQL_FIREWALL allow-list blocking, and AI-VECTOR-SHIELD.',
  }),
  '26ai': Object.freeze({
    id: '26ai',
    displayName: 'Oracle AI Database 26ai (Native CNSA 2.0 PQC & AES-256-XTS)',
    numericMajor: 26,
    releaseTrack: 'Long-Term Support (Current LTS)',
    supportsUnifiedAudit: true,
    supportsPdbLockdown: true,
    supportsBlockchainTables: true,
    supportsSqlFirewall: true,
    supportsSchemaPrivileges: true,
    supportsAiVector: true,
    supportsTls13Pqc: true,
    supportsMlDsaCerts: true,
    supportsAes256XtsTde: true,
    supportsWalletRoot: true,
    supportsVncr: true,
    supportsSchemaOnlyAccounts: true,
    maxPasswordBytes: 1024,
    pqcMinRu: '26.0',
    minAllowedLogonVersion: '12a',
    auditMode: 'UNIFIED',
    tdeCipherDefault: 'AES-256-XTS',
    pqcMitigationStrategy:
      'Enforce native TLS 1.3 ML-KEM-1024 / hybrid groups, ML-DSA-87 certificates, AES-256-XTS TDE, 1024-byte passphrases, DBMS_SQL_FIREWALL, and AI-VECTOR-SHIELD.',
  }),
});

/**
 * Canonical 12-topology production deployment constraint matrix.
 * TOPO-GUARD enforces these constraints to guarantee zero illegal SYSDBA or OS sqlnet.ora leaks.
 */
export const DEPLOYMENT_TOPOLOGIES = Object.freeze({
  'onprem-linux': Object.freeze({
    id: 'onprem-linux',
    displayName: 'On-Premises Linux (OEL / RHEL)',
    tier: 'self-managed',
    hasSysdba: true,
    hasOsSqlnetAccess: true,
    usesRdsAdmin: false,
    usesDbmsCloudAdmin: false,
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
    kmsProvider: 'Synchronized OKV Primary-Standby TDE Keystore',
    networkControlPlane: 'TCPS Mutual-TLS Redo Transport VLAN + Data Guard Broker',
    emergencyIsoMethod:
      'dgmgrl defer log_archive_dest_2 to preserve clean standby, firewall isolate primary, close primary TDE keystore',
  }),
  'exadata-exascale': Object.freeze({
    id: 'exadata-exascale',
    displayName: 'Oracle Exadata / Exascale',
    tier: 'engineered',
    hasSysdba: true,
    hasOsSqlnetAccess: true,
    usesRdsAdmin: false,
    usesDbmsCloudAdmin: false,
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
    kmsProvider: 'AWS KMS (RDS Storage Encryption + Oracle TDE Option)',
    networkControlPlane: 'AWS VPC Security Group (Block :1521) + RDS SSL/NNE Option Group',
    emergencyIsoMethod:
      'aws ec2 revoke-security-group-ingress + rdsadmin.rdsadmin_util.disconnect/kill + ALTER USER ACCOUNT LOCK + RDS snapshot lock',
  }),
  'oracle-db-at-aws': Object.freeze({
    id: 'oracle-db-at-aws',
    displayName: 'Oracle Database@AWS (Exadata / BaseDB)',
    tier: 'multicloud',
    hasSysdba: true,
    hasOsSqlnetAccess: true,
    usesRdsAdmin: false,
    usesDbmsCloudAdmin: false,
    kmsProvider: 'AWS KMS Multi-Region IAM Key + OCI Vault',
    networkControlPlane: 'AWS VPC ODB Network + Direct Interconnect + Security Group + TCPS',
    emergencyIsoMethod:
      'Revoke AWS ODB Network Security Group ingress + AWS KMS key grant revocation + RESTRICTED SESSION + TDE keystore close',
  }),
  'oracle-db-at-azure': Object.freeze({
    id: 'oracle-db-at-azure',
    displayName: 'Oracle Database@Azure (Exadata / BaseDB)',
    tier: 'multicloud',
    hasSysdba: true,
    hasOsSqlnetAccess: true,
    usesRdsAdmin: false,
    usesDbmsCloudAdmin: false,
    kmsProvider: 'Azure Key Vault Managed HSM (Zero Public Endpoint)',
    networkControlPlane: 'Azure VNet Delegated Subnet + Per-VM Azure Arc + Private Link Scope + NSG',
    emergencyIsoMethod:
      'Azure NSG deny-all on delegated subnet + Managed HSM key disable + Azure Arc Defender isolate + TDE keystore close',
  }),
  'oracle-db-at-gcp': Object.freeze({
    id: 'oracle-db-at-gcp',
    displayName: 'Oracle Database@Google Cloud (Exadata / BaseDB)',
    tier: 'multicloud',
    hasSysdba: true,
    hasOsSqlnetAccess: true,
    usesRdsAdmin: false,
    usesDbmsCloudAdmin: false,
    kmsProvider: 'Google Cloud KMS / Cloud EKM (CMEK)',
    networkControlPlane: 'GCP VPC ODB Network + Private Service Connect + VPC Firewall + VPC-SC',
    emergencyIsoMethod:
      'GCP VPC Firewall deny-all + Cloud EKM external key access revoke + RESTRICTED SESSION + TDE keystore close',
  }),
  'kubernetes-oraoperator': Object.freeze({
    id: 'kubernetes-oraoperator',
    displayName: 'Kubernetes Oracle Database Operator (OraOperator v2.2+)',
    tier: 'kubernetes',
    hasSysdba: true,
    hasOsSqlnetAccess: true,
    usesRdsAdmin: false,
    usesDbmsCloudAdmin: false,
    kmsProvider: 'External Secrets Operator / HashiCorp Vault CSI / OKV (Zero Raw Git Secrets)',
    networkControlPlane: 'Kubernetes Default-Deny NetworkPolicy + OraOperator spec.security.tcps',
    emergencyIsoMethod:
      'kubectl apply default-deny NetworkPolicy + cordon/isolate Oracle pod + RESTRICTED SESSION + Vault CSI lease revoke',
  }),
  'hybrid-scif-hsm': Object.freeze({
    id: 'hybrid-scif-hsm',
    displayName: 'Hybrid Air-Gapped SCIF / FIPS 140-3 Level 4 HSM',
    tier: 'sovereign',
    hasSysdba: true,
    hasOsSqlnetAccess: true,
    usesRdsAdmin: false,
    usesDbmsCloudAdmin: false,
    kmsProvider: 'Air-Gapped FIPS 140-3 Level 4 PKCS#11 HSM (CNSA 2.0)',
    networkControlPlane: 'Hardware Cross-Domain Guard + Air-Gapped VLAN + MACsec + ML-KEM TCPS',
    emergencyIsoMethod:
      'Hardware HSM zeroize/lock slot + Cross-Domain Guard link drop + lsnrctl stop + TDE keystore close + WORM tape/S3 lock',
  }),
});

/**
 * Active Oracle Database & Ecosystem CVE Registry.
 */
export const ORACLE_CVE_REGISTRY = Object.freeze({
  'CVE-2026-71100': Object.freeze({
    id: 'CVE-2026-71100',
    published: '2026-08',
    cvss: 7.5,
    severity: 'CRITICAL',
    component: 'Oracle Net Services (Listener / TNS Protocol)',
    affectedVersions: ['19c', '21c', '23ai'],
    summary:
      'Unauthenticated Oracle Net Services information disclosure and session/metadata exposure over unencrypted or non-mTLS TNS endpoints.',
    remediation:
      'Apply Oracle RU >= 19.32 / 23.26 / 26.0, disable plaintext TCP port 1521, enforce TCPS TLS 1.3 with TLS_CLIENT_AUTHENTICATION=TRUE, TCP.VALIDNODE_CHECKING=YES, and SEC_RETURN_SERVER_RELEASE_BANNER=FALSE.',
  }),
  'CVE-2026-114857': Object.freeze({
    id: 'CVE-2026-114857',
    published: '2026-11',
    cvss: 8.8,
    severity: 'CRITICAL',
    component: 'Oracle REST Data Services (ORDS) PL/SQL Gateway',
    affectedVersions: ['19c', '21c', '23ai', '26ai'],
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
    summary:
      'OpenSSL out-of-bounds read/write in password-based CMS/PKCS encryption affecting unpatched Oracle TLS/wallet distributions.',
    remediation:
      'Upgrade to Oracle RU containing OpenSSL 3.5+ PQC-hardened libraries (RU >= 19.32 / 23.26 / 26.0) and disable legacy PKCS#12 password-based weak PBE ciphers.',
  }),
  'CVE-2025-12383': Object.freeze({
    id: 'CVE-2025-12383',
    published: '2025-10',
    cvss: 8.1,
    severity: 'HIGH',
    component: 'Oracle Fleet Patching and Provisioning (FPP) / Grid Infrastructure',
    affectedVersions: ['19c', '21c', '23ai'],
    summary:
      'Privilege escalation and remote management exposure in Oracle Fleet Patching and Provisioning (FPP) server endpoints.',
    remediation:
      'Apply latest Grid Infrastructure RU, isolate FPP management ports to dedicated admin VLANs with mTLS, and disable unused FPP/RHP listeners.',
  }),
  'CVE-2012-1675': Object.freeze({
    id: 'CVE-2012-1675',
    published: '2012-04',
    cvss: 7.5,
    severity: 'CRITICAL',
    component: 'Oracle TNS Listener Remote Registration',
    affectedVersions: ['11g', '12c', '18c', '19c', '21c', '23ai', '26ai'],
    summary:
      'TNS Listener Poisoning allowing remote unauthenticated attackers to register rogue database instances and intercept credentials/queries.',
    remediation:
      'Configure VALID_NODE_CHECKING_REGISTRATION_<LISTENER>=SUBNET (or LOCAL) on 12c–26ai, or COST SECURE_REGISTER_<LISTENER>=(IPC) on 11g.',
  }),
});

/**
 * Canonical 10-framework global compliance & regulatory mapping registry.
 */
export const COMPLIANCE_FRAMEWORKS = Object.freeze({
  'CIS-ORACLE-19C-2.0.0': Object.freeze({
    id: 'CIS-ORACLE-19C-2.0.0',
    name: 'CIS Oracle Database 19c Benchmark v2.0.0',
    jurisdiction: 'Global',
    focus: 'Oracle listener, authentication, profiles, privileges, auditing, encryption',
  }),
  'CIS-OCI-3.1.0': Object.freeze({
    id: 'CIS-OCI-3.1.0',
    name: 'CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.0',
    jurisdiction: 'Global / Cloud',
    focus: 'OCI ADB mTLS, Private Endpoints, OCI Vault CMEK, VCN ACLs, Data Safe',
  }),
  'DISA-STIG-ORACLE': Object.freeze({
    id: 'DISA-STIG-ORACLE',
    name: 'DISA STIG Oracle Database 19c / 23ai',
    jurisdiction: 'US DoD',
    focus: 'FIPS 140-3 encryption, strict STIG password policies, mandatory auditing, least privilege',
  }),
  'NSA-CNSA-2.0': Object.freeze({
    id: 'NSA-CNSA-2.0',
    name: 'NSA CNSA 2.0 Post-Quantum Cryptographic Suite',
    jurisdiction: 'US National Security / Global PQC Standard',
    focus: 'ML-KEM-1024 (FIPS 203), ML-DSA-87 (FIPS 204), AES-256 / AES-256-XTS, SHA-384 / SHA-512',
  }),
  'EU-DORA': Object.freeze({
    id: 'EU-DORA',
    name: 'EU Digital Operational Resilience Act (Regulation (EU) 2022/2554)',
    jurisdiction: 'European Union',
    focus: 'ICT cryptographic resilience, immutable backups, containment playbooks, third-party cloud governance',
  }),
  'EU-NIS2': Object.freeze({
    id: 'EU-NIS2',
    name: 'EU NIS2 Directive (Directive (EU) 2022/2555)',
    jurisdiction: 'European Union',
    focus: 'State-of-the-art encryption, supply-chain security, vulnerability remediation, incident isolation',
  }),
  'GDPR-ART-32': Object.freeze({
    id: 'GDPR-ART-32',
    name: 'EU GDPR Article 32 (Security of Processing)',
    jurisdiction: 'European Union',
    focus: 'Pseudonymization, encryption at rest and in transit, tenant isolation (VPD/RLS), confidentiality',
  }),
  'PCI-DSS-4.0': Object.freeze({
    id: 'PCI-DSS-4.0',
    name: 'Payment Card Industry Data Security Standard v4.0',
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
    focus: 'Separation of duties, privileged access auditing, change control, tamper-evident ledgers',
  }),
});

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
 * List all supported Oracle versions.
 */
export function listOracleVersions() {
  return Object.values(ORACLE_VERSIONS);
}

/**
 * List all supported deployment topologies.
 */
export function listDeploymentTopologies() {
  return Object.values(DEPLOYMENT_TOPOLOGIES);
}

/**
 * Compare dotted Oracle Release Update version strings (e.g. "19.24" vs "19.32").
 * @param {string} a
 * @param {string} b
 * @returns {number} -1 if a < b, 0 if equal, 1 if a > b
 */
export function compareRuVersion(a, b) {
  const pa = String(a || '0').split('.').map((n) => parseInt(n, 10) || 0);
  const pb = String(b || '0').split('.').map((n) => parseInt(n, 10) || 0);
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i += 1) {
    const va = pa[i] ?? 0;
    const vb = pb[i] ?? 0;
    if (va < vb) return -1;
    if (va > vb) return 1;
  }
  return 0;
}
