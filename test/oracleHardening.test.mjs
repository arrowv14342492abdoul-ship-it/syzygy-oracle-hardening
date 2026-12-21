/**
 * @fileoverview Comprehensive zero-dependency node:test suite for @syzygy-pqc/oracle-hardening v2.0.0.
 * Validates all 7 versions x 12 topologies = 84 combinations, PQC-HNDL-RADAR footguns,
 * AI-VECTOR-SHIELD & ORDS CVE-2026-114857, SARIF 2.1.0, CycloneDX 1.6 DB-CBOM,
 * CLI subprocess execution of all 6 subcommands, zero destructive DDL, and zero dependencies.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
  PACKAGE_NAME,
  PACKAGE_VERSION,
  ORACLE_VERSIONS,
  DEPLOYMENT_TOPOLOGIES,
  ORACLE_CVE_REGISTRY,
  COMPLIANCE_FRAMEWORKS,
  RULE_CATEGORIES,
  AUDIT_RULES,
  listRules,
  auditFiles,
  auditDirectory,
  runPqcHndlRadar,
  generateHardeningPack,
  generateEmergencyPlaybook,
  generateReadOnlyCollectorSql,
  formatTextReport,
  formatMarkdownReport,
  formatSarif210,
  formatCycloneDx16Cbom,
} from '../src/index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(PKG_ROOT, 'bin', 'syzygy-oracle-hardening.mjs');

const DESTRUCTIVE_SQL_REGEX =
  /\b(?:DROP\s+(?:TABLE|VIEW|SCHEMA|DATABASE|MODEL)|TRUNCATE\s+TABLE|DELETE\s+FROM)\b/i;

// =============================================================================
// 1. Canonical Matrix, CVE Registry & Compliance Frameworks
// =============================================================================
test('Matrix exposes exactly 7 Oracle versions with accurate capability flags', () => {
  const versionIds = Object.keys(ORACLE_VERSIONS);
  assert.deepEqual(versionIds, ['11g', '12c', '18c', '19c', '21c', '23ai', '26ai']);

  assert.equal(ORACLE_VERSIONS['11g'].supportsUnifiedAudit, false);
  assert.equal(ORACLE_VERSIONS['11g'].supportsPdbLockdown, false);
  assert.equal(ORACLE_VERSIONS['11g'].maxPasswordBytes, 30);

  assert.equal(ORACLE_VERSIONS['12c'].supportsUnifiedAudit, true);
  assert.equal(ORACLE_VERSIONS['19c'].supportsTls13Pqc, true);
  assert.equal(ORACLE_VERSIONS['19c'].pqcMinRu, '19.32');

  assert.equal(ORACLE_VERSIONS['21c'].supportsBlockchainTables, true);
  assert.equal(ORACLE_VERSIONS['23ai'].supportsSqlFirewall, true);
  assert.equal(ORACLE_VERSIONS['23ai'].supportsSchemaPrivileges, true);
  assert.equal(ORACLE_VERSIONS['23ai'].supportsAiVector, true);
  assert.equal(ORACLE_VERSIONS['23ai'].maxPasswordBytes, 1024);

  assert.equal(ORACLE_VERSIONS['26ai'].supportsTls13Pqc, true);
  assert.equal(ORACLE_VERSIONS['26ai'].supportsMlDsaCerts, true);
  assert.equal(ORACLE_VERSIONS['26ai'].supportsAes256XtsTde, true);
  assert.equal(ORACLE_VERSIONS['26ai'].pqcMinRu, '26.0');
  assert.equal(ORACLE_VERSIONS['26ai'].maxPasswordBytes, 1024);
});

test('Matrix exposes exactly 12 production topologies with strict privilege constraints', () => {
  const topoIds = Object.keys(DEPLOYMENT_TOPOLOGIES);
  assert.deepEqual(topoIds, [
    'onprem-linux',
    'onprem-windows',
    'rac-cluster',
    'dataguard-adg',
    'exadata-exascale',
    'oci-autonomous',
    'aws-rds-oracle',
    'oracle-db-at-aws',
    'oracle-db-at-azure',
    'oracle-db-at-gcp',
    'kubernetes-oraoperator',
    'hybrid-scif-hsm',
  ]);

  // Managed RDS & OCI ADB invariants
  assert.equal(DEPLOYMENT_TOPOLOGIES['aws-rds-oracle'].hasSysdba, false);
  assert.equal(DEPLOYMENT_TOPOLOGIES['aws-rds-oracle'].hasOsSqlnetAccess, false);
  assert.equal(DEPLOYMENT_TOPOLOGIES['aws-rds-oracle'].usesRdsAdmin, true);
  assert.equal(DEPLOYMENT_TOPOLOGIES['aws-rds-oracle'].usesDbmsCloudAdmin, false);

  assert.equal(DEPLOYMENT_TOPOLOGIES['oci-autonomous'].hasSysdba, false);
  assert.equal(DEPLOYMENT_TOPOLOGIES['oci-autonomous'].hasOsSqlnetAccess, false);
  assert.equal(DEPLOYMENT_TOPOLOGIES['oci-autonomous'].usesRdsAdmin, false);
  assert.equal(DEPLOYMENT_TOPOLOGIES['oci-autonomous'].usesDbmsCloudAdmin, true);

  for (const topo of Object.values(DEPLOYMENT_TOPOLOGIES)) {
    assert.ok(topo.kmsProvider.length > 5);
    assert.ok(topo.networkControlPlane.length > 5);
    assert.ok(topo.emergencyIsoMethod.length > 10);
  }
});

test('CVE registry and 10 compliance frameworks include all required entries', () => {
  for (const cve of [
    'CVE-2026-71100',
    'CVE-2026-114857',
    'CVE-2025-9230',
    'CVE-2025-12383',
    'CVE-2012-1675',
  ]) {
    assert.ok(ORACLE_CVE_REGISTRY[cve], `Missing CVE ${cve}`);
  }
  assert.equal(ORACLE_CVE_REGISTRY['CVE-2026-114857'].cvss, 8.8);

  const fwIds = Object.keys(COMPLIANCE_FRAMEWORKS);
  assert.equal(fwIds.length, 10);
  for (const fw of [
    'CIS-ORACLE-19C-2.0.0',
    'CIS-OCI-3.1.0',
    'DISA-STIG-ORACLE',
    'NSA-CNSA-2.0',
    'EU-DORA',
    'EU-NIS2',
    'GDPR-ART-32',
    'PCI-DSS-4.0',
    'HIPAA',
    'SOX',
  ]) {
    assert.ok(COMPLIANCE_FRAMEWORKS[fw], `Missing framework ${fw}`);
  }
});

// =============================================================================
// 2. Rules Engine Completeness (64+ Rules Across 8 Categories)
// =============================================================================
test('Rules engine registers >= 64 unique deterministic rules across all 8 categories', () => {
  const rules = listRules();
  assert.ok(rules.length >= 64, `Expected >= 64 rules, found ${rules.length}`);
  assert.equal(rules.length, AUDIT_RULES.length);

  const seenIds = new Set();
  const catCounts = new Map();
  for (const r of rules) {
    assert.ok(!seenIds.has(r.id), `Duplicate rule ID: ${r.id}`);
    seenIds.add(r.id);
    assert.ok(RULE_CATEGORIES.includes(r.category), `Unknown category: ${r.category}`);
    catCounts.set(r.category, (catCounts.get(r.category) || 0) + 1);
    assert.doesNotMatch(r.remediation, DESTRUCTIVE_SQL_REGEX, `Destructive SQL in ${r.id}`);
  }

  for (const cat of RULE_CATEGORIES) {
    assert.ok((catCounts.get(cat) || 0) >= 6, `Category ${cat} should have >= 6 rules`);
  }
});

// =============================================================================
// 3. ALL 7 Versions x 12 Topologies = 84 TOPO-GUARD Hardening Pack Matrix Tests
// =============================================================================
test('TOPO-GUARD generates all 84 version x topology packs with zero SYSDBA/RDS/ADB leaks, valid SHA-512/SHA3-512 manifests, and zero destructive DDL', () => {
  const versions = Object.keys(ORACLE_VERSIONS);
  const topologies = Object.keys(DEPLOYMENT_TOPOLOGIES);
  let combinationsTested = 0;

  for (const version of versions) {
    for (const topology of topologies) {
      const pack = generateHardeningPack({ version, topology, pqcMode: 'hybrid' });
      combinationsTested += 1;

      assert.equal(pack.version, version);
      assert.equal(pack.topology, topology);
      assert.ok(pack.files['00_preflight_readonly_audit.sql']);
      assert.ok(pack.files['01_apply_hardening.sql']);
      assert.ok(pack.files['02_rollback_hardening.sql']);
      assert.ok(pack.files['ords_hardening_pool.xml']);
      assert.ok(pack.files['manifest.json']);

      const applySql = pack.files['01_apply_hardening.sql'];

      // Zero destructive DDL across every single generated artifact!
      for (const [filename, content] of Object.entries(pack.files)) {
        assert.doesNotMatch(
          content,
          DESTRUCTIVE_SQL_REGEX,
          `Destructive DDL leaked in ${version}/${topology}/${filename}`
        );
      }

      // Managed Cloud Invariant 1: AWS RDS Oracle
      if (topology === 'aws-rds-oracle') {
        assert.ok(pack.files['rds_option_group.tf'], `Missing rds_option_group.tf for ${version}`);
        assert.equal(pack.files['sqlnet.ora'], undefined, `sqlnet.ora must NOT exist on aws-rds-oracle`);
        assert.equal(pack.files['listener.ora'], undefined, `listener.ora must NOT exist on aws-rds-oracle`);
        assert.match(applySql, /rdsadmin\.rdsadmin_util/i);
        for (const [filename, content] of Object.entries(pack.files)) {
          assert.doesNotMatch(
            content,
            /\bSYSDBA\b/i,
            `Illegal SYSDBA leaked in aws-rds-oracle (${version}) file ${filename}`
          );
        }
      }

      // Managed Cloud Invariant 2: OCI Autonomous Database
      if (topology === 'oci-autonomous') {
        assert.ok(pack.files['oci_adb_security.json'], `Missing oci_adb_security.json for ${version}`);
        assert.equal(pack.files['sqlnet.ora'], undefined, `sqlnet.ora must NOT exist on oci-autonomous`);
        assert.equal(pack.files['listener.ora'], undefined, `listener.ora must NOT exist on oci-autonomous`);
        assert.match(applySql, /DBMS_CLOUD_ADMIN/i);
        for (const [filename, content] of Object.entries(pack.files)) {
          assert.doesNotMatch(
            content,
            /\bSYSDBA\b/i,
            `Illegal SYSDBA leaked in oci-autonomous (${version}) file ${filename}`
          );
        }
      }

      // Version-exact checks: 11g Traditional Audit + COST + SEC_CASE_SENSITIVE_LOGON
      if (version === '11g') {
        assert.match(applySql, /AUDIT CREATE SESSION/i);
        assert.doesNotMatch(applySql, /CREATE AUDIT POLICY/i);
        if (pack.files['listener.ora']) {
          assert.match(pack.files['listener.ora'], /SECURE_REGISTER_LISTENER\s*=\s*\(IPC\)/i);
          assert.doesNotMatch(pack.files['listener.ora'], /VALID_NODE_CHECKING_REGISTRATION/i);
        }
        if (DEPLOYMENT_TOPOLOGIES[topology].hasSysdba) {
          assert.match(applySql, /SEC_CASE_SENSITIVE_LOGON\s*=\s*TRUE/i);
        }
      }

      // Version-exact checks: 26ai AES-256-XTS + 1024-byte passwords + SQL Firewall + AI-VECTOR-SHIELD
      if (version === '26ai') {
        assert.match(applySql, /AES-256-XTS/);
        assert.match(applySql, /1024-byte/i);
        assert.match(applySql, /DBMS_SQL_FIREWALL\.ENABLE/);
        assert.match(applySql, /AI-VECTOR-SHIELD/);
        assert.match(applySql, /DBMS_RLS/);
        assert.match(applySql, /HASH_SH512/);
      }

      // Verify SHA-512 & SHA3-512 cryptographic manifest integrity for every artifact
      const parsedManifest = JSON.parse(pack.files['manifest.json']);
      assert.equal(parsedManifest.artifactCount, Object.keys(pack.files).length - 1);
      for (const art of parsedManifest.artifacts) {
        const raw = pack.files[art.path];
        assert.ok(typeof raw === 'string', `Manifest references missing file ${art.path}`);
        const expectedSha512 = crypto.createHash('sha512').update(raw, 'utf8').digest('hex');
        const expectedSha3 = crypto.createHash('sha3-512').update(raw, 'utf8').digest('hex');
        assert.equal(art.sha512, expectedSha512, `SHA-512 mismatch on ${version}/${topology}/${art.path}`);
        assert.equal(art.sha3_512, expectedSha3, `SHA3-512 mismatch on ${version}/${topology}/${art.path}`);
      }
    }
  }

  assert.equal(combinationsTested, 84, 'Must verify all 7 x 12 = 84 combinations');
});

test('Generated 26ai onprem-linux PQC sqlnet.ora + listener.ora passes PQC-HNDL-RADAR cleanly', () => {
  const pack = generateHardeningPack({
    version: '26ai',
    topology: 'onprem-linux',
    pqcMode: 'hybrid',
  });
  const radar = runPqcHndlRadar(
    {
      'sqlnet.ora': pack.files['sqlnet.ora'],
      'listener.ora': pack.files['listener.ora'],
    },
    { version: '26ai', topology: 'onprem-linux', pqcMode: 'hybrid' }
  );
  assert.equal(radar.summary.findingsCount, 0, `Expected 0 PQC findings, got: ${JSON.stringify(radar.findings)}`);
  assert.equal(radar.summary.pqcReadinessScore, 100);
  assert.equal(radar.pqcHndlRadar.listenerSqlnetParityDrift, false);
});

// =============================================================================
// 4. PQC-HNDL-RADAR Footguns (All Core Post-Quantum Migration Pitfalls)
// =============================================================================
test('PQC-HNDL-RADAR catches listener vs sqlnet parity drift (ORCL-PQC-001)', () => {
  const res = runPqcHndlRadar(
    {
      'sqlnet.ora': 'TLS_VERSION = 1.3\nTLS_KEY_EXCHANGE_GROUPS = (X25519MLKEM768)\nTLS_CIPHER_SUITES = (TLS_AES_256_GCM_SHA384)\n',
      'listener.ora': 'TLS_VERSION = 1.2\nTLS_CIPHER_SUITES = (TLS_AES_256_GCM_SHA384)\n',
    },
    { version: '19c' }
  );
  assert.equal(res.pqcHndlRadar.listenerSqlnetParityDrift, true);
  assert.ok(res.findings.some((f) => f.ruleId === 'ORCL-PQC-001'));
});

test('PQC-HNDL-RADAR catches TLS 1.2 silent downgrade (ORCL-PQC-002)', () => {
  const res = runPqcHndlRadar(
    { 'sqlnet.ora': 'TLS_VERSION = (1.2, 1.3)\nTLS_KEY_EXCHANGE_GROUPS = (X25519MLKEM768)\n' },
    { version: '19c' }
  );
  assert.equal(res.pqcHndlRadar.tls12DowngradeDetected, true);
  assert.ok(res.findings.some((f) => f.ruleId === 'ORCL-PQC-002'));
});

test('PQC-HNDL-RADAR catches false NNE Diffie-Hellman quantum safety illusion (ORCL-PQC-003)', () => {
  const res = runPqcHndlRadar(
    {
      'sqlnet.ora':
        'SQLNET.ENCRYPTION_SERVER = REQUIRED\nSQLNET.ENCRYPTION_TYPES_SERVER = (AES256)\nSQLNET.CRYPTO_CHECKSUM_SERVER = REQUIRED\n',
    },
    { version: '19c' }
  );
  assert.equal(res.pqcHndlRadar.falseNneQuantumSafetyDetected, true);
  assert.ok(res.findings.some((f) => f.ruleId === 'ORCL-PQC-003'));
});

test('PQC-HNDL-RADAR catches deprecated SSL_* and WALLET_LOCATION directives in 19.32/26ai (ORCL-PQC-004)', () => {
  const res = runPqcHndlRadar(
    {
      'sqlnet.ora':
        'WALLET_LOCATION = (SOURCE=(METHOD=FILE)(METHOD_DATA=(DIRECTORY=/u01/wallet)))\nSSL_VERSION = 1.2\nSSL_CIPHER_SUITES = (TLS_AES_128_GCM_SHA256)\n',
    },
    { version: '26ai' }
  );
  assert.equal(res.pqcHndlRadar.deprecatedSslDirectivesDetected, true);
  assert.equal(res.pqcHndlRadar.missingMlKemGroupsDetected, true);
  assert.equal(res.pqcHndlRadar.missingCnsa20CipherDetected, true);
  assert.ok(res.findings.some((f) => f.ruleId === 'ORCL-PQC-004'));
  assert.ok(res.findings.some((f) => f.ruleId === 'ORCL-PQC-005'));
  assert.ok(res.findings.some((f) => f.ruleId === 'ORCL-PQC-006'));
});

test('PQC-HNDL-RADAR catches legacy AES128 TDE, 10G verifiers, and unpatched 19.24 RU', () => {
  const res = runPqcHndlRadar(
    {
      'audit.sql': "CREATE TABLESPACE APP_DATA ENCRYPTION USING 'AES128';\n-- PASSWORD_VERSIONS\n",
      'snapshot.json': JSON.stringify({
        database: { version: '19.24.0.0.0', releaseUpdate: '19.24' },
        security: { legacy10gVerifiersCount: 4 },
      }),
    },
    { version: '19c' }
  );
  assert.equal(res.pqcHndlRadar.legacyTdeDetected, true);
  assert.equal(res.pqcHndlRadar.legacy10gVerifiersDetected, true);
  assert.ok(res.findings.some((f) => f.ruleId === 'ORCL-PQC-007'));
  assert.ok(res.findings.some((f) => f.ruleId === 'ORCL-PQC-008'));
  assert.ok(res.findings.some((f) => f.ruleId === 'ORCL-PQC-010'));
});

// =============================================================================
// 5. AI-VECTOR-SHIELD & ORDS CVE-2026-114857 Detection
// =============================================================================
test('AI-VECTOR-SHIELD detects disabled SQL Firewall, unsafe Select AI, unpinned ONNX, missing VPD, and ORDS CVE-2026-114857', () => {
  const result = auditFiles(
    {
      'ai_setup.sql': `
        EXEC DBMS_SQL_FIREWALL.DISABLE;
        EXEC DBMS_SQL_FIREWALL.ENABLE_ALLOW_LIST(username => 'APP_USER', enforce => DBMS_SQL_FIREWALL.ENFORCE_ALL, block => FALSE);
        EXEC DBMS_CLOUD_AI.CREATE_PROFILE(profile_name => 'BAD_AI', attributes => '{"provider":"openai"}');
        EXEC DBMS_VECTOR.LOAD_ONNX_MODEL('ONNX_DIR', 'embed.onnx', 'ALL_MINILM');
        CREATE TABLE rag_chunks (id NUMBER, doc_vec VECTOR(384, FLOAT32));
        ALTER SYSTEM SET VECTOR_MEMORY_SIZE = 0;
        EXEC DBMS_NETWORK_ACL_ADMIN.APPEND_HOST_ACE(host => '*', ace => xs$ace_type(privilege_list => xs$name_list('http')));
      `,
      'ords/pool.xml': `
        <properties>
          <entry key="plsql.gateway.mode">proxied</entry>
          <entry key="security.jwt.profile.enabled">false</entry>
          <entry key="security.externalSessionTrustedOrigins">*</entry>
        </properties>
      `,
    },
    { version: '26ai', topology: 'onprem-linux' }
  );

  const ids = new Set(result.findings.map((f) => f.ruleId));
  assert.ok(ids.has('ORCL-AI-001'), 'Missing ORCL-AI-001');
  assert.ok(ids.has('ORCL-AI-002'), 'Missing ORCL-AI-002');
  assert.ok(ids.has('ORCL-AI-003'), 'Missing ORCL-AI-003');
  assert.ok(ids.has('ORCL-AI-004'), 'Missing ORCL-AI-004');
  assert.ok(ids.has('ORCL-AI-005'), 'Missing ORCL-AI-005');
  assert.ok(ids.has('ORCL-AI-006'), 'Missing ORCL-AI-006');
  assert.ok(ids.has('ORCL-AI-007'), 'Missing ORCL-AI-007 (CVE-2026-114857)');
  assert.ok(ids.has('ORCL-AI-008'), 'Missing ORCL-AI-008');
  assert.ok(ids.has('ORCL-AI-009'), 'Missing ORCL-AI-009');
  assert.ok(result.summary.cvesFlagged.includes('CVE-2026-114857'));
});

// =============================================================================
// 6. Cloud, Multi-Cloud, Exadata, K8s OraOperator & RANSOM-BREAKER Detection
// =============================================================================
test('Cloud, Multi-Cloud, K8s OraOperator, Exadata, and RANSOM-BREAKER rules detect misconfigurations', () => {
  const result = auditFiles(
    {
      'rds.tf': `
        resource "aws_db_instance" "bad" {
          engine = "oracle-ee"
          publicly_accessible = true
          storage_encrypted = false
          port = 1521
        }
      `,
      'oci_adb.json': JSON.stringify({
        oci_database_autonomous_database: {
          is_mtls_connection_required: false,
          whitelisted_ips: ['0.0.0.0/0'],
        },
      }),
      'azure_oracle.json': JSON.stringify({
        resourceProvider: 'Microsoft.OracleDatabase',
        publicNetworkAccess: 'Enabled',
      }),
      'oraoperator.yaml': `
apiVersion: database.oracle.com/v1alpha1
kind: SingleInstanceDatabase
metadata:
  name: prod-db
spec:
  securityContext:
    privileged: true
---
apiVersion: v1
kind: Secret
metadata:
  name: oracle-tde-wallet
data:
  ewallet.p12: c2VjcmV0d2FsbGV0
      `,
      'exadata_sshd.conf': 'PermitRootLogin yes\n',
      'backup_lock.json': JSON.stringify({
        ObjectLockMode: 'GOVERNANCE',
        arm64PacEnabled: false,
        openssl: '3.0.12',
      }),
    },
    { version: '19c' }
  );

  const ids = new Set(result.findings.map((f) => f.ruleId));
  assert.ok(ids.has('ORCL-CLD-001'));
  assert.ok(ids.has('ORCL-CLD-002'));
  assert.ok(ids.has('ORCL-CLD-003'));
  assert.ok(ids.has('ORCL-CLD-004'));
  assert.ok(ids.has('ORCL-CLD-005'));
  assert.ok(ids.has('ORCL-CLD-007'));
  assert.ok(ids.has('ORCL-ENG-001'));
  assert.ok(ids.has('ORCL-ENG-006'));
  assert.ok(ids.has('ORCL-ENG-007'));
  assert.ok(ids.has('ORCL-ENG-008'));
  assert.ok(ids.has('ORCL-ENG-009'));
  assert.ok(ids.has('ORCL-EMR-001'));
  assert.ok(ids.has('ORCL-EMR-005'));
  assert.ok(ids.has('ORCL-EMR-006'));
});

// =============================================================================
// 7. SARIF 2.1.0 & CycloneDX 1.6 DB-CBOM & Text/Markdown Reporters
// =============================================================================
test('SARIF 2.1.0 output conforms to official schema and maps all findings accurately', () => {
  const result = auditFiles(
    {
      'listener.ora':
        'LISTENER = (DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=0.0.0.0)(PORT=1521)))\nTLS_VERSION = 1.2\n',
      'ords/pool.xml': '<properties><entry key="plsql.gateway.mode">proxied</entry></properties>\n',
    },
    { version: '19c', topology: 'onprem-linux' }
  );

  const sarif = formatSarif210(result);
  assert.equal(sarif.$schema, 'https://json.schemastore.org/sarif-2.1.0.json');
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs.length, 1);
  assert.equal(sarif.runs[0].tool.driver.name, PACKAGE_NAME);
  assert.equal(sarif.runs[0].tool.driver.version, PACKAGE_VERSION);
  assert.equal(sarif.runs[0].tool.driver.rules.length, AUDIT_RULES.length);
  assert.equal(sarif.runs[0].results.length, result.findings.length);
  assert.ok(sarif.runs[0].results.length >= 4);

  for (const r of sarif.runs[0].results) {
    assert.ok(['error', 'warning', 'note'].includes(r.level));
    assert.ok(r.ruleId.startsWith('ORCL-'));
    assert.ok(r.locations[0].physicalLocation.artifactLocation.uri.length > 0);
    assert.ok(r.locations[0].physicalLocation.region.startLine >= 1);
  }
});

test('CycloneDX 1.6 DB-CBOM output conforms to schema with cryptoProperties and CVEs', () => {
  const result = auditFiles(
    {
      'sqlnet.ora':
        'TLS_VERSION = 1.3\nTLS_KEY_EXCHANGE_GROUPS = (SecP384r1MLKEM1024)\nTLS_CIPHER_SUITES = (TLS_AES_256_GCM_SHA384)\nSQLNET.ENCRYPTION_SERVER = REQUIRED\n',
      'tde.sql': "ALTER TABLESPACE USERS ENCRYPTION ONLINE USING 'AES-256-XTS' REKEY;\n",
      'ords/pool.xml': '<entry key="plsql.gateway.mode">proxied</entry>\n',
    },
    { version: '26ai', topology: 'onprem-linux' }
  );

  const cbom = formatCycloneDx16Cbom(result);
  assert.equal(cbom.$schema, 'http://cyclonedx.org/schema/bom-1.6.schema.json');
  assert.equal(cbom.bomFormat, 'CycloneDX');
  assert.equal(cbom.specVersion, '1.6');
  assert.match(cbom.serialNumber, /^urn:uuid:[0-9a-f-]{36}$/i);
  assert.ok(Array.isArray(cbom.components) && cbom.components.length >= 4);

  for (const comp of cbom.components) {
    assert.equal(comp.type, 'cryptographic-asset');
    assert.ok(comp.cryptoProperties && comp.cryptoProperties.assetType);
  }

  assert.ok(cbom.components.some((c) => c.name === 'ML-KEM-1024'));
  assert.ok(cbom.components.some((c) => c.name === 'AES-256-XTS'));
  assert.ok(cbom.vulnerabilities.some((v) => v.id === 'CVE-2026-114857'));
  assert.equal(typeof cbom.syzygyAuditSummary.quantumReadinessScore, 'number');
});

test('Text and Markdown reporters render complete readable audit summaries', () => {
  const result = auditFiles(
    { 'init.ora': 'AUDIT_SYS_OPERATIONS = FALSE\nREMOTE_OS_AUTHENT = TRUE\n' },
    { version: '19c' }
  );
  const text = formatTextReport(result);
  const md = formatMarkdownReport(result);

  assert.match(text, /SYZYGY ORACLE HARDENING AUDIT REPORT/);
  assert.match(text, /ORCL-AUD-001/);
  assert.match(text, /ORCL-AUTH-004/);
  assert.match(md, /# Syzygy Oracle Hardening & PQC Audit Report/);
  assert.match(md, /PQC-HNDL-RADAR Diagnostics/);
  assert.match(md, /ORCL-AUD-001/);
});

// =============================================================================
// 8. Emergency Containment Playbook & Read-Only Collector SQL
// =============================================================================
test('Emergency playbooks across all 12 topologies contain all 4 artifacts, zero SYSDBA on RDS/ADB, and zero destructive DDL', () => {
  for (const topology of Object.keys(DEPLOYMENT_TOPOLOGIES)) {
    const pb = generateEmergencyPlaybook({ topology, version: '26ai', dbName: 'FINPROD' });
    assert.ok(pb.files['emergency_containment.sql']);
    assert.ok(pb.files['emergency_isolation.sh']);
    assert.ok(pb.files['emergency_isolation.ps1']);
    assert.ok(pb.files['emergency_worm_rman_pitr.rman']);
    assert.ok(pb.files['manifest.json']);

    for (const [fname, content] of Object.entries(pb.files)) {
      assert.doesNotMatch(content, DESTRUCTIVE_SQL_REGEX, `Destructive SQL in emergency/${topology}/${fname}`);
      if (topology === 'aws-rds-oracle' || topology === 'oci-autonomous') {
        assert.doesNotMatch(content, /\bSYSDBA\b/i, `SYSDBA leak in emergency/${topology}/${fname}`);
      }
    }
  }
});

test('Read-only collector SQL is strictly read-only with zero destructive DDL across versions', () => {
  for (const version of ['11g', '19c', '26ai']) {
    const col = generateReadOnlyCollectorSql({ version, topology: 'aws-rds-oracle' });
    assert.match(col.sql, /SET TRANSACTION READ ONLY;/);
    assert.match(col.sql, /SPOOL syzygy_oracle_snapshot\.json/);
    assert.doesNotMatch(col.sql, DESTRUCTIVE_SQL_REGEX);
    assert.doesNotMatch(col.sql, /\bSYSDBA\b/i);
    assert.equal(col.checksums.sha512.length, 128);
    assert.equal(col.checksums.sha3_512.length, 128);
  }
});

// =============================================================================
// 9. CLI Subprocess Execution of ALL 6 Subcommands + Exit Code 2 Enforcement
// =============================================================================
test('CLI subprocess executes --version, --help, and all 6 subcommands (audit, generate, pqc-check, cbom, emergency, collect-sql)', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syzygy-oracle-test-'));
  try {
    // 0. --version & --help
    const verOut = execFileSync(process.execPath, [CLI_PATH, '--version'], { encoding: 'utf8' });
    assert.match(verOut, /@syzygy-pqc\/oracle-hardening v2\.0\.0/);

    const helpOut = execFileSync(process.execPath, [CLI_PATH, '--help'], { encoding: 'utf8' });
    assert.match(helpOut, /audit \[path\]/);
    assert.match(helpOut, /pqc-check \[path\]/);
    assert.match(helpOut, /collect-sql/);

    // Prepare a vulnerable fixture directory
    const vulnDir = path.join(tmpDir, 'vuln-oracle');
    fs.mkdirSync(vulnDir, { recursive: true });
    fs.writeFileSync(
      path.join(vulnDir, 'sqlnet.ora'),
      'TLS_VERSION = 1.2\nSQLNET.ENCRYPTION_SERVER = REQUIRED\nWALLET_LOCATION = (SOURCE=(METHOD=FILE))\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(vulnDir, 'listener.ora'),
      'LISTENER = (DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=0.0.0.0)(PORT=1521)))\nTLS_VERSION = 1.3\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(vulnDir, 'pool.xml'),
      '<properties><entry key="plsql.gateway.mode">proxied</entry></properties>\n',
      'utf8'
    );

    // 1. audit with --fail-on critical -> MUST exit with code 2 and write valid SARIF 2.1.0
    const sarifOut = path.join(tmpDir, 'out.sarif');
    const auditRun = spawnSync(
      process.execPath,
      [
        CLI_PATH,
        'audit',
        vulnDir,
        '--version',
        '19c',
        '--format',
        'sarif',
        '--out',
        sarifOut,
        '--fail-on',
        'critical',
      ],
      { encoding: 'utf8' }
    );
    assert.equal(auditRun.status, 2, `Expected exit code 2, got ${auditRun.status}: ${auditRun.stderr}`);
    const sarifDoc = JSON.parse(fs.readFileSync(sarifOut, 'utf8'));
    assert.equal(sarifDoc.version, '2.1.0');
    assert.ok(sarifDoc.runs[0].results.length >= 4);

    // 2. pqc-check with --fail-on high -> MUST exit with code 2
    const pqcRun = spawnSync(
      process.execPath,
      [CLI_PATH, 'pqc-check', vulnDir, '--version', '19c', '--format', 'json', '--fail-on', 'high'],
      { encoding: 'utf8' }
    );
    assert.equal(pqcRun.status, 2);
    const pqcJson = JSON.parse(pqcRun.stdout);
    assert.equal(pqcJson.pqcHndlRadar.listenerSqlnetParityDrift, true);

    // 3. cbom -> exit 0 and valid CycloneDX 1.6 JSON
    const cbomOut = path.join(tmpDir, 'oracle-cbom.json');
    execFileSync(process.execPath, [CLI_PATH, 'cbom', vulnDir, '--version', '19c', '--out', cbomOut], {
      encoding: 'utf8',
    });
    const cbomDoc = JSON.parse(fs.readFileSync(cbomOut, 'utf8'));
    assert.equal(cbomDoc.bomFormat, 'CycloneDX');
    assert.equal(cbomDoc.specVersion, '1.6');

    // 4. generate -> writes full TOPO-GUARD pack to directory & clean self-audit returns exit 0
    const genDir = path.join(tmpDir, 'hardened-pack');
    execFileSync(
      process.execPath,
      [CLI_PATH, 'generate', '--version', '26ai', '--topology', 'onprem-linux', '--out', genDir],
      { encoding: 'utf8' }
    );
    assert.ok(fs.existsSync(path.join(genDir, '01_apply_hardening.sql')));
    assert.ok(fs.existsSync(path.join(genDir, 'sqlnet.ora')));
    assert.ok(fs.existsSync(path.join(genDir, 'listener.ora')));
    assert.ok(fs.existsSync(path.join(genDir, 'manifest.json')));

    // Audit the generated clean sqlnet.ora + listener.ora -> MUST exit 0!
    const cleanOnlyDir = path.join(tmpDir, 'clean-net');
    fs.mkdirSync(cleanOnlyDir, { recursive: true });
    fs.copyFileSync(path.join(genDir, 'sqlnet.ora'), path.join(cleanOnlyDir, 'sqlnet.ora'));
    fs.copyFileSync(path.join(genDir, 'listener.ora'), path.join(cleanOnlyDir, 'listener.ora'));
    const cleanRun = spawnSync(
      process.execPath,
      [CLI_PATH, 'pqc-check', cleanOnlyDir, '--version', '26ai', '--fail-on', 'low'],
      { encoding: 'utf8' }
    );
    assert.equal(cleanRun.status, 0, `Expected exit 0 on hardened pack, got ${cleanRun.status}: ${cleanRun.stdout}`);

    // 5. emergency -> writes all 4 emergency artifacts + manifest.json
    const emrDir = path.join(tmpDir, 'emergency-pack');
    execFileSync(
      process.execPath,
      [CLI_PATH, 'emergency', '--version', '19c', '--topology', 'oci-autonomous', '--out', emrDir],
      { encoding: 'utf8' }
    );
    assert.ok(fs.existsSync(path.join(emrDir, 'emergency_containment.sql')));
    assert.ok(fs.existsSync(path.join(emrDir, 'emergency_isolation.sh')));
    assert.ok(fs.existsSync(path.join(emrDir, 'emergency_isolation.ps1')));
    assert.ok(fs.existsSync(path.join(emrDir, 'emergency_worm_rman_pitr.rman')));
    assert.ok(fs.existsSync(path.join(emrDir, 'manifest.json')));

    // 6. collect-sql -> writes read-only collector SQL
    const colOut = path.join(tmpDir, 'collector.sql');
    execFileSync(
      process.execPath,
      [CLI_PATH, 'collect-sql', '--version', '23ai', '--topology', 'exadata-exascale', '--out', colOut],
      { encoding: 'utf8' }
    );
    const colSql = fs.readFileSync(colOut, 'utf8');
    assert.match(colSql, /SET TRANSACTION READ ONLY;/);

    // 7. auditDirectory direct API verification
    const dirResult = auditDirectory(vulnDir, { version: '19c' });
    assert.ok(dirResult.summary.findingsCount >= 4);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// =============================================================================
// 10. Package Hygiene, Zero External Dependencies & Standalone Attribution
// =============================================================================
test('Package enforces zero runtime dependencies, zero non-node imports, and clean standalone entity attribution', () => {
  const pkgJson = JSON.parse(fs.readFileSync(path.join(PKG_ROOT, 'package.json'), 'utf8'));
  assert.equal(pkgJson.name, '@syzygy-pqc/oracle-hardening');
  assert.equal(pkgJson.version, '2.0.0');
  assert.equal(pkgJson.license, 'Apache-2.0');
  assert.deepEqual(pkgJson.dependencies, {});
  assert.equal(
    pkgJson.author,
    'Syzygy Holdings B.V. (Standalone EU Entity) & Syzygy Defense, Inc. (Standalone US Entity)'
  );

  // Verify zero non-node external imports across src/ and bin/
  const codeFiles = [
    ...fs.readdirSync(path.join(PKG_ROOT, 'src')).map((f) => path.join(PKG_ROOT, 'src', f)),
    CLI_PATH,
  ];
  for (const file of codeFiles) {
    const src = fs.readFileSync(file, 'utf8');
    const imports = [...src.matchAll(/^\s*import\s+[\s\S]*?\s+from\s+['"]([^'"]+)['"]/gm)];
    for (const [, spec] of imports) {
      assert.ok(
        spec.startsWith('node:') || spec.startsWith('./') || spec.startsWith('../'),
        `External import "${spec}" forbidden in ${path.basename(file)}`
      );
    }
  }

  // Verify zero forbidden entity phrasing or private monorepo leaks across docs & manifests
  const publicFiles = [
    'package.json',
    'README.md',
    'SECURITY.md',
    'CONTRIBUTING.md',
    'LICENSE',
    'action.yml',
  ];
  for (const rel of publicFiles) {
    const content = fs.readFileSync(path.join(PKG_ROOT, rel), 'utf8');
    assert.doesNotMatch(content, /\bEU Parent\b/i, `Forbidden "EU Parent" in ${rel}`);
    assert.doesNotMatch(content, /\bUS Subsidiary\b/i, `Forbidden "US Subsidiary" in ${rel}`);
    assert.doesNotMatch(
      content,
      /PQC-Migration-Pipeline-Sovereign/i,
      `Private monorepo leak in ${rel}`
    );
  }
});

// =============================================================================
// 11. Network/TNS, Auth/Privileges, Auditing/WORM, Multi-Cloud & Error Handling
// =============================================================================
test('Network & TNS rules detect CVE-2012-1675, plaintext :1521, missing ADMIN_RESTRICTIONS, weak logon version, and CVE-2026-71100', () => {
  const res = auditFiles(
    {
      'listener.ora':
        'LISTENER = (DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=0.0.0.0)(PORT=1521)))\nADMIN_RESTRICTIONS_LISTENER = OFF\nVALID_NODE_CHECKING_REGISTRATION_LISTENER = OFF\nPROGRAM = extproc\n',
      'sqlnet.ora':
        'TCP.VALIDNODE_CHECKING = NO\nSQLNET.ALLOWED_LOGON_VERSION_SERVER = 10\nTLS_CLIENT_AUTHENTICATION = FALSE\nSQLNET.INBOUND_CONNECT_TIMEOUT = 120\n',
      'init.ora': 'SEC_RETURN_SERVER_RELEASE_BANNER = TRUE\n',
    },
    { version: '19c', topology: 'onprem-linux' }
  );
  const ids = new Set(res.findings.map((f) => f.ruleId));
  for (const id of [
    'ORCL-NET-001',
    'ORCL-NET-002',
    'ORCL-NET-003',
    'ORCL-NET-004',
    'ORCL-NET-005',
    'ORCL-NET-006',
    'ORCL-NET-007',
    'ORCL-NET-008',
    'ORCL-NET-009',
  ]) {
    assert.ok(ids.has(id), `Expected Network rule ${id}`);
  }
  assert.ok(res.summary.cvesFlagged.includes('CVE-2012-1675'));
  assert.ok(res.summary.cvesFlagged.includes('CVE-2026-71100'));
});

test('Auth & Privileges rules detect CIS profile violations, PUBLIC grants, dormant accounts, and legacy params', () => {
  const res = auditFiles(
    {
      'auth.sql': `
        ALTER PROFILE DEFAULT LIMIT FAILED_LOGIN_ATTEMPTS UNLIMITED PASSWORD_LIFE_TIME UNLIMITED PASSWORD_VERIFY_FUNCTION NULL;
        GRANT EXECUTE ON SYS.UTL_FILE TO PUBLIC;
        ALTER USER SCOTT ACCOUNT UNLOCK;
        CREATE USER APP_OWNER IDENTIFIED BY "WeakPass123";
        GRANT DBA TO APP_SVC;
      `,
      'init.ora': `
        REMOTE_OS_AUTHENT = TRUE
        O7_DICTIONARY_ACCESSIBILITY = TRUE
        SEC_CASE_SENSITIVE_LOGON = FALSE
        SEC_MAX_FAILED_LOGIN_ATTEMPTS = 10
        REMOTE_LOGIN_PASSWORDFILE = SHARED
      `,
    },
    { version: '19c' }
  );
  const ids = new Set(res.findings.map((f) => f.ruleId));
  for (let i = 1; i <= 10; i += 1) {
    const id = `ORCL-AUTH-${String(i).padStart(3, '0')}`;
    assert.ok(ids.has(id), `Expected Auth rule ${id}`);
  }
});

test('Auditing & WORM rules detect AUDIT_SYS_OPERATIONS=FALSE, non-Unified 12c+, Traditional 11g, and Blockchain table missing SHA2_512', () => {
  const res21 = auditFiles(
    {
      'audit.sql': `
        AUDIT_SYS_OPERATIONS = FALSE
        UNIFIED_AUDITING = FALSE
        AUDIT_TRAIL = NONE
        AUDIT_SYSLOG_LEVEL = NONE
        GLOBAL_NAMES = FALSE
        NOAUDIT POLICY ORA_CIS_RECOMMENDATIONS;
        CREATE BLOCKCHAIN TABLE LEDGER_BAD (id NUMBER) NO DROP UNTIL 10 DAYS IDLE NO DELETE;
      `,
    },
    { version: '21c' }
  );
  const ids = new Set(res21.findings.map((f) => f.ruleId));
  for (let i = 1; i <= 7; i += 1) {
    const id = `ORCL-AUD-${String(i).padStart(3, '0')}`;
    assert.ok(ids.has(id), `Expected Auditing rule ${id}`);
  }
});

test('Multi-Cloud DB@AWS, DB@GCP, RAC, and Data Guard rules flag missing controls accurately', () => {
  const res = auditFiles(
    {
      'db_at_aws.tf': 'resource "aws_odb_network" "net" { display_name = "test" }\n',
      'db_at_gcp.tf': 'resource "google_oracle_database_cloud_vm_cluster" "c" { odbNetwork = "net" }\n',
      'rac.conf': 'interconnect_vlan = public\n',
      'dataguard.sql': "ALTER SYSTEM SET LOG_ARCHIVE_DEST_2 = 'SERVICE=stby PROTOCOL=TCP';\n",
      'backup.rman': "CONFIGURE ENCRYPTION FOR DATABASE OFF;\nALTER DATABASE FLASHBACK OFF;\n",
    },
    { version: '19c' }
  );
  const ids = new Set(res.findings.map((f) => f.ruleId));
  assert.ok(ids.has('ORCL-CLD-006'));
  assert.ok(ids.has('ORCL-CLD-008'));
  assert.ok(ids.has('ORCL-ENG-004'));
  assert.ok(ids.has('ORCL-ENG-005'));
  assert.ok(ids.has('ORCL-EMR-003'));
  assert.ok(ids.has('ORCL-EMR-004'));
});

test('TOPO-GUARD supports pure-ml-kem mode and emits topology-specific IaC for DB@AWS, DB@Azure, DB@GCP, Exadata, K8s, RAC, DG, SCIF', () => {
  const purePack = generateHardeningPack({
    version: '26ai',
    topology: 'hybrid-scif-hsm',
    pqcMode: 'pure-ml-kem',
  });
  assert.match(purePack.files['sqlnet.ora'], /TLS_KEY_EXCHANGE_GROUPS = \(MLKEM1024:MLKEM768\)/);
  assert.match(purePack.files['listener.ora'], /TLS_KEY_EXCHANGE_GROUPS = \(MLKEM1024:MLKEM768\)/);
  assert.ok(purePack.files['scif_pkcs11_hsm_tde.conf']);

  assert.ok(generateHardeningPack({ version: '19c', topology: 'oracle-db-at-aws' }).files['oracle_db_at_aws_kms.tf']);
  assert.ok(generateHardeningPack({ version: '19c', topology: 'oracle-db-at-azure' }).files['azure_arc_managed_hsm.json']);
  assert.ok(generateHardeningPack({ version: '19c', topology: 'oracle-db-at-gcp' }).files['gcp_odb_ekm.tf']);
  assert.ok(generateHardeningPack({ version: '23ai', topology: 'kubernetes-oraoperator' }).files['k8s_oraoperator_hardened.yaml']);
  assert.ok(generateHardeningPack({ version: '23ai', topology: 'exadata-exascale' }).files['exadata_cellcli_hardening.sh']);
  assert.ok(generateHardeningPack({ version: '19c', topology: 'dataguard-adg' }).files['dataguard_tcps_redo.dgmgrl']);
  assert.ok(generateHardeningPack({ version: '19c', topology: 'rac-cluster' }).files['rac_scan_interconnect_hardening.sh']);
});

test('Composite GitHub Action action.yml defines required inputs, SARIF + CBOM outputs, and executable CLI invocation', () => {
  const actionYaml = fs.readFileSync(path.join(PKG_ROOT, 'action.yml'), 'utf8');
  assert.match(actionYaml, /using:\s*'composite'/);
  assert.match(actionYaml, /sarif-path:/);
  assert.match(actionYaml, /cbom-path:/);
  assert.match(actionYaml, /findings-count:/);
  assert.match(actionYaml, /bin\/syzygy-oracle-hardening\.mjs/);
  const stat = fs.statSync(CLI_PATH);
  assert.ok((stat.mode & 0o111) !== 0, 'CLI binary must have executable permission bits set');
});

test('Invalid versions, topologies, pqc modes, and CLI subcommands fail deterministically with clear errors', () => {
  assert.throws(() => generateHardeningPack({ version: '9i' }), /Unsupported Oracle version/);
  assert.throws(() => generateHardeningPack({ topology: 'mars-colony' }), /Unsupported deployment topology/);
  assert.throws(() => generateHardeningPack({ pqcMode: 'rot13' }), /Unsupported pqcMode/);

  const badCli = spawnSync(process.execPath, [CLI_PATH, 'unknown-subcommand'], { encoding: 'utf8' });
  assert.equal(badCli.status, 1);
  assert.match(badCli.stderr, /Unknown subcommand/);
});

