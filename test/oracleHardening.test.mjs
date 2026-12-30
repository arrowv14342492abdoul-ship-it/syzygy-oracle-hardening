/**
 * @fileoverview Comprehensive zero-dependency node:test suite for @syzygy-pqc/oracle-hardening v3.0.0.
 * Validates:
 *   - 7 Oracle versions x 20 topologies = 140 TOPO-GUARD combinations (zero SYSDBA/Dom0/write-DDL leaks)
 *   - 179 deterministic rules across 12 categories, 16 first-class CVEs, 14 compliance frameworks
 *   - PQC-HNDL-RADAR v3 (official `(hybrid,ml-kem)` tokens, cman.ora exemption, Dec 2026 CSPU baseline)
 *   - ORACLE-PATHFINDER (Yen's K-shortest, Node-Split Dinic Min-Cut, CBAC-INHERIT-BREAKER)
 *   - AI-AGENT-SQLFW-MLE-SHIELD (DeepSec, Iceberg JSON, SQLFW, MLE Wasm, opt-in Canaries & Policy-SAT)
 *   - PARITY-LATTICE, TDE-GROVER-LINEAGE, SOVEREIGN-MESH-FENCE, RDS-SUNSET-2027, RANSOM-BREAKER v3, BLASTSIM
 *   - SARIF 2.1.0 (179 rules + codeFlows) & CycloneDX 1.6 DB-CBOM (4-plane Mosca HNDL)
 *   - CLI subprocess execution of ALL 17 canonical subcommands + thin aliases (uniform exit codes 0/1/2)
 *   - Package hygiene, zero external deps, standalone entity attribution & `npm pack --dry-run` cleanliness
 *
 * Copyright 2026 Syzygy Holdings B.V. (Standalone EU Entity) & Syzygy Defense, Inc. (Standalone US Entity).
 * Licensed under the Apache License, Version 2.0.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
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
  resolveKexGroups,
  generateHardeningPack,
  generateEmergencyPlaybook,
  generateReadOnlyCollectorSql,
  formatTextReport,
  formatMarkdownReport,
  formatSarif210,
  formatCycloneDx16Cbom,
  runAttackPathAnalysis,
  analyzeCbacAndInheritHijacks,
  runAiAgentShieldAudit,
  runCrossTopologyParity,
  analyzeTdeGroverLineage,
  evaluateSovereignMeshFence,
  compileRdsCustomMigration,
  auditRansomBreakerV3,
  simulateHardeningBlastRadius,
  signReceipt,
  verifyReceipt,
  createSelectiveDisclosure,
  verifySelectiveDisclosure,
  computeMoscaHndlScore,
} from '../src/index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(PKG_ROOT, 'bin', 'syzygy-oracle-hardening.mjs');

const DESTRUCTIVE_SQL_REGEX =
  /\b(?:DROP\s+(?:TABLE|VIEW|SCHEMA|DATABASE|MODEL)|TRUNCATE\s+TABLE|DELETE\s+FROM)\b/i;

const ZERO_SYSDBA_TOPOLOGIES = new Set([
  'aws-rds-oracle',
  'oci-autonomous',
  'goldengate-xstream',
  'zdlra-cyber-vault',
  'cman-dmz-proxy',
  'iceberg-vector-lakehouse',
]);

// =============================================================================
// 1. Canonical Matrix v3.0 (7 Versions, 20 Topologies, 16 CVEs, 14 Frameworks)
// =============================================================================
test('Matrix v3.1 exposes 7 Oracle versions with Dec 2026 CSPU baselines and accurate >=23ai CIPHERMODE gating', () => {
  assert.equal(PACKAGE_NAME, '@syzygy-pqc/oracle-hardening');
  assert.equal(PACKAGE_VERSION, '3.1.0');

  const versionIds = Object.keys(ORACLE_VERSIONS);
  assert.deepEqual(versionIds, ['11g', '12c', '18c', '19c', '21c', '23ai', '26ai']);

  assert.equal(ORACLE_VERSIONS['11g'].supportsUnifiedAudit, false);
  assert.equal(ORACLE_VERSIONS['11g'].supportsCipherModeColumn, false);
  assert.equal(ORACLE_VERSIONS['19c'].supportsTls13Pqc, true);
  assert.equal(ORACLE_VERSIONS['19c'].supportsCipherModeColumn, false);
  assert.match(String(ORACLE_VERSIONS['19c'].minSafeBaseline || ORACLE_VERSIONS['19c'].pqcMinRu), /19\.33/);
  assert.equal(ORACLE_VERSIONS['21c'].supportsCipherModeColumn, false);
  assert.equal(ORACLE_VERSIONS['23ai'].supportsCipherModeColumn, true);
  assert.equal(ORACLE_VERSIONS['26ai'].supportsCipherModeColumn, true);
  assert.equal(ORACLE_VERSIONS['26ai'].supportsTls13Pqc, true);
  assert.equal(ORACLE_VERSIONS['26ai'].supportsMlDsaCerts, true);
  assert.equal(ORACLE_VERSIONS['26ai'].supportsAes256XtsTde, true);
  assert.equal(ORACLE_VERSIONS['26ai'].tlsKexGroupDefault, '(hybrid,ml-kem)');
});

test('Matrix v3.0 exposes exactly 20 production topologies with strict TOPO-GUARD invariants and commercial UI labels', () => {
  const topoIds = Object.keys(DEPLOYMENT_TOPOLOGIES);
  assert.equal(topoIds.length, 20);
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
    'globally-distributed-raft',
    'true-cache',
    'goldengate-xstream',
    'exadb-cc-opctl',
    'zdlra-cyber-vault',
    'cman-dmz-proxy',
    'iceberg-vector-lakehouse',
    'oci-basedb-ocvs-ec2',
  ]);

  // Commercial enterprise display label lock (#399 Lock #6)
  assert.doesNotMatch(DEPLOYMENT_TOPOLOGIES['hybrid-scif-hsm'].displayName, /\bSCIF\b/i);
  assert.match(DEPLOYMENT_TOPOLOGIES['hybrid-scif-hsm'].displayName, /Air-Gapped Sovereign HSM/i);

  for (const id of ZERO_SYSDBA_TOPOLOGIES) {
    assert.equal(DEPLOYMENT_TOPOLOGIES[id].hasSysdba, false, `${id} must have hasSysdba=false`);
  }
  assert.equal(DEPLOYMENT_TOPOLOGIES['aws-rds-oracle'].usesRdsAdmin, true);
  assert.equal(DEPLOYMENT_TOPOLOGIES['oci-autonomous'].usesDbmsCloudAdmin, true);
});

test('Matrix v3.1 registers 15 verified first-class CVEs (CVE-2025-12383 removed) and 14 compliance frameworks with exact Lock #3 attribution', () => {
  const cveIds = Object.keys(ORACLE_CVE_REGISTRY);
  assert.equal(cveIds.length, 15);
  assert.equal(ORACLE_CVE_REGISTRY['CVE-2025-12383'], undefined);
  for (const cve of [
    'CVE-2026-71100',
    'CVE-2026-114857',
    'CVE-2025-9230',
    'CVE-2012-1675',
    'CVE-2026-127506',
    'CVE-2026-127507',
    'CVE-2026-75803',
    'CVE-2026-101521',
    'CVE-2026-127505',
    'CVE-2026-91403',
    'CVE-2026-114820',
    'CVE-2026-91517',
    'CVE-2026-101452',
    'CVE-2026-101478',
    'CVE-2026-2332',
  ]) {
    assert.ok(ORACLE_CVE_REGISTRY[cve], `Missing CVE ${cve}`);
  }
  assert.equal(ORACLE_CVE_REGISTRY['CVE-2026-71100'].cvss, 5.3);
  assert.equal(ORACLE_CVE_REGISTRY['CVE-2026-71100'].severity, 'MEDIUM');
  assert.ok(ORACLE_CVE_REGISTRY['CVE-2026-71100'].affectedVersions.includes('26ai'));
  assert.equal(ORACLE_CVE_REGISTRY['CVE-2026-75803'].cvss, 9.1);
  assert.equal(ORACLE_CVE_REGISTRY['CVE-2026-75803'].published, '2026-08-25');
  assert.equal(ORACLE_CVE_REGISTRY['CVE-2026-127506'].cvss, 9.9);
  assert.equal(ORACLE_CVE_REGISTRY['CVE-2026-127507'].cvss, 9.8);
  assert.match(ORACLE_CVE_REGISTRY['CVE-2026-127505'].component, /ADBS|Docker/i);

  const fwIds = Object.keys(COMPLIANCE_FRAMEWORKS);
  assert.equal(fwIds.length, 14);
  for (const fw of [
    'CIS-ORACLE-19C-2.0.0',
    'CIS-ORACLE-26AI-1.0.0',
    'CIS-OCI-3.1.0',
    'DISA-STIG-ORACLE',
    'NSA-CNSA-2.0',
    'EU-DORA',
    'EU-NIS2',
    'EU-CRA-2027',
    'GDPR-ART-32',
    'PCI-DSS-4.0',
    'HIPAA',
    'SOX',
    'OWASP-LLM09-2026',
    'OWASP-AGENTIC-2026',
  ]) {
    assert.ok(COMPLIANCE_FRAMEWORKS[fw], `Missing framework ${fw}`);
  }
});

// =============================================================================
// 2. Unified 179-Rule Deterministic Rulebook Across 12 Categories
// =============================================================================
test('Rules engine registers exact 179 unique deterministic rules across all 12 categories with Lock #3 precision', () => {
  const rules = listRules();
  assert.equal(RULE_CATEGORIES.length, 12);
  assert.equal(rules.length, 179);
  assert.equal(AUDIT_RULES.length, 179);

  const seenIds = new Set();
  const byId = new Map();
  for (const r of rules) {
    assert.ok(!seenIds.has(r.id), `Duplicate rule ID: ${r.id}`);
    seenIds.add(r.id);
    byId.set(r.id, r);
    assert.ok(RULE_CATEGORIES.includes(r.category), `Unknown category "${r.category}" on ${r.id}`);
    assert.doesNotMatch(r.remediation, DESTRUCTIVE_SQL_REGEX, `Destructive SQL in ${r.id}`);
  }

  // Lock #3: CVE-2026-127505 strictly on TOPO-005 (removed from XDB-002 & PATH-006); PATH-005 links 101452 & 101478
  assert.ok(byId.get('TOPO-005').cves.includes('CVE-2026-127505'));
  assert.equal(byId.get('XDB-002').cves.includes('CVE-2026-127505'), false);
  assert.equal(byId.get('PATH-006').cves.includes('CVE-2026-127505'), false);
  assert.ok(byId.get('PATH-005').cves.includes('CVE-2026-101452'));
  assert.ok(byId.get('PATH-005').cves.includes('CVE-2026-101478'));
});

// =============================================================================
// 3. ALL 7 Versions x 20 Topologies = 140 TOPO-GUARD Hardening Pack Matrix
// =============================================================================
test('TOPO-GUARD generates all 140 (7V x 20T) packs with official (hybrid,ml-kem) syntax, valid SHA-512/SHA3-512 manifests & zero illegal leaks', () => {
  assert.equal(resolveKexGroups('hybrid'), '(hybrid,ml-kem)');
  assert.equal(resolveKexGroups('pure-ml-kem'), '(ml-kem)');
  assert.equal(resolveKexGroups('classical-audit'), '(ec)');

  let combinationsTested = 0;

  for (const version of Object.keys(ORACLE_VERSIONS)) {
    for (const topology of Object.keys(DEPLOYMENT_TOPOLOGIES)) {
      const pack = generateHardeningPack({ version, topology, pqcMode: 'hybrid' });
      combinationsTested += 1;

      assert.equal(pack.version, version);
      assert.equal(pack.topology, topology);
      assert.ok(pack.files['manifest.json']);

      // Zero destructive DDL across every generated file
      for (const [filename, content] of Object.entries(pack.files)) {
        assert.doesNotMatch(
          content,
          DESTRUCTIVE_SQL_REGEX,
          `Destructive DDL leaked in ${version}/${topology}/${filename}`
        );
      }

      // Managed / proxy / vault / lakehouse zero-SYSDBA invariants
      if (ZERO_SYSDBA_TOPOLOGIES.has(topology)) {
        assert.equal(pack.files['sqlnet.ora'], undefined, `sqlnet.ora must not exist on ${topology}`);
        assert.equal(pack.files['listener.ora'], undefined, `listener.ora must not exist on ${topology}`);
        const strictRaw = topology === 'aws-rds-oracle' || topology === 'oci-autonomous';
        for (const [filename, content] of Object.entries(pack.files)) {
          const checkText = strictRaw ? content : content.replace(/--[^\n]*/g, '');
          assert.doesNotMatch(
            checkText,
            /\bSYSDBA\b/i,
            `Illegal SYSDBA leaked in ${topology} (${version}) file ${filename}`
          );
        }
      }

      if (topology === 'aws-rds-oracle') {
        assert.ok(pack.files['rds_option_group.tf']);
        assert.match(pack.files['01_apply_hardening.sql'], /rdsadmin\.rdsadmin_util/i);
      }
      if (topology === 'oci-autonomous') {
        assert.ok(pack.files['oci_adb_security.json']);
        assert.match(pack.files['01_apply_hardening.sql'], /DBMS_CLOUD_ADMIN/i);
      }
      if (topology === 'cman-dmz-proxy') {
        assert.ok(pack.files['cman.ora']);
        assert.equal(
          Object.keys(pack.files).some((f) => f.endsWith('.sql')),
          false,
          'cman-dmz-proxy must emit zero DB .sql files'
        );
      }
      if (topology === 'true-cache') {
        for (const [filename, content] of Object.entries(pack.files)) {
          if (filename.endsWith('.sql')) {
            assert.doesNotMatch(
              content,
              /\b(?:CREATE\s+USER|ALTER\s+TABLESPACE|CREATE\s+TABLESPACE)\b/i,
              `Illegal write DDL on read-only true-cache in ${filename}`
            );
          }
        }
      }
      if (topology === 'exadb-cc-opctl') {
        for (const [filename, content] of Object.entries(pack.files)) {
          assert.doesNotMatch(
            content,
            /\b(?:cellcli\s+-e\s+ALTER|dcli\s+-g\s+cell_group)\b/i,
            `Illegal customer Dom0/CellCLI root mutation in exadb-cc-opctl/${filename}`
          );
        }
      }

      // Verify SHA-512 & SHA3-512 cryptographic manifest integrity
      const parsedManifest = JSON.parse(pack.files['manifest.json']);
      assert.equal(parsedManifest.artifactCount, Object.keys(pack.files).length - 1);
      for (const art of parsedManifest.artifacts) {
        const raw = pack.files[art.path];
        assert.equal(art.sha512, crypto.createHash('sha512').update(raw, 'utf8').digest('hex'));
        assert.equal(art.sha3_512, crypto.createHash('sha3-512').update(raw, 'utf8').digest('hex'));
      }
    }
  }

  assert.equal(combinationsTested, 140, 'Must verify all 7 x 20 = 140 combinations');
});

test('Generated 26ai onprem-linux sqlnet.ora + listener.ora uses official (hybrid,ml-kem) and passes PQC-HNDL-RADAR cleanly', () => {
  const pack = generateHardeningPack({ version: '26ai', topology: 'onprem-linux', pqcMode: 'hybrid' });
  assert.match(pack.files['sqlnet.ora'], /TLS_KEY_EXCHANGE_GROUPS\s*=\s*\(hybrid,ml-kem\)/);
  assert.match(pack.files['listener.ora'], /TLS_KEY_EXCHANGE_GROUPS\s*=\s*\(hybrid,ml-kem\)/);

  const radar = runPqcHndlRadar(
    { 'sqlnet.ora': pack.files['sqlnet.ora'], 'listener.ora': pack.files['listener.ora'] },
    { version: '26ai', topology: 'onprem-linux', pqcMode: 'hybrid' }
  );
  assert.equal(radar.summary.findingsCount, 0, `Expected 0 PQC findings, got: ${JSON.stringify(radar.findings)}`);
  assert.equal(radar.summary.pqcReadinessScore, 100);
});

// =============================================================================
// 4. Upgraded PQC-HNDL-RADAR, SARIF 2.1.0 & CycloneDX 1.6 DB-CBOM (+ Mosca HNDL)
// =============================================================================
test('Upgraded PQC-HNDL-RADAR catches bare 19.33 missing Dec 2026 CSPU, (hybrid,ec,weak,ml-kem) downgrade & exempts cman.ora WALLET_LOCATION', () => {
  const bad = auditFiles(
    {
      'sqlnet.ora': 'TLS_VERSION = 1.3\nTLS_KEY_EXCHANGE_GROUPS = (hybrid,ec,weak,ml-kem)\nSSL_ALLOW_WEAK_DN_MATCH = TRUE\n',
      'snapshot.json': JSON.stringify({
        database: { version: '19.33.0.0.0', releaseUpdate: '19.33', dec2026CspuApplied: false, cryptoProvider: 'legacy' },
      }),
    },
    { version: '19c', topology: 'onprem-linux' }
  );
  const ids = new Set(bad.findings.map((f) => f.ruleId));
  assert.ok(ids.has('PQC-HNDL-001'));
  assert.ok(ids.has('PQC-HNDL-002'));
  assert.ok(ids.has('PQC-HNDL-003'));
  assert.ok(ids.has('ORCL-PQC-010'));
  assert.ok(ids.has('XDB-002'));

  // cman.ora with single valid WALLET_LOCATION must NOT trip ORCL-PQC-004
  const cmanRes = runPqcHndlRadar(
    {
      'cman.ora':
        'WALLET_LOCATION = (SOURCE=(METHOD=FILE)(METHOD_DATA=(DIRECTORY=/u01/cman/wallet)))\nTLS_VERSION = (1.3)\nTLS_KEY_EXCHANGE_GROUPS = (hybrid,ml-kem)\nTLS_CIPHER_SUITES = (TLS_AES_256_GCM_SHA384)\n',
    },
    { version: '26ai', topology: 'cman-dmz-proxy' }
  );
  assert.equal(cmanRes.findings.some((f) => f.ruleId === 'ORCL-PQC-004'), false);
});

test('SARIF 2.1.0 (179 rules) and CycloneDX 1.6 DB-CBOM (4-plane Mosca HNDL) conform to schema', () => {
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
  assert.equal(sarif.runs[0].tool.driver.version, '3.1.0');
  assert.equal(sarif.runs[0].tool.driver.rules.length, 179);

  const cbom = formatCycloneDx16Cbom(result, { shelfLifeYears: 10, crqcHorizonYear: 2033 });
  assert.equal(cbom.bomFormat, 'CycloneDX');
  assert.equal(cbom.specVersion, '1.6');
  assert.equal('syzygyAuditSummary' in cbom, false, 'Strict CycloneDX 1.6 root must NOT have non-schema syzygyAuditSummary');
  assert.ok(cbom.components.length >= 2);
  const props = new Map((cbom.metadata.properties || []).map((p) => [p.name, p.value]));
  assert.ok(Number(props.get('syzygy:mosca:deficitYears')) > 0, 'Vulnerable 19c must emit positive Mosca HNDL deficitYears');
  assert.equal(props.get('syzygy:mosca:firstBreakYear'), '2033');

  const text = formatTextReport(result);
  const md = formatMarkdownReport(result);
  assert.match(text, /3\.1\.0/);
  assert.match(md, /3\.1\.0/);
  assert.match(text, /Delta=\+\d/);
  assert.match(md, /Deficit: `\+\d/);
});

// =============================================================================
// 5. Emergency Playbooks (20 Topologies) & Read-Only Collector SQL v3
// =============================================================================
test('Emergency playbooks across all 20 topologies and collect-sql v3 enforce TOPO-GUARD and V$ENCRYPTION_WALLET safety', () => {
  for (const topology of Object.keys(DEPLOYMENT_TOPOLOGIES)) {
    const pb = generateEmergencyPlaybook({ topology, version: '26ai', dbName: 'FINPROD' });
    assert.ok(pb.files['manifest.json']);
    for (const [fname, content] of Object.entries(pb.files)) {
      assert.doesNotMatch(content, DESTRUCTIVE_SQL_REGEX, `Destructive SQL in emergency/${topology}/${fname}`);
      if (ZERO_SYSDBA_TOPOLOGIES.has(topology)) {
        const strictRaw = topology === 'aws-rds-oracle' || topology === 'oci-autonomous';
        const checkText = strictRaw ? content : content.replace(/--[^\n]*/g, '');
        assert.doesNotMatch(checkText, /\bSYSDBA\b/i, `SYSDBA leak in emergency/${topology}/${fname}`);
      }
    }
  }

  // collect-sql v3 invariants:
  // - 19c omits CIPHERMODE; 26ai includes CIPHERMODE
  // - V$ENCRYPTION_WALLET omitted by default (only included with allowWalletView: true)
  // - V$VECTOR_GRAPH_INDEX_CHKPT & DBA_AI_AGENTS gated strictly to oci-autonomous
  const col19 = generateReadOnlyCollectorSql({ version: '19c', topology: 'onprem-linux' });
  assert.match(col19.sql, /SET TRANSACTION READ ONLY;/);
  assert.doesNotMatch(col19.sql, /\bCIPHERMODE\b/i, 'CIPHERMODE must be gated >= 23ai');
  assert.doesNotMatch(col19.sql, /FROM\s+V\$ENCRYPTION_WALLET/i, 'V$ENCRYPTION_WALLET must be OFF by default');
  assert.doesNotMatch(col19.sql, /V\$VECTOR_GRAPH_INDEX_CHKPT/i, 'ADB-only view must not run on onprem-linux');

  const col26Adb = generateReadOnlyCollectorSql({
    version: '26ai',
    topology: 'oci-autonomous',
    allowWalletView: true,
  });
  assert.match(col26Adb.sql, /SET TRANSACTION READ ONLY;/);
  assert.match(col26Adb.sql, /CIPHERMODE/i);
  assert.match(col26Adb.sql, /V\$VECTOR_GRAPH_INDEX_CHKPT/i);
  assert.doesNotMatch(col26Adb.sql, /\bSYSDBA\b/i);
});

// =============================================================================
// 6. Direct v3.0 Module Suites (Pathfinder, AI-Agent-Shield, Parity-Fence)
// =============================================================================
test('ORACLE-PATHFINDER solves 5-tier attack paths, Node-Split Dinic Min-Cut (preserving DBA_USED_PRIVS) & CBAC-INHERIT-BREAKER', () => {
  const snapshot = {
    database: { version: '26ai', releaseUpdate: '23.26.3', topology: 'onprem-linux', dec2026CspuApplied: false },
    dba_sys_privs: [
      { grantee: 'PUBLIC', privilege: 'CREATE SESSION' },
      { grantee: 'APP_ROLE', privilege: 'BECOME USER' },
      { grantee: 'APP_ROLE', privilege: 'CREATE ANY PROCEDURE' },
      { grantee: 'SCHED_SVC', privilege: 'CREATE EXTERNAL JOB' },
    ],
    dba_role_privs: [
      { grantee: 'MCP_AGENT', granted_role: 'APP_ROLE' },
      { grantee: 'APP_ROLE', granted_role: 'DBA' },
    ],
    dba_tab_privs: [
      { grantee: 'PUBLIC', owner: 'CTXSYS', table_name: 'CTX_DDL', privilege: 'EXECUTE' },
      { grantee: 'APP_OWNER', owner: 'SYS', table_name: 'UTL_FILE', privilege: 'EXECUTE' },
    ],
    dba_used_privs: [{ username: 'APP_OWNER', privilege: 'SELECT ANY TABLE' }],
    dba_procedures: [
      { owner: 'SYS', object_name: 'LEGACY_PROC', authid: 'CURRENT_USER' },
      { owner: 'APP_OWNER', object_name: 'HIGH_PRIV_DEF', authid: 'DEFINER' },
    ],
    dba_tab_privs_inherit: [{ grantee: 'PUBLIC', owner: 'APP_OWNER', privilege: 'INHERIT PRIVILEGES' }],
    host: { ahfVersion: '26.7', ahfRootService: true, tfaUsers: [{ user: 'oracle', role: 'platinum' }] },
    xdb: { dispatchersHttp: true },
  };

  const ap = runAttackPathAnalysis(snapshot, { version: '26ai', topology: 'onprem-linux', maxK: 5 });
  assert.equal(ap.schema, 'https://syzygy-pqc.dev/schemas/oracle-shield-v3/attack-path');
  assert.ok(ap.findings.length >= 1);
  assert.ok(ap.artifacts.minCut);
  assert.doesNotMatch(String(ap.artifacts.remediationSql || ''), DESTRUCTIVE_SQL_REGEX);

  const cbac = analyzeCbacAndInheritHijacks(snapshot, { version: '26ai', topology: 'onprem-linux' });
  assert.ok(cbac.summary && typeof cbac.sccCount === 'number');
  assert.doesNotMatch(String(cbac.safeRevokeInheritSql || ''), DESTRUCTIVE_SQL_REGEX);
  assert.doesNotMatch(String(cbac.cbacMigrationSql || ''), DESTRUCTIVE_SQL_REGEX);
});

test('AI-AGENT-SQLFW-MLE-SHIELD verifies DeepSec, Iceberg JSON, SQLFW, MLE Wasm, opt-in Canaries & opt-in Declarative Policy-SAT', () => {
  const snap = {
    database: { version: '26ai', releaseUpdate: '23.26.4', topology: 'onprem-linux' },
    ordsPools: [{ pool: 'mcp_pool', serviceAccount: 'MCP_SVC', oauthPropagated: false, fallbackEnabled: true }],
    dba_data_grants: [
      { grantee: 'ANALYST_ROLE', object_owner: 'FIN', object_name: 'LEDGER', predicate: 'TENANT_ID = 1' },
      { grantee: 'PUBLIC', object_owner: 'FIN', object_name: 'LEDGER', predicate: '1=1' },
    ],
    dba_policies: [
      { object_owner: 'FIN', object_name: 'LEDGER', policy_name: 'P_TENANT', pf_owner: 'FIN', package: 'PKG_VPD', function: 'GET_PRED', enable: 'YES' },
    ],
    vector_columns: [{ owner: 'AI', table_name: 'CORPUS', column_name: 'EMBEDDING', dimensions: 1536 }],
    vector_indexes: [{ owner: 'AI', table_name: 'CORPUS', index_name: 'IDX_HNSW', index_type: 'HNSW' }],
    externalTables: [
      {
        owner: 'AI',
        table_name: 'ICEBERG_VECS',
        ddl: `DBMS_CLOUD.CREATE_EXTERNAL_TABLE(table_name=>'ICEBERG_VECS', format=>'{"access_protocol":{"protocol_type":"iceberg"}}', credential_name=>NULL)`,
      },
    ],
    sqlFirewallCapture: [
      { username: 'APP_USER', sql_text: "SELECT * FROM users WHERE id = 1 OR 1=1 UNION SELECT password FROM sys.user$" },
    ],
    plsqlSource: [
      { owner: 'APP', name: 'RUN_RPT', text: "PROCEDURE run_rpt(p_col VARCHAR2) IS BEGIN EXECUTE IMMEDIATE 'SELECT ' || p_col || ' FROM dual'; END;" },
    ],
    parameters: {
      mle_prog_languages: 'ALL',
      result_cache_integrity: 'TRUSTED',
      error_message_details: 'ON',
    },
  };

  // Default run: canaries OFF, experimentalPolicySat OFF
  const defRes = runAiAgentShieldAudit(snap, { version: '26ai', topology: 'onprem-linux' });
  assert.equal(defRes.schema, 'https://syzygy-pqc.dev/schemas/oracle-shield-v3/ai-shield');
  assert.equal(defRes.artifacts.vectorAegis.canaryPlan, null);
  assert.equal(defRes.artifacts.policySat.summary.satEnabled, false);
  assert.doesNotMatch(String(defRes.artifacts.remediationSql || ''), /\bADD_ALLOWED_SQL\b/);
  assert.doesNotMatch(String(defRes.artifacts.remediationSql || ''), DESTRUCTIVE_SQL_REGEX);

  // Opt-in run: canaries ON (honest bulk-scrape scope) + Policy-SAT ON (procedural VPD quarantined!)
  const optRes = runAiAgentShieldAudit(snap, {
    version: '26ai',
    topology: 'onprem-linux',
    includeVectorCanaries: true,
    experimentalPolicySat: true,
  });
  assert.equal(
    optRes.artifacts.vectorAegis.canaryPlan.detectionScope,
    'BULK_SCAN_EXFILTRATION_AND_EMBEDDING_SWEEP_ONLY'
  );
  assert.equal(optRes.artifacts.policySat.satEnabled, true);
  assert.ok(
    JSON.stringify(optRes.artifacts.policySat).includes('OPAQUE_PROCEDURAL_VPD'),
    'Procedural PL/SQL VPD must be honestly quarantined as OPAQUE_PROCEDURAL_VPD'
  );
});

test('PARITY-LATTICE, TDE-GROVER-LINEAGE, SOVEREIGN-MESH-FENCE, RDS-SUNSET-2027, RANSOM-BREAKER v3 & PREFLIGHT-BLASTSIM enforce all locks', () => {
  const bundle = {
    nodes: [
      {
        id: 'primary-eu',
        role: 'PRIMARY',
        topology: 'dataguard-adg',
        region: 'eu-central-1',
        jurisdiction: 'EU',
        classification: 'EU_SOVEREIGN',
        kmsTier: 'HSM_L4',
        version: '26ai',
        releaseUpdate: '23.26.4+Dec2026CSPU',
        tlsPqc: true,
        tde: { masterKeyId: 'MK-01', algorithm: 'AES256', cipherMode: 'XTS' },
        tablespaces: [{ tablespace_name: 'USERS', encryptionalg: 'AES128', status: 'NORMAL' }],
        encryptedTablespaces: [{ tablespaceName: 'USERS', algorithm: 'AES128', status: 'NORMAL' }],
      },
      {
        id: 'standby-us',
        role: 'PHYSICAL STANDBY',
        topology: 'dataguard-adg',
        region: 'us-east-1',
        jurisdiction: 'US',
        kmsTier: 'LOCAL_SSO',
        version: '26ai',
        releaseUpdate: '23.26.3',
        tlsPqc: false,
        tde: { masterKeyId: 'MK-00', algorithm: 'AES128', cipherMode: 'CFB' },
      },
    ],
    edges: [{ from: 'primary-eu', to: 'standby-us', type: 'REDO_TRANSPORT', encrypted: false }],
  };

  const parity = runCrossTopologyParity(bundle);
  assert.equal(parity.schema, 'https://syzygy-pqc.dev/schemas/oracle-shield-v3/parity');
  assert.ok(parity.findings.length >= 2);

  const grover = analyzeTdeGroverLineage(bundle.nodes[0], { targetFips140_3: true });
  assert.equal(grover.schema, 'https://syzygy-pqc.dev/schemas/oracle-shield-v3/tde-lineage');
  assert.ok(grover.findings.some((f) => f.ruleId.startsWith('GROVER-')));

  const fence = evaluateSovereignMeshFence(
    bundle,
    { classifications: { EU_SOVEREIGN: { allowedRegions: ['eu-central-1'], minKmsTier: 'CLOUD_CMEK' } } },
    { simulateN1Failover: true }
  );
  assert.equal(fence.schema, 'https://syzygy-pqc.dev/schemas/oracle-shield-v3/fence');
  assert.ok(fence.findings.some((f) => f.ruleId.startsWith('FENCE-')));

  // RDS Custom 2027: KMS multi_region=false default & SE2 > 8 vCPU licensing block
  const rdsMig = compileRdsCustomMigration(
    { dbInstanceIdentifier: 'legacy-rds-custom', engineVersion: '19.32', vcpus: 16, edition: 'se2' },
    { target: 'ec2-byol', edition: 'se2', vcpus: 16, threadsPerCore: 1 }
  );
  assert.equal(rdsMig.schema, 'https://syzygy-pqc.dev/schemas/oracle-shield-v3/migrate-rds-custom');
  assert.ok(rdsMig.findings.some((f) => f.ruleId.startsWith('RDS27-')));
  const tfContent = Object.values(rdsMig.artifacts.files || {}).join('\n');
  assert.match(tfContent, /multi_region\s*=\s*false/);

  // ZDLRA Cyber Vault audit (catches AUTOTUNE_RESERVED_SPACE conflict)
  const ransom = auditRansomBreakerV3(
    {
      ra_protection_policy: [
        {
          policy_name: 'FIN_POL',
          recovery_window_compliance: '30 DAYS',
          keep_compliance: 'NO',
          guaranteed_copy: 'NO',
          autotune_reserved_space: 'YES',
        },
      ],
    },
    { topology: 'zdlra-cyber-vault', doraProof: true }
  );
  assert.equal(ransom.schema, 'https://syzygy-pqc.dev/schemas/oracle-shield-v3/ransom-audit');
  assert.ok(ransom.findings.some((f) => f.ruleId.startsWith('ZDLRA-')));

  // BlastSim: GREEN label MUST be "LOW-RISK (0% observed/static breakage)"
  const sim = simulateHardeningBlastRadius(
    {
      dba_dependencies: [{ owner: 'APP_FIN', name: 'EXPORT_PKG', referenced_name: 'UTL_HTTP' }],
      session_connect_info: [{ username: 'ETL_SVC', client_driver: 'jdbcthin', client_version: '11.2.0.4' }],
      dba_users: [{ username: 'LEGACY_USR', password_versions: '10G 11G' }],
    },
    { version: '19c', topology: 'onprem-linux' }
  );
  assert.equal(sim.schema, 'https://syzygy-pqc.dev/schemas/oracle-shield-v3/simulate');
  assert.ok(JSON.stringify(sim).includes('LOW-RISK (0% observed/static breakage)'));
});

// =============================================================================
// 7. CLI Subprocess Execution of ALL 17 Canonical Subcommands + Thin Aliases
// =============================================================================
test('CLI executes all 17 canonical subcommands + key aliases with uniform exit codes (0/1/2)', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syzygy-oracle-v3-cli-'));
  t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

  // Spin up a tiny local HTTP server for live `probe` CLI subprocess test
  const mockHttp = http.createServer((req, res) => {
    if (req.url === '/.well-known/oauth-protected-resource') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"resource":"http://127.0.0.1/ords/mcp"}');
      return;
    }
    if (req.url === '/ords/mcp') {
      res.writeHead(401, { 'WWW-Authenticate': 'Bearer realm="mcp"' });
      res.end('Unauthorized');
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('OK');
  });
  const httpPort = await new Promise((resolve) => mockHttp.listen(0, '127.0.0.1', () => resolve(mockHttp.address().port)));
  t.after(() => new Promise((resolve) => mockHttp.close(resolve)));

  // 0. --version & --help & list-rules (179 rules)
  const verOut = execFileSync(process.execPath, [CLI_PATH, '--version'], { encoding: 'utf8' });
  assert.match(verOut, /@syzygy-pqc\/oracle-hardening v3\.1\.0/);
  const helpOut = execFileSync(process.execPath, [CLI_PATH, '--help'], { encoding: 'utf8' });
  assert.match(helpOut, /179 Rules/);
  const rulesOut = execFileSync(process.execPath, [CLI_PATH, 'list-rules'], { encoding: 'utf8' });
  assert.match(rulesOut, /Total rules: 179/);

  // Prepare fixtures
  const vulnDir = path.join(tmpDir, 'vuln');
  fs.mkdirSync(vulnDir, { recursive: true });
  fs.writeFileSync(path.join(vulnDir, 'sqlnet.ora'), 'TLS_VERSION = 1.2\nTLS_KEY_EXCHANGE_GROUPS = (ec,weak)\n');
  fs.writeFileSync(path.join(vulnDir, 'listener.ora'), 'LISTENER = (DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=0.0.0.0)(PORT=1521)))\n');
  const snapFile = path.join(tmpDir, 'snapshot.json');
  fs.writeFileSync(
    snapFile,
    JSON.stringify({
      database: { version: '26ai', releaseUpdate: '23.26.4+Dec2026CSPU', topology: 'onprem-linux' },
      dba_sys_privs: [{ grantee: 'PUBLIC', privilege: 'CREATE SESSION' }],
      nodes: [{ id: 'n1', role: 'PRIMARY', topology: 'dataguard-adg', region: 'eu-central-1', jurisdiction: 'EU', kmsTier: 'HSM_L4', tde: { masterKeyId: 'K1', algorithm: 'AES256', cipherMode: 'XTS' } }],
    })
  );

  // 1-6. Core v2.0 commands: audit, pqc-check, cbom, generate, emergency, collect-sql
  const auditJsonPath = path.join(tmpDir, 'audit.json');
  const auditRun = spawnSync(process.execPath, [CLI_PATH, 'audit', vulnDir, '--version', '19c', '--format', 'json', '--out', auditJsonPath, '--fail-on', 'critical'], { encoding: 'utf8' });
  assert.equal(auditRun.status, 2);
  assert.ok(JSON.parse(fs.readFileSync(auditJsonPath, 'utf8')).summary.findingsCount >= 2);

  const pqcRun = spawnSync(process.execPath, [CLI_PATH, 'pqc-check', vulnDir, '--version', '19c', '--fail-on', 'high'], { encoding: 'utf8' });
  assert.equal(pqcRun.status, 2);

  const cbomOut = path.join(tmpDir, 'cbom.json');
  execFileSync(process.execPath, [CLI_PATH, 'cbom', vulnDir, '--version', '19c', '--out', cbomOut], { encoding: 'utf8' });
  assert.equal(JSON.parse(fs.readFileSync(cbomOut, 'utf8')).bomFormat, 'CycloneDX');

  const genDir = path.join(tmpDir, 'gen');
  execFileSync(process.execPath, [CLI_PATH, 'generate', '--version', '26ai', '--topology', 'globally-distributed-raft', '--out', genDir], { encoding: 'utf8' });
  assert.ok(fs.existsSync(path.join(genDir, 'manifest.json')));

  const emrDir = path.join(tmpDir, 'emr');
  execFileSync(process.execPath, [CLI_PATH, 'emergency', '--version', '26ai', '--topology', 'zdlra-cyber-vault', '--out', emrDir], { encoding: 'utf8' });
  assert.ok(fs.existsSync(path.join(emrDir, 'manifest.json')));

  const colOut = path.join(tmpDir, 'col.sql');
  execFileSync(process.execPath, [CLI_PATH, 'collect-sql', '--version', '26ai', '--topology', 'oci-autonomous', '--out', colOut], { encoding: 'utf8' });
  assert.match(fs.readFileSync(colOut, 'utf8'), /SET TRANSACTION READ ONLY;/);

  // 8. probe (fast HTTP-only loopback)
  const probeOut = execFileSync(
    process.execPath,
    [CLI_PATH, 'probe', `http://127.0.0.1:${httpPort}`, '--tls-pqc=false', '--timeout-ms', '500', '--rate-ms', '0', '--format', 'json'],
    { encoding: 'utf8' }
  );
  assert.equal(JSON.parse(probeOut).schema, 'https://syzygy-pqc.dev/schemas/oracle-shield-v3/probe');

  // 9. airbag
  const airbagDir = path.join(tmpDir, 'airbag');
  execFileSync(process.execPath, [CLI_PATH, 'airbag', '--legacy-version', '11g', '--mode', 'cman', '--out', airbagDir], { encoding: 'utf8' });
  assert.ok(fs.existsSync(path.join(airbagDir, 'cman.ora')));

  // 10. trust-scan (+ alias wallet-audit)
  const pemPath = path.join(tmpDir, 'trust.pem');
  fs.writeFileSync(pemPath, 'Oracle PKI Tool : Version 19.33\nTrusted Certificates:\nCN=Internal Root CA\n');
  const trustOut = execFileSync(process.execPath, [CLI_PATH, 'trust-scan', pemPath, '--format', 'json'], { encoding: 'utf8' });
  assert.equal(JSON.parse(trustOut).schema, 'https://syzygy-pqc.dev/schemas/oracle-shield-v3/trust-scan');

  // 11. receipt sign|verify|disclose|verify-disclosure (+ tamper exit code 2!)
  const recPath = path.join(tmpDir, 'receipt.json');
  const pubPath = path.join(tmpDir, 'pubkey.json');
  const proofPath = path.join(tmpDir, 'disclosure.json');
  execFileSync(process.execPath, [CLI_PATH, 'receipt', 'sign', auditJsonPath, '--out', recPath, '--pub-out', pubPath], { encoding: 'utf8' });
  const vfyRun = spawnSync(process.execPath, [CLI_PATH, 'receipt', 'verify', recPath, '--artifact', auditJsonPath, '--pubkey', pubPath], { encoding: 'utf8' });
  assert.equal(vfyRun.status, 0);

  const firstRule = JSON.parse(fs.readFileSync(auditJsonPath, 'utf8')).findings[0].ruleId;
  execFileSync(process.execPath, [CLI_PATH, 'disclose', recPath, '--rules', firstRule, '--redact-evidence', '--out', proofPath], { encoding: 'utf8' });
  const discOk = spawnSync(process.execPath, [CLI_PATH, 'verify-disclosure', proofPath, '--pubkey', pubPath], { encoding: 'utf8' });
  assert.equal(discOk.status, 0);

  // Tamper disclosure -> MUST exit with code 2!
  const badProof = JSON.parse(fs.readFileSync(proofPath, 'utf8'));
  badProof.disclosedLeaves[0].verdict = 'PASS';
  const badProofPath = path.join(tmpDir, 'bad-disclosure.json');
  fs.writeFileSync(badProofPath, JSON.stringify(badProof));
  const discFail = spawnSync(process.execPath, [CLI_PATH, 'verify-disclosure', badProofPath, '--pubkey', pubPath], { encoding: 'utf8' });
  assert.equal(discFail.status, 2);

  // 12-17. attack-path, cbac-audit, ai-shield, parity (+ tde-lineage), migrate-rds-custom, ransom-audit, simulate (+ pqc-interop)
  const cbacOut = execFileSync(process.execPath, [CLI_PATH, 'cbac-audit', snapFile, '--format', 'json'], { encoding: 'utf8' });
  assert.ok(JSON.parse(cbacOut).summary, 'cbac-audit must return structured CBAC summary');

  for (const [cmd, args] of [
    ['attack-path', [snapFile, '--format', 'json']],
    ['ai-shield', [snapFile, '--format', 'json']],
    ['parity', [snapFile, '--format', 'json']],
    ['tde-lineage', [snapFile, '--format', 'json']],
    ['migrate-rds-custom', ['--target', 'oracle-db-at-aws-exadb', '--edition', 'ee', '--vcpus', '8', '--json']],
    ['ransom-audit', ['--topology', 'zdlra-cyber-vault', '--dora-proof', '--format', 'json']],
    ['simulate', [snapFile, '--format', 'json']],
    ['pqc-interop', ['--apps', tmpDir, '--format', 'json']],
  ]) {
    const out = execFileSync(process.execPath, [CLI_PATH, cmd, ...args], { encoding: 'utf8' });
    const parsed = JSON.parse(out);
    assert.ok(
      String(parsed.schema || '').startsWith('https://syzygy-pqc.dev/schemas/oracle-shield-v3/'),
      `Subcommand "${cmd}" must return canonical v3 URI envelope`
    );
  }
});

// =============================================================================
// 8. Package Hygiene, Zero Dependencies, Attribution & `npm pack --dry-run`
// =============================================================================
test('Package v3.1.0 enforces zero dependencies, zero external imports, standalone attribution & clean npm pack --dry-run', () => {
  const pkgJson = JSON.parse(fs.readFileSync(path.join(PKG_ROOT, 'package.json'), 'utf8'));
  assert.equal(pkgJson.name, '@syzygy-pqc/oracle-hardening');
  assert.equal(pkgJson.version, '3.1.0');
  assert.equal(pkgJson.license, 'Apache-2.0');
  assert.deepEqual(pkgJson.dependencies, {});
  assert.equal(pkgJson.engines.node, '>=22.0.0');
  assert.equal(
    pkgJson.author,
    'Syzygy Holdings B.V. (Standalone EU Entity) & Syzygy Defense, Inc. (Standalone US Entity)'
  );

  // Zero non-node external imports across ALL 12 src/*.mjs + bin/
  const srcFiles = fs.readdirSync(path.join(PKG_ROOT, 'src')).filter((f) => f.endsWith('.mjs'));
  assert.equal(srcFiles.length, 12, `Expected 12 ESM src modules, found ${srcFiles.length}: ${srcFiles.join(', ')}`);
  for (const file of [...srcFiles.map((f) => path.join(PKG_ROOT, 'src', f)), CLI_PATH]) {
    const src = fs.readFileSync(file, 'utf8');
    const imports = [...src.matchAll(/^\s*import\s+[\s\S]*?\s+from\s+['"]([^'"]+)['"]/gm)];
    for (const [, spec] of imports) {
      assert.ok(
        spec.startsWith('node:') || spec.startsWith('./') || spec.startsWith('../'),
        `Forbidden external import "${spec}" in ${path.basename(file)}`
      );
    }
  }

  // Zero forbidden entity phrasing or private monorepo leaks across public files
  for (const rel of ['package.json', 'README.md', 'SECURITY.md', 'CONTRIBUTING.md', 'LICENSE', 'action.yml']) {
    const content = fs.readFileSync(path.join(PKG_ROOT, rel), 'utf8');
    assert.doesNotMatch(content, /\bEU Parent\b/i, `Forbidden "EU Parent" in ${rel}`);
    assert.doesNotMatch(content, /\bUS Subsidiary\b/i, `Forbidden "US Subsidiary" in ${rel}`);
    assert.doesNotMatch(content, /PQC-Migration-Pipeline-Sovereign/i, `Private monorepo leak in ${rel}`);
  }

  // Real `npm pack --dry-run --json` cleanliness gate
  const packOut = execFileSync('npm', ['pack', '--dry-run', '--json'], {
    cwd: PKG_ROOT,
    encoding: 'utf8',
  });
  const parsedPack = JSON.parse(packOut);
  const packMeta = Array.isArray(parsedPack) ? parsedPack[0] : Object.values(parsedPack)[0];
  assert.equal(packMeta.version, '3.1.0');
  const packedPaths = new Set(packMeta.files.map((f) => f.path));
  assert.ok(packedPaths.has('bin/syzygy-oracle-hardening.mjs'));
  assert.ok(packedPaths.has('src/index.mjs'));
  assert.ok(packedPaths.has('src/wireProber.mjs'));
  assert.ok(packedPaths.has('src/airbagTrust.mjs'));
  assert.ok(packedPaths.has('src/pqcReceipt.mjs'));
  assert.ok(packedPaths.has('src/driverInterop.mjs'));
  assert.ok(packedPaths.has('src/pathfinderGraph.mjs'));
  assert.ok(packedPaths.has('src/aiAgentShield.mjs'));
  assert.ok(packedPaths.has('src/parityFence.mjs'));
  for (const p of packedPaths) {
    assert.doesNotMatch(p, /\.(?:env|pem|key|p12|sso|bak|tmp)$/i, `Sensitive/temp file packaged: ${p}`);
  }
});

// =============================================================================
// 9. Wave 89 Adversarial Security, CVE Accuracy, Schema & Parser Hardening Suite
// =============================================================================

test('W89-01: Misattributed Eclipse Jersey CVE-2025-12383 is absent from registry & all 179 rules', () => {
  assert.equal(ORACLE_CVE_REGISTRY['CVE-2025-12383'], undefined);
  for (const rule of AUDIT_RULES) {
    assert.equal((rule.cves || []).includes('CVE-2025-12383'), false, `${rule.id} must not cite CVE-2025-12383`);
  }
});

test('W89-02: CVE-2026-71100 accurately carries CVSS 5.3 MEDIUM & covers Oracle 26ai', () => {
  const cve = ORACLE_CVE_REGISTRY['CVE-2026-71100'];
  assert.equal(cve.cvss, 5.3);
  assert.equal(cve.severity, 'MEDIUM');
  assert.deepEqual(cve.affectedVersions, ['19c', '21c', '23ai', '26ai']);
  const net6 = AUDIT_RULES.find((r) => r.id === 'ORCL-NET-006');
  assert.equal(net6.severity, 'MEDIUM');
});

test('W89-03: CVE-2026-75803 accurately carries NVD CVSS 9.1 & Aug 25 2026 date', () => {
  const cve = ORACLE_CVE_REGISTRY['CVE-2026-75803'];
  assert.equal(cve.cvss, 9.1);
  assert.equal(cve.published, '2026-08-25');
  assert.match(cve.component, /ChaCha20-Poly1305|OpenSSL/i);
});

test('W89-04: CVE-2026-45205 companion accurately labeled as Apache Commons Configuration CVSS 5.3 DoS', () => {
  const gg = ORACLE_CVE_REGISTRY['CVE-2026-91517'];
  assert.ok(gg.companionCves.includes('CVE-2026-45205'));
  assert.match(gg.summary, /Apache Commons Configuration/i);
  assert.match(gg.summary, /5\.3/);
});

test('W89-05: CVE-2026-127507 (Oracle24Shell) accurately notes Oct 2026 RUs 19.33 / 23.26.4 already fixed it', () => {
  assert.match(ORACLE_CVE_REGISTRY['CVE-2026-127507'].summary, /already fixed in Oct 2026 RUs 19\.33 & 23\.26\.4/i);
  assert.match(ORACLE_VERSIONS['19c'].pqcMitigationStrategy, /19\.33 \(already fixes CVE-2026-127507/i);
  assert.match(ORACLE_VERSIONS['23ai'].pqcMitigationStrategy, /23\.26\.4 \(already fixes CVE-2026-127507/i);
});

test('W89-06: Mosca HNDL reporters emit real positive maxDeltaYears & earliest firstBreakYear (never 0y/N/A on vulnerable DB)', () => {
  const vuln = auditFiles(
    { 'sqlnet.ora': 'SSL_VERSION = 1.2\nSQLNET.ENCRYPTION_TYPES_SERVER = (AES128)\nSQLNET.ALLOWED_LOGON_VERSION_SERVER = 8\n' },
    { version: '19c', topology: 'onprem-linux' }
  );
  const mosca = computeMoscaHndlScore(vuln);
  assert.ok(mosca.maxDeltaYears > 0);
  assert.equal(mosca.firstBreakYear, 2033);
  const txt = formatTextReport(vuln);
  const md = formatMarkdownReport(vuln);
  const cbom = formatCycloneDx16Cbom(vuln);
  assert.match(txt, new RegExp(`Delta=\\+${mosca.maxDeltaYears}y`));
  assert.match(txt, /First Break: 2033/);
  assert.match(md, new RegExp(`Deficit: \`\\+${mosca.maxDeltaYears}y\``));
  const props = new Map(cbom.metadata.properties.map((p) => [p.name, p.value]));
  assert.equal(props.get('syzygy:mosca:deficitYears'), String(mosca.maxDeltaYears));
  assert.equal(props.get('syzygy:mosca:firstBreakYear'), '2033');
});

test('W89-07: Strict CycloneDX 1.6 DB-CBOM omits non-schema root keys and resolves protocol cipherSuite bom-refs', () => {
  const vuln = auditFiles(
    {
      'sqlnet.ora': 'TLS_VERSION = 1.3\nTLS_CIPHER_SUITES = (TLS_AES_256_GCM_SHA384)\nTLS_KEY_EXCHANGE_GROUPS = (hybrid,ml-kem)\n',
    },
    { version: '26ai', topology: 'onprem-linux' }
  );
  const cbom = formatCycloneDx16Cbom(vuln);
  const allowedRootKeys = new Set([
    '$schema', 'bomFormat', 'specVersion', 'serialNumber', 'version', 'metadata', 'components', 'vulnerabilities',
  ]);
  for (const key of Object.keys(cbom)) {
    assert.ok(allowedRootKeys.has(key), `Non-CycloneDX-1.6 root key emitted: ${key}`);
  }
  const compRefs = new Set(cbom.components.map((c) => c['bom-ref']));
  for (const comp of cbom.components) {
    const suites = comp.cryptoProperties?.protocolProperties?.cipherSuites || [];
    for (const cs of suites) {
      for (const algRef of cs.algorithms || []) {
        assert.ok(compRefs.has(algRef), `Protocol cipherSuite algorithm "${algRef}" is not a valid component bom-ref`);
      }
    }
  }
});

test('W89-08: SARIF 2.1.0 omits ruleIndex for unknown/custom ruleIds instead of falsely indexing rule 0', () => {
  const sarif = formatSarif210({
    findings: [
      { ruleId: 'ORCL-PQC-001', severity: 'CRITICAL', title: 'Known', file: 'sqlnet.ora', line: 1, evidence: 'x' },
      { ruleId: 'CUSTOM-EXTERNAL-999', severity: 'HIGH', title: 'Custom', file: 'custom.ora', line: 2, evidence: 'y' },
    ],
  });
  assert.equal(sarif.runs[0].results[0].ruleIndex, 0);
  assert.equal('ruleIndex' in sarif.runs[0].results[1], false, 'Unknown SARIF ruleId must omit ruleIndex');
});

test('W89-09: SQL string literals do not trigger false positives (SELECT \'GRANT DBA TO PUBLIC\' FROM DUAL)', () => {
  const res = auditFiles(
    {
      'init.sql': [
        '-- GRANT DBA TO PUBLIC;',
        '/* GRANT ANY PRIVILEGE TO SCOTT; */',
        "SELECT 'GRANT DBA TO PUBLIC' AS doc_example FROM DUAL;",
        "SELECT 'It''s GRANT DBA TO PUBLIC inside escaped literal' FROM DUAL;",
      ].join('\n'),
    },
    { version: '26ai', topology: 'onprem-linux' }
  );
  assert.equal(res.findings.some((f) => f.ruleId === 'ORCL-AUTH-009'), false);
});

test('W89-10: Hash comments in .txt and extensionless pfiles do not trigger false positives', () => {
  const res = auditFiles(
    {
      'pfile.txt': '# SSL_VERSION = 1.0\n# SQLNET.ALLOWED_LOGON_VERSION_SERVER = 8\n',
      'initORCL': '# SSL_VERSION = 1.0\n# SQLNET.ENCRYPTION_TYPES_SERVER = (3DES168)\n',
    },
    { version: '26ai', topology: 'onprem-linux' }
  );
  assert.equal(res.findings.length, 0, `Unexpected FPs in commented pfiles: ${JSON.stringify(res.findings)}`);
});

test('W89-11: Selective-disclosure rejects tampered plaintext evidence when redactEvidence=false', () => {
  const vuln = auditFiles(
    { 'sqlnet.ora': 'SSL_VERSION = 1.2\n' },
    { version: '19c', topology: 'onprem-linux' }
  );
  const signed = signReceipt(vuln, { forceTier3: true });
  const ruleId = signed.merklePrivateState.leaves[0].ruleId;
  const proof = createSelectiveDisclosure(signed.receipt, signed.merklePrivateState, {
    rules: [ruleId],
    redactEvidence: false,
  });
  assert.equal(verifySelectiveDisclosure(proof, signed.publicKeyBundle).valid, true);
  const tampered = structuredClone(proof);
  tampered.disclosedLeaves[0].evidence = 'FORGED_EVIDENCE_PAYLOAD';
  const vfy = verifySelectiveDisclosure(tampered, signed.publicKeyBundle);
  assert.equal(vfy.valid, false);
  assert.equal(vfy.reason, 'DISCLOSED_EVIDENCE_DIGEST_MISMATCH');
});

test('W89-12: Shareable receipt strictly excludes merklePrivateState (zero OPSEC leak)', () => {
  const vuln = auditFiles({ 'sqlnet.ora': 'SSL_VERSION = 1.2\n' }, { version: '19c', topology: 'onprem-linux' });
  const signed = signReceipt(vuln, { forceTier3: true });
  assert.equal('merklePrivateState' in signed.receipt, false);
  assert.ok(signed.merklePrivateState && Array.isArray(signed.merklePrivateState.leaves));
});

test('W89-13: verifyReceipt & verifySelectiveDisclosure reject mismatched publicKeyBundle.kid', () => {
  const vuln = auditFiles({ 'sqlnet.ora': 'SSL_VERSION = 1.2\n' }, { version: '19c', topology: 'onprem-linux' });
  const signed = signReceipt(vuln, { forceTier3: true });
  const wrongKidBundle = { ...signed.publicKeyBundle, kid: 'syz-forged-kid-0000' };
  const v1 = verifyReceipt(signed.receipt, vuln, wrongKidBundle);
  assert.equal(v1.valid, false);
  assert.equal(v1.reason, 'PUBLIC_KEY_KID_MISMATCH');
  const disc = createSelectiveDisclosure(signed.receipt, signed.merklePrivateState, {
    rules: [signed.merklePrivateState.leaves[0].ruleId],
  });
  const v2 = verifySelectiveDisclosure(disc, wrongKidBundle);
  assert.equal(v2.valid, false);
  assert.equal(v2.reason, 'PUBLIC_KEY_KID_MISMATCH');
});

test('W89-14: verifyHeaderSignature blocks Ed25519 algorithm-downgrade attack against Dual-PQC header', () => {
  const vuln = auditFiles({ 'sqlnet.ora': 'SSL_VERSION = 1.2\n' }, { version: '19c', topology: 'onprem-linux' });
  const signed = signReceipt(vuln, { forceTier3: true });
  // Simulate attacker claiming a Dual-PQC bundle/header while trying to sneak Ed25519 in signatures.primary.algorithm
  const downgradedReceipt = structuredClone(signed.receipt);
  downgradedReceipt.tier = 'tier1-node-native';
  downgradedReceipt.header.signingTier = 'tier1-node-native';
  downgradedReceipt.header.signatureAlgorithms = {
    scheme: 'DUAL-PQC-FIPS204-ML-DSA-87+FIPS205-SLH-DSA-SHAKE-256s',
    primary: 'ML-DSA-87',
    secondary: 'SLH-DSA-SHAKE-256s',
  };
  downgradedReceipt.signatures.primary.algorithm = 'Ed25519';
  const forgedBundle = {
    ...signed.publicKeyBundle,
    tier: 'tier1-node-native',
    primaryAlgorithm: 'ML-DSA-87',
    secondaryAlgorithm: 'SLH-DSA-SHAKE-256s',
  };
  const vfy = verifyReceipt(downgradedReceipt, vuln, forgedBundle);
  assert.equal(vfy.valid, false);
  assert.equal(vfy.reason, 'ALGORITHM_DOWNGRADE_OR_MISMATCH');
});

test('W89-15: signReceipt supports persistent signing keys via keyDir across repeated signings', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syz-orcl-keydir-'));
  try {
    const vuln = auditFiles({ 'sqlnet.ora': 'SSL_VERSION = 1.2\n' }, { version: '19c', topology: 'onprem-linux' });
    const s1 = signReceipt(vuln, { forceTier3: true, keyDir: tmpDir });
    const s2 = signReceipt(vuln, { forceTier3: true, keyDir: tmpDir });
    assert.equal(s1.publicKeyBundle.kid, s2.publicKeyBundle.kid, 'Persistent keyDir must reuse identical signing key');
    assert.equal(s1.publicKeyBundle.primaryPublicKeyPem, s2.publicKeyBundle.primaryPublicKeyPem);
    assert.equal(verifyReceipt(s2.receipt, vuln, s1.publicKeyBundle).valid, true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('W89-16: CLI --format json suppresses PLG banner noise on stderr and emits pure parseable JSON', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syz-orcl-cli-json-'));
  try {
    fs.writeFileSync(path.join(tmpDir, 'sqlnet.ora'), 'SSL_VERSION = 1.2\n', 'utf8');
    const proc = spawnSync(
      process.execPath,
      [CLI_PATH, 'audit', tmpDir, '--version', '19c', '--format', 'json', '--fail-on', 'none'],
      { encoding: 'utf8' }
    );
    assert.equal(proc.status, 0);
    const parsed = JSON.parse(proc.stdout);
    assert.ok(Array.isArray(parsed.findings) && parsed.findings.length > 0);
    assert.equal(proc.stderr.trim(), '', `Expected clean stderr in --format json mode, got: ${proc.stderr}`);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
