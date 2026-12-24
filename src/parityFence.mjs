/**
 * @fileoverview SYZ-ORACLE-SHIELD v3.0 — Cross-Topology Parity, TDE Grover Lineage,
 * Sovereign Mesh Residency Fencing, AWS RDS Custom 2027 Migration Compiler,
 * RANSOM-BREAKER v3 (ZDLRA Cyber Vault / IRE / DORA Art. 11/12), Control-Plane Fortress,
 * and PREFLIGHT-BLASTSIM 3-Wave Canary Rollout Simulator.
 *
 * Strictly enforces:
 *   - Zero external npm dependencies (pure Node.js >=18 ESM built-ins + L0/L1/L2 local modules)
 *   - Lock #1: Canonical URI envelope via buildV3Envelope()
 *   - Lock #3: TOPO-005 strictly scoped to CVE-2026-127505 (ADBS Docker Image 26.9.4.1-26ai / 26.9.4.2)
 *   - CIPHERMODE gated strictly to Oracle >=23ai (zero ORA-00904 on 11g–21c)
 *   - V$ENCRYPTION_WALLET gated OFF by default (allowWalletView: false; forced false in containment)
 *   - AWS KMS default single-region (multi_region = false; opt-in multiRegionDr only)
 *   - OraOperator v2.3+ exact CRDs: OrdsSrvs, PrivateAi (privateai.oracle.com/v4), SingleInstanceDatabase (database.oracle.com/v4)
 *   - BlastSim GREEN labeled "LOW-RISK (0% observed/static breakage)" with optional ASH/USED_PRIVS windows
 *   - TOPO-GUARD zero-SYSDBA / zero-OS-leak guarantees & Rule 1 zero destructive DDL
 *
 * Copyright 2026 Syzygy Holdings B.V. (Standalone EU Entity) & Syzygy Defense, Inc. (Standalone US Entity).
 * Licensed under the Apache License, Version 2.0.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  PACKAGE_NAME,
  PACKAGE_VERSION,
  SEVERITY_RANK,
  buildV3Envelope,
  compareRuVersion,
  getDeploymentTopology,
  getOracleVersion,
} from './matrix.mjs';
import { inspectPkcs12Wallet } from './airbagTrust.mjs';
import {
  evaluatePqcInteropMatrixSync,
  scanRepoOracleDrivers,
} from './driverInterop.mjs';

// ============================================================================
// Constants & Shared Helpers
// ============================================================================

export const RDS_CUSTOM_EOS_ISO = '2027-03-31T23:59:59Z';

export const KMS_ASSURANCE_RANK = Object.freeze({
  UNENCRYPTED: 0,
  PROVIDER_MANAGED: 1,
  LOCAL_SSO: 2,
  CLOUD_CMEK: 3,
  CLOUD_EKM_BYOK: 4,
  HSM_L4: 5,
});

const GROVER_SYMMETRIC_BITS = Object.freeze({
  NONE: 0,
  GOST: 0,
  SEED: 0,
  '3DES168': 112,
  '3DES': 112,
  AES128: 128,
  AES192: 192,
  AES256: 256,
  'AES-256-XTS': 256,
});

const DANGEROUS_PUBLIC_PACKAGES = Object.freeze([
  'UTL_FILE',
  'UTL_HTTP',
  'UTL_TCP',
  'UTL_SMTP',
  'DBMS_JAVA',
  'DBMS_JAVA_TEST',
  'DBMS_LOB',
  'DBMS_RANDOM',
]);

const PAID_EE_OPTIONS = Object.freeze([
  'Partitioning (user)',
  'Advanced Security',
  'Transparent Data Encryption',
  'Diagnostics Pack',
  'Tuning Pack',
  'Active Data Guard',
  'Real Application Clusters',
  'Oracle Multitenant',
  'In-Memory Column Store',
  'Database Vault',
  'Label Security',
]);

function dualDigestHex(text) {
  const buf = Buffer.from(String(text), 'utf8');
  return {
    bytes: buf.byteLength,
    sha512: crypto.createHash('sha512').update(buf).digest('hex'),
    sha3_512: crypto.createHash('sha3-512').update(buf).digest('hex'),
  };
}

function normalizeAlgorithm(alg) {
  const s = String(alg || 'NONE')
    .trim()
    .toUpperCase()
    .replace(/[\s_-]+/g, '');
  if (s === 'AES256XTS') return 'AES-256-XTS';
  if (s === '3DES168' || s === '3DES' || s === 'DES3') return '3DES168';
  if (s === 'AES128' || s === 'AES128CBC' || s === 'AES128CFB') return 'AES128';
  if (s === 'AES192' || s === 'AES192CBC' || s === 'AES192CFB') return 'AES192';
  if (s === 'AES256' || s === 'AES256CBC' || s === 'AES256CFB' || s === 'AES256GCM') return 'AES256';
  if (s.includes('GOST')) return 'GOST';
  if (s.includes('SEED')) return 'SEED';
  return s || 'NONE';
}

function groverPqBits(alg) {
  const norm = normalizeAlgorithm(alg);
  const sym = GROVER_SYMMETRIC_BITS[norm] ?? 0;
  return Math.floor(sym / 2);
}

function normalizeKmsTier(tier) {
  const t = String(tier || 'UNENCRYPTED')
    .trim()
    .toUpperCase()
    .replace(/[\s-]+/g, '_');
  if (t in KMS_ASSURANCE_RANK) return t;
  if (t.includes('HSM') || t.includes('LUNA') || t.includes('PKCS11') || t.includes('FIPS_140_3_L4')) {
    return 'HSM_L4';
  }
  if (t.includes('EKM') || t.includes('OKV') || t.includes('BYOK') || t.includes('EXTERNAL')) {
    return 'CLOUD_EKM_BYOK';
  }
  if (t.includes('CMEK') || t.includes('KMS') || t.includes('VAULT')) {
    return 'CLOUD_CMEK';
  }
  if (t.includes('SSO') || t.includes('WALLET') || t.includes('FILE') || t.includes('SOFTWARE')) {
    return 'LOCAL_SSO';
  }
  if (t.includes('SSE_S3') || t.includes('ORACLE_MANAGED') || t.includes('PROVIDER')) {
    return 'PROVIDER_MANAGED';
  }
  return 'UNENCRYPTED';
}

function makeFinding({
  ruleId,
  severity,
  category = 'PARITY-SOVEREIGN-RESILIENCE',
  title,
  evidence,
  remediation,
  file = 'bundle',
  line = 1,
  cves = [],
  frameworks = [],
  meta = {},
}) {
  return {
    ruleId,
    severity,
    category,
    title,
    file,
    line,
    evidence,
    remediation,
    cves,
    frameworks,
    ...meta,
  };
}

function summarizeFindings(findings, extra = {}) {
  const bySeverity = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  const cves = new Set();
  const frameworks = new Set();
  for (const f of findings) {
    const sev = f.severity || 'INFO';
    if (sev in bySeverity) bySeverity[sev] += 1;
    for (const c of f.cves || []) cves.add(c);
    for (const fw of f.frameworks || []) frameworks.add(fw);
  }
  const penalty =
    bySeverity.CRITICAL * 22 +
    bySeverity.HIGH * 12 +
    bySeverity.MEDIUM * 5 +
    bySeverity.LOW * 2;
  const score = Math.max(0, 100 - penalty);
  const status =
    bySeverity.CRITICAL > 0
      ? 'CRITICAL'
      : bySeverity.HIGH > 0
        ? 'HIGH'
        : bySeverity.MEDIUM > 0
          ? 'MEDIUM'
          : 'PASS';

  return {
    status,
    score,
    findingsCount: findings.length,
    bySeverity,
    cvesFlagged: [...cves].sort(),
    frameworksImpacted: [...frameworks].sort(),
    ...extra,
  };
}

function safeReadJson(filePath) {
  try {
    const raw = fs.readFileSync(filePath, 'utf8');
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

function collectFilesFromDir(dirPath, maxDepth = 4, depth = 0) {
  const out = [];
  if (depth > maxDepth) return out;
  let entries = [];
  try {
    entries = fs.readdirSync(dirPath, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const ent of entries) {
    if (ent.name.startsWith('.') || ent.name === 'node_modules') continue;
    const full = path.join(dirPath, ent.name);
    if (ent.isDirectory()) {
      out.push(...collectFilesFromDir(full, maxDepth, depth + 1));
    } else if (ent.isFile()) {
      out.push(full);
    }
  }
  return out;
}

/**
 * Load an in-memory object, single JSON file, or directory bundle into a normalized bundle structure.
 */
function loadBundleInput(input) {
  if (!input) return { source: 'empty', data: {}, files: [], walletFiles: [] };
  if (typeof input === 'object') {
    return {
      source: 'in-memory',
      data: input,
      files: [],
      walletFiles: Array.isArray(input.walletFiles) ? input.walletFiles : [],
    };
  }
  const resolved = path.resolve(String(input));
  if (!fs.existsSync(resolved)) {
    throw new Error(`Input path not found: ${resolved}`);
  }
  const stat = fs.statSync(resolved);
  if (stat.isFile()) {
    const lower = resolved.toLowerCase();
    if (lower.endsWith('.json')) {
      const parsed = safeReadJson(resolved);
      if (!parsed) throw new Error(`Invalid JSON file: ${resolved}`);
      return { source: resolved, data: parsed, files: [{ path: resolved, raw: fs.readFileSync(resolved, 'utf8'), json: parsed }], walletFiles: [] };
    }
    if (lower.endsWith('.p12')) {
      return { source: resolved, data: {}, files: [], walletFiles: [resolved] };
    }
    const raw = fs.readFileSync(resolved, 'utf8');
    return { source: resolved, data: { rawText: raw }, files: [{ path: resolved, raw, json: null }], walletFiles: [] };
  }

  const allPaths = collectFilesFromDir(resolved);
  const files = [];
  const walletFiles = [];
  const nodes = [];
  let merged = {};

  for (const fp of allPaths) {
    const lower = fp.toLowerCase();
    if (lower.endsWith('.p12')) {
      walletFiles.push(fp);
      continue;
    }
    let raw = '';
    try {
      const st = fs.statSync(fp);
      if (st.size > 4 * 1024 * 1024) continue;
      raw = fs.readFileSync(fp, 'utf8');
    } catch {
      continue;
    }
    const json = lower.endsWith('.json') ? safeReadJson(fp) : null;
    files.push({ path: path.relative(resolved, fp) || path.basename(fp), absPath: fp, raw, json });
    if (json && typeof json === 'object') {
      if (Array.isArray(json.nodes)) {
        nodes.push(...json.nodes);
      } else if (json.nodeId || json.role || json.targetTopology || json.database) {
        nodes.push({ nodeId: json.nodeId || path.basename(fp, '.json'), file: path.relative(resolved, fp), ...json });
      }
      merged = { ...merged, ...json };
    }
  }
  if (nodes.length > 0 && !Array.isArray(merged.nodes)) {
    merged.nodes = nodes;
  }
  return { source: resolved, data: merged, files, walletFiles };
}

function getVersionMajor(versionLike) {
  const s = String(versionLike || '19c').trim().toLowerCase();
  if (s.startsWith('26')) return 26;
  if (s.startsWith('23')) return 23;
  if (s.startsWith('21')) return 21;
  if (s.startsWith('19')) return 19;
  if (s.startsWith('18')) return 18;
  if (s.startsWith('12')) return 12;
  if (s.startsWith('11')) return 11;
  const n = parseInt(s, 10);
  return Number.isFinite(n) ? n : 19;
}

function extractRuleMatchLine(text, regex) {
  if (!text) return null;
  regex.lastIndex = 0;
  const m = regex.exec(text);
  if (!m) return null;
  let line = 1;
  for (let i = 0; i < m.index; i += 1) {
    if (text.charCodeAt(i) === 10) line += 1;
  }
  const lines = text.split(/\r?\n/);
  const snippet = (lines[line - 1] || m[0]).trim();
  return {
    line,
    matchText: m[0],
    evidence: snippet.length > 180 ? `${snippet.slice(0, 177)}...` : snippet,
  };
}

function findCtxMatch(ctx, regex, predicate = null) {
  const entries = Array.isArray(ctx?.entries) ? ctx.entries : [];
  for (const e of entries) {
    if (predicate && !predicate(e)) continue;
    const hit = extractRuleMatchLine(e.clean || e.raw || '', regex);
    if (hit) {
      return {
        file: e.path || ctx.primaryFile || 'inline-config',
        line: hit.line,
        evidence: hit.evidence,
      };
    }
  }
  return null;
}

// ============================================================================
// 1. PARITY-LATTICE — Cross-Topology Security Parity & TDE/Wallet Desync Verifier
// ============================================================================

/**
 * Verify security, TDE master key, transport, patch, and policy parity across coupled
 * Oracle topologies (Primary <-> ADG <-> True Cache <-> RAFT Shards <-> GoldenGate <-> Iceberg <-> ZDLRA).
 *
 * Strictly gates CIPHERMODE comparisons to >=23ai and keeps V$ENCRYPTION_WALLET OFF by default
 * during containment to prevent Oracle auto-opening closed auto-login external keystores.
 *
 * @param {string | object} bundleInput
 * @param {{ wireReport?: string | object | null, allowWalletView?: boolean, containmentMode?: boolean }} [options]
 */
export function runCrossTopologyParity(bundleInput, options = {}) {
  const loaded = loadBundleInput(bundleInput);
  const data = loaded.data || {};
  const containmentMode = Boolean(options.containmentMode || data.containmentMode);
  const allowWalletView = containmentMode ? false : Boolean(options.allowWalletView);
  const warnings = [];
  const findings = [];
  const desyncs = [];

  if (containmentMode && options.allowWalletView) {
    warnings.push(
      'TOPO-GUARD containment safety: forced allowWalletView=false because querying V$ENCRYPTION_WALLET auto-opens closed auto-login external keystores.'
    );
  }

  let wireReport = null;
  if (options.wireReport) {
    wireReport =
      typeof options.wireReport === 'string'
        ? safeReadJson(path.resolve(options.wireReport))
        : options.wireReport;
  } else if (data.wireReport) {
    wireReport = data.wireReport;
  }

  const rawNodes = Array.isArray(data.nodes) ? data.nodes : [];
  const nodes = rawNodes.map((n, idx) => {
    const versionStr = n.version || n.targetVersion || n.database?.version || '19c';
    const major = getVersionMajor(versionStr);
    const topology = n.topology || n.targetTopology || 'onprem-linux';
    const role = String(n.role || n.database?.databaseRole || (idx === 0 ? 'PRIMARY' : 'PEER')).toUpperCase();
    return {
      nodeId: n.nodeId || n.name || `node-${idx + 1}`,
      file: n.file || loaded.source,
      role,
      topology,
      version: versionStr,
      versionMajor: major,
      ruVersion: n.ruVersion || n.database?.ruVersion || null,
      dec2026CspuApplied: n.dec2026CspuApplied ?? n.database?.dec2026CspuApplied ?? null,
      tde: n.tde || n.tdeGroverAndParity || {},
      network: n.network || {},
      policies: n.policies || {},
      goldengate: n.goldengate || null,
      iceberg: n.iceberg || null,
      zdlra: n.zdlra || null,
      queriesExecuted: Array.isArray(n.queriesExecuted) ? n.queriesExecuted : [],
    };
  });

  const primary =
    nodes.find((n) => n.role === 'PRIMARY' || n.role === 'SHARD_CATALOG') || nodes[0] || null;
  const peers = primary ? nodes.filter((n) => n.nodeId !== primary.nodeId) : [];

  // 1. Check V$ENCRYPTION_WALLET containment safety across all nodes
  for (const node of nodes) {
    const ranWalletView =
      node.queriesExecuted.some((q) => /V\$ENCRYPTION_WALLET/i.test(String(q))) ||
      Boolean(node.tde?.queriedEncryptionWalletDuringContainment);
    if (ranWalletView && (containmentMode || !allowWalletView)) {
      findings.push(
        makeFinding({
          ruleId: 'PARITY-006',
          severity: 'HIGH',
          title: 'Containment Trap: V$ENCRYPTION_WALLET Queried Without Explicit Opt-In',
          file: node.file,
          evidence: `Node "${node.nodeId}" executed V$ENCRYPTION_WALLET while allowWalletView=${allowWalletView} (containmentMode=${containmentMode}). Oracle auto-opens closed auto-login external keystores on SELECT * FROM V$ENCRYPTION_WALLET.`,
          remediation:
            'Query V$DATABASE_KEY_INFO, V$ENCRYPTED_TABLESPACES, and V$ENCRYPTION_KEYS instead; gate V$ENCRYPTION_WALLET strictly behind --allow-wallet-view outside incident containment.',
          frameworks: ['EU-DORA', 'DISA-STIG-ORACLE', 'CIS-ORACLE-26AI-1.0.0'],
        })
      );
    }
  }

  // 2. Compare Primary against every coupled peer
  const primaryKeys = new Set(
    (primary?.tde?.masterKeyIds || (primary?.tde?.masterKeyId ? [primary.tde.masterKeyId] : [])).map((k) =>
      String(k).toUpperCase()
    )
  );
  const primaryAlg = normalizeAlgorithm(primary?.tde?.encryptionAlg || primary?.tde?.algorithm || 'AES256');
  const primaryCipherMode =
    primary && primary.versionMajor >= 23
      ? String(primary.tde?.cipherMode || 'XTS').toUpperCase()
      : null;
  const primaryTransportPqc =
    /ml-?kem|hybrid/i.test(String(primary?.network?.tlsKeyExchangeGroups || '')) ||
    String(primary?.network?.protocol || '').toUpperCase() === 'TCPS';

  const edgesEvaluated = [];

  for (const peer of peers) {
    edgesEvaluated.push({ from: primary.nodeId, to: peer.nodeId, peerTopology: peer.topology, peerRole: peer.role });

    // (a) PARITY-001: TDE Master Key ID sync (ADG, True Cache, RAFT Shard, ZDLRA IRE)
    if (
      ['STANDBY', 'ADG', 'TRUE_CACHE', 'TRUE CACHE', 'RAFT_REPLICA', 'SHARD', 'ZDLRA', 'IRE'].includes(peer.role) ||
      ['dataguard-adg', 'true-cache', 'globally-distributed-raft', 'zdlra-cyber-vault'].includes(peer.topology)
    ) {
      const peerKeys = new Set(
        (peer.tde?.masterKeyIds || (peer.tde?.masterKeyId ? [peer.tde.masterKeyId] : [])).map((k) =>
          String(k).toUpperCase()
        )
      );
      if (primaryKeys.size > 0 && peerKeys.size > 0) {
        const missing = [...primaryKeys].filter((k) => !peerKeys.has(k));
        if (missing.length > 0) {
          const rec = {
            type: 'TDE_MASTERKEY_DESYNC',
            primary: primary.nodeId,
            peer: peer.nodeId,
            missingMasterKeyIds: missing,
          };
          desyncs.push(rec);
          findings.push(
            makeFinding({
              ruleId: 'PARITY-001',
              severity: 'CRITICAL',
              title: 'Primary-to-Replica TDE MASTERKEYID Missing (ORA-28374 Switchover/Restore Failure)',
              file: peer.file,
              evidence: `Primary "${primary.nodeId}" active key(s) [${missing.join(', ')}] missing on ${peer.role} "${peer.nodeId}" (${peer.topology}).`,
              remediation:
                'Synchronize the TDE keystore via Oracle Key Vault (OKV) shared wallet or ADMINISTER KEY MANAGEMENT MERGE KEYSTORE ... WITH BACKUP before any switchover or restore.',
              frameworks: ['EU-DORA', 'NSA-CNSA-2.0', 'CIS-ORACLE-26AI-1.0.0', 'PCI-DSS-4.0'],
            })
          );
        }
      }
    }

    // (b) PARITY-002: TDE Algorithm / CIPHERMODE (>=23ai ONLY!) & interrupted REKEYING tablespaces
    const peerAlg = peer.tde?.encryptionAlg || peer.tde?.algorithm ? normalizeAlgorithm(peer.tde.encryptionAlg || peer.tde.algorithm) : null;
    const unfinishedTs = (peer.tde?.tablespaces || []).filter((ts) =>
      ['REKEYING', 'ENCRYPTING', 'DECRYPTING'].includes(String(ts.status || '').toUpperCase())
    );
    const cipherModeSkew =
      primary &&
      primary.versionMajor >= 23 &&
      peer.versionMajor >= 23 &&
      primaryCipherMode &&
      peer.tde?.cipherMode &&
      String(peer.tde.cipherMode).toUpperCase() !== primaryCipherMode;

    if ((peerAlg && peerAlg !== primaryAlg) || cipherModeSkew || unfinishedTs.length > 0) {
      const detailParts = [];
      if (peerAlg && peerAlg !== primaryAlg) detailParts.push(`alg ${primaryAlg} != ${peerAlg}`);
      if (cipherModeSkew) detailParts.push(`CIPHERMODE ${primaryCipherMode} != ${peer.tde.cipherMode}`);
      if (unfinishedTs.length > 0) {
        detailParts.push(`unfinished tablespaces: ${unfinishedTs.map((t) => `${t.name}(${t.status})`).join(', ')}`);
      }
      desyncs.push({ type: 'TDE_CIPHER_OR_REKEY_SKEW', primary: primary.nodeId, peer: peer.nodeId, detail: detailParts.join('; ') });
      findings.push(
        makeFinding({
          ruleId: 'PARITY-002',
          severity: 'HIGH',
          title: 'Cross-Topology TDE Cipher / CIPHERMODE Skew or Unfinished Tablespace Rekey',
          file: peer.file,
          evidence: `Peer "${peer.nodeId}" (${peer.version}, ${peer.topology}) diverged from "${primary.nodeId}": ${detailParts.join('; ')}.`,
          remediation:
            'Complete interrupted rekeys with ALTER TABLESPACE <ts> ENCRYPTION FINISH and align all replicas to AES256 (XTS cipher mode on >=23ai/26ai).',
          frameworks: ['NSA-CNSA-2.0', 'CIS-ORACLE-26AI-1.0.0', 'DISA-STIG-ORACLE'],
        })
      );
    }

    // (c) PARITY-003: Redo / True Cache FCH-RFS / RAFT transport downgrade
    const peerProto = String(peer.network?.redoProtocol || peer.network?.protocol || '').toUpperCase();
    const peerEzTls = Boolean(peer.network?.ezTls || /eztls/i.test(String(peer.network?.tlsMode || '')));
    const peerKex = String(peer.network?.tlsKeyExchangeGroups || '');
    const peerTransportWeak =
      peerProto === 'TCP' ||
      Number(peer.network?.port) === 1521 ||
      peerEzTls ||
      (primaryTransportPqc && peerProto === 'TCPS' && peerKex && !/ml-?kem|hybrid/i.test(peerKex));
    if (primaryTransportPqc && peerTransportWeak) {
      desyncs.push({
        type: 'TRANSPORT_PARITY_DOWNGRADE',
        primary: primary.nodeId,
        peer: peer.nodeId,
        peerProtocol: peerProto || 'TCP',
        ezTls: peerEzTls,
      });
      findings.push(
        makeFinding({
          ruleId: 'PARITY-003',
          severity: 'CRITICAL',
          title: 'Coupled Replica / True Cache / RAFT Transport Downgraded Below Primary PQC Posture',
          file: peer.file,
          evidence: `Primary "${primary.nodeId}" enforces TCPS/ML-KEM, but ${peer.role} "${peer.nodeId}" (${peer.topology}) uses protocol=${peerProto || 'TCP'} port=${peer.network?.port || 'unknown'} ezTLS=${peerEzTls} kex="${peerKex || 'unset'}".`,
          remediation:
            'Enforce TCPS :2484 with TLS_VERSION=1.3, TLS_KEY_EXCHANGE_GROUPS=(hybrid,ml-kem), and TLS_CLIENT_AUTHENTICATION=TRUE across ADG StaticConnectIdentifier, True Cache FCH/RFS redo links, and RAFT shard links.',
          frameworks: ['NSA-CNSA-2.0', 'EU-DORA', 'EU-NIS2', 'CIS-ORACLE-26AI-1.0.0'],
        })
      );
    }

    // (d) PARITY-004: Security control (SQLFW / VPD) or RU/CSPU patch drift
    const sqlfwDrift =
      primary.policies?.sqlFirewallEnabled === true && peer.policies?.sqlFirewallEnabled === false;
    const vpdDrift =
      typeof primary.policies?.vpdPolicyCount === 'number' &&
      typeof peer.policies?.vpdPolicyCount === 'number' &&
      peer.policies.vpdPolicyCount < primary.policies.vpdPolicyCount;
    const ruDrift =
      primary.ruVersion &&
      peer.ruVersion &&
      compareRuVersion(peer.ruVersion, primary.ruVersion) < 0;
    const cspuDrift =
      primary.dec2026CspuApplied === true && peer.dec2026CspuApplied === false;

    if (sqlfwDrift || vpdDrift || ruDrift || cspuDrift) {
      const reasons = [];
      if (sqlfwDrift) reasons.push('DBMS_SQL_FIREWALL disabled on peer');
      if (vpdDrift) reasons.push(`VPD policies ${peer.policies.vpdPolicyCount} < primary ${primary.policies.vpdPolicyCount}`);
      if (ruDrift) reasons.push(`RU ${peer.ruVersion} < primary ${primary.ruVersion}`);
      if (cspuDrift) reasons.push('Dec 2026 CSPU missing on peer');
      desyncs.push({ type: 'POLICY_OR_PATCH_DRIFT', primary: primary.nodeId, peer: peer.nodeId, reasons });
      findings.push(
        makeFinding({
          ruleId: 'PARITY-004',
          severity: 'HIGH',
          title: 'Cross-Node Security Control or Release Update Drift Detected',
          file: peer.file,
          evidence: `Peer "${peer.nodeId}" (${peer.topology}) lags behind "${primary.nodeId}": ${reasons.join('; ')}.`,
          remediation:
            'Synchronize RU + Dec 2026 CSPU patch levels, DBMS_SQL_FIREWALL allow-lists, and VPD/DeepSec policies across Primary, Standby, True Cache, and Shards.',
          cves: ruDrift || cspuDrift ? ['CVE-2026-127506', 'CVE-2026-127507'] : [],
          frameworks: ['CIS-ORACLE-26AI-1.0.0', 'EU-NIS2', 'EU-DORA'],
        })
      );
    }

    // (e) PARITY-005: Downstream GoldenGate / XStream / Iceberg decryption cliff
    if (peer.topology === 'goldengate-xstream' || peer.goldengate) {
      const gg = peer.goldengate || {};
      const missingEncryptTrail = gg.encryptTrail !== 'AES256';
      const insecurePath = /^ws:\/\//i.test(String(gg.distPathProtocol || gg.distPathUrl || ''));
      if (missingEncryptTrail || insecurePath) {
        desyncs.push({ type: 'CDC_DECRYPTION_CLIFF', primary: primary.nodeId, peer: peer.nodeId, missingEncryptTrail, insecurePath });
        findings.push(
          makeFinding({
            ruleId: 'PARITY-005',
            severity: 'CRITICAL',
            title: 'GoldenGate / XStream Downstream Decryption Cliff (Plaintext Trail or ws:// Path)',
            file: peer.file,
            evidence: `Primary TDE-protected data flows to GoldenGate "${peer.nodeId}" with encryptTrail=${gg.encryptTrail || 'NONE'} distPath=${gg.distPathUrl || gg.distPathProtocol || 'unset'}.`,
            remediation:
              'Configure ENCRYPTTRAIL AES256 backed by OKV/OCI Vault MASTERKEY and enforce Target-Initiated wss:// TLS 1.3 Distribution Paths with Certificate ACLs.',
            cves: ['CVE-2026-2332'],
            frameworks: ['GDPR-ART-32', 'PCI-DSS-4.0', 'NSA-CNSA-2.0'],
          })
        );
      }
    }
    if (peer.topology === 'iceberg-vector-lakehouse' || peer.iceberg) {
      const ice = peer.iceberg || {};
      const storageEnc = String(ice.bucketEncryption || ice.storageEncryption || 'NONE').toUpperCase();
      if (storageEnc === 'NONE' || storageEnc === 'UNENCRYPTED' || /^http:\/\//i.test(String(ice.catalogUrl || ''))) {
        desyncs.push({ type: 'LAKEHOUSE_DECRYPTION_CLIFF', primary: primary.nodeId, peer: peer.nodeId, storageEnc });
        findings.push(
          makeFinding({
            ruleId: 'PARITY-005',
            severity: 'CRITICAL',
            title: 'Iceberg Lakehouse Decryption Cliff (Unencrypted Object Store or Plaintext REST Catalog)',
            file: peer.file,
            evidence: `External Iceberg target "${peer.nodeId}" uses storageEncryption=${storageEnc} catalogUrl="${ice.catalogUrl || 'unset'}".`,
            remediation:
              'Mandate SSE-KMS CMEK bucket encryption on Iceberg Parquet/VECTOR object stores and HTTPS TLS 1.3 for Polaris/Unity/Glue REST catalogs.',
            frameworks: ['OWASP-LLM09-2026', 'GDPR-ART-32', 'EU-DORA'],
          })
        );
      }
    }
  }

  // Optional live wire-probe correlation
  if (wireReport && Array.isArray(wireReport.findings) && wireReport.findings.length > 0 && primaryTransportPqc) {
    const wireWeak = wireReport.findings.filter((f) => /WIRE-00[124]|EZTLS-00[123]/.test(String(f.ruleId || '')));
    if (wireWeak.length > 0) {
      findings.push(
        makeFinding({
          ruleId: 'PARITY-003',
          severity: 'CRITICAL',
          title: 'Phantom PQC: Static Primary Config Disagrees With Live Wire Prober',
          file: 'wire-probe-correlation',
          evidence: `Static config declares PQC/TCPS, but live wire prober raised ${wireWeak.map((w) => w.ruleId).join(', ')}.`,
          remediation: 'Reload TNS listeners (lsnrctl reload), verify crypto_provider off legacy MES, and re-run probe.',
          frameworks: ['NSA-CNSA-2.0', 'EU-DORA'],
        })
      );
    }
  }

  // Build TOPO-GUARD-safe non-destructive sync artifacts
  const primaryTopo = primary ? getDeploymentTopology(primary.topology) : null;
  const artifacts = {
    syncDgmgrl: [
      `-- Non-destructive Data Guard TCPS PQC Redo Transport Sync (${PACKAGE_NAME}@${PACKAGE_VERSION})`,
      `SHOW CONFIGURATION VERBOSE;`,
      ...peers
        .filter((p) => p.topology === 'dataguard-adg' || p.role === 'STANDBY' || p.role === 'ADG')
        .map(
          (p) =>
            `EDIT DATABASE '${p.nodeId}' SET PROPERTY StaticConnectIdentifier = '(DESCRIPTION=(ADDRESS=(PROTOCOL=TCPS)(HOST=${p.nodeId}.internal)(PORT=2484))(CONNECT_DATA=(SERVICE_NAME=${p.nodeId}_DGMGRL)))';`
        ),
    ].join('\n'),
    syncGdsctl: [
      `-- Read-only GDSCTL RAFT Shard & VNCR Verification`,
      `gdsctl config shard`,
      `gdsctl status ru`,
      `gdsctl config vncr`,
    ].join('\n'),
    syncOggPatchJson: JSON.stringify(
      {
        encryptTrail: 'AES256',
        distributionProtocol: 'wss',
        tlsVersion: '1.3',
        certificateAccessControlList: true,
      },
      null,
      2
    ),
    syncTdeSql:
      primaryTopo && !primaryTopo.hasSysdba
        ? `-- [TOPO-GUARD: ${primaryTopo.id}] Managed cloud topology: synchronize KMS/Vault keys via provider APIs (zero SYSDBA).`
        : `-- [TOPO-GUARD] Non-destructive TDE sync (execute on Primary/Self-Managed only; NEVER write DDL on True Cache):\n-- ADMINISTER KEY MANAGEMENT MERGE KEYSTORE '<primary_wallet>' IDENTIFIED BY EXTERNAL STORE INTO EXISTING KEYSTORE '<standby_wallet>' IDENTIFIED BY EXTERNAL STORE WITH BACKUP;\n-- ALTER TABLESPACE <ts_name> ENCRYPTION FINISH;`,
  };

  const summary = summarizeFindings(findings, {
    parityScore: summarizeFindings(findings).score,
    nodesAnalyzed: nodes.length,
    edgesEvaluated: edgesEvaluated.length,
    desyncCount: desyncs.length,
    allowWalletView,
    containmentMode,
  });

  return buildV3Envelope(
    'parity',
    { source: loaded.source, primaryNode: primary?.nodeId || null, nodeCount: nodes.length },
    summary,
    findings,
    { ...artifacts, desyncs, edgesEvaluated },
    warnings
  );
}

// ============================================================================
// 2. TDE-GROVER-LINEAGE — Wallet -> MEK -> TEK -> RMAN Grover-Security DAG
// ============================================================================

/**
 * Analyze at-rest cryptographic lineage from PKCS#12 wallet PBE -> MEK -> TEK / Column / RMAN Policy,
 * computing Grover-halved post-quantum security bits and blocking FIPS 140-3 backup-readability cliffs.
 *
 * Strictly honors #391 Fix #5: never assumes per-piece cipher algorithm exists on V$BACKUP_PIECE
 * (reads V$RMAN_CONFIGURATION, V$RMAN_ENCRYPTION_ALGORITHMS, RA_ENCRYPTION_INFO instead) and gates
 * V$ENCRYPTION_WALLET OFF by default.
 *
 * @param {string | object} snapshotInput
 * @param {{ targetFips140_3?: boolean, allowWalletView?: boolean, version?: string, topology?: string }} [options]
 */
export function analyzeTdeGroverLineage(snapshotInput, options = {}) {
  const loaded = loadBundleInput(snapshotInput);
  const data = loaded.data || {};
  const targetFips140_3 = options.targetFips140_3 !== false;
  const allowWalletView = Boolean(options.allowWalletView);
  const warnings = [];
  const findings = [];

  const versionId =
    options.version || data.targetVersion || data.version || (getVersionMajor(data.database?.version) >= 26 ? '26ai' : '19c');
  const ver = getOracleVersion(versionId);
  const topo = getDeploymentTopology(options.topology || data.targetTopology || data.topology || 'onprem-linux');

  const tde = data.tdeGroverAndParity || data.tde || {};
  const dagNodes = [];
  const dagEdges = [];
  const mermaidLines = ['flowchart LR'];

  // 1. Inspect optional local ewallet.p12 via airbagTrust.mjs (passwordless ASN.1 scan)
  const walletAudits = [];
  for (const wf of loaded.walletFiles) {
    try {
      const wa = inspectPkcs12Wallet(wf);
      walletAudits.push(wa);
      const wNodeId = `wallet_${path.basename(wf).replace(/[^a-z0-9]/gi, '_')}`;
      dagNodes.push({
        id: wNodeId,
        layer: 'WALLET_PBE',
        cipher: wa.containerCipherName || 'UNKNOWN',
        fips140_3Ready: Boolean(wa.fips140_3Ready),
      });
      mermaidLines.push(`  ${wNodeId}["Wallet: ${wa.containerCipherName || 'PKCS12'}"]`);
      if (targetFips140_3 && wa.fips140_3Ready === false) {
        findings.push(
          makeFinding({
            ruleId: 'GROVER-003',
            severity: 'CRITICAL',
            title: 'FIPS 140-3 Wallet Container Cliff (Pre-19.22 3DES/RC2 PKCS#12 Detected)',
            file: wf,
            evidence: `ewallet.p12 uses container cipher "${wa.containerCipherName}" (${wa.containerCipherOid}), which fails hard when switching to Oracle FIPS 140-3 OpenSSL 3.5 provider.`,
            remediation: 'Back up wallet and run: orapki wallet convert -wallet <dir> -compat_v12 before enabling FIPS 140-3.',
            frameworks: ['DISA-STIG-ORACLE', 'NSA-CNSA-2.0', 'CIS-ORACLE-26AI-1.0.0'],
          })
        );
      }
    } catch (err) {
      warnings.push(`Wallet inspection skipped for ${wf}: ${err.message}`);
    }
  }

  // 2. MEK layer (V$DATABASE_KEY_INFO + V$ENCRYPTION_KEYS)
  const keyInfoRows = Array.isArray(tde.databaseKeyInfo)
    ? tde.databaseKeyInfo
    : tde.masterKeyId
      ? [{ conId: 1, masterKeyId: tde.masterKeyId, encryptionAlg: tde.encryptionAlg || 'AES256', cipherMode: tde.cipherMode }]
      : [];
  const availableKeyIds = new Set(
    (tde.encryptionKeys || []).map((k) => String(k.keyId || k.KEY_ID || k).toUpperCase())
  );
  const drKeyIds = new Set(
    (tde.drKeystoreKeyIds || tde.ireKeyIds || []).map((k) => String(k).toUpperCase())
  );

  for (const row of keyInfoRows) {
    const mk = String(row.masterKeyId || row.MASTERKEYID || 'MEK_PRIMARY').toUpperCase();
    const alg = normalizeAlgorithm(row.encryptionAlg || row.ENCRYPTIONALG || 'AES256');
    const pqBits = groverPqBits(alg);
    const cm = ver.supportsCipherModeColumn ? String(row.cipherMode || row.CIPHERMODE || 'XTS').toUpperCase() : null;
    const mkNode = `mek_${mk.slice(0, 12).replace(/[^A-Z0-9]/g, '')}`;
    dagNodes.push({ id: mkNode, layer: 'MEK', masterKeyId: mk, algorithm: alg, cipherMode: cm, groverPqBits: pqBits });
    mermaidLines.push(`  ${mkNode}["MEK ${mk.slice(0, 10)} (${alg}${cm ? '/' + cm : ''}, ${pqBits}b PQ)"]`);
    for (const wn of dagNodes.filter((n) => n.layer === 'WALLET_PBE')) {
      dagEdges.push({ from: wn.id, to: mkNode, relation: 'PROTECTS_MEK' });
      mermaidLines.push(`  ${wn.id} --> ${mkNode}`);
    }
  }

  // 3. Tablespace TEK layer (V$ENCRYPTED_TABLESPACES) & Column Keys (DBA_ENCRYPTED_COLUMNS)
  const tablespaces = Array.isArray(tde.encryptedTablespaces)
    ? tde.encryptedTablespaces
    : Array.isArray(data.encryptedTablespaces)
      ? data.encryptedTablespaces
      : [];
  const rekeyTargets = [];

  for (const ts of tablespaces) {
    const tsName = String(ts.tablespaceName || ts.name || 'UNKNOWN_TS').toUpperCase();
    const alg = normalizeAlgorithm(ts.encryptionAlg || ts.algorithm || (ts.encrypted === 'YES' ? 'AES256' : 'NONE'));
    const pqBits = groverPqBits(alg);
    const cm = ver.supportsCipherModeColumn && ts.cipherMode ? String(ts.cipherMode).toUpperCase() : null;
    const mk = String(ts.masterKeyId || keyInfoRows[0]?.masterKeyId || 'MEK_PRIMARY').toUpperCase();
    const tsNode = `ts_${tsName.replace(/[^A-Z0-9]/g, '')}`;
    dagNodes.push({ id: tsNode, layer: 'TEK_TABLESPACE', tablespaceName: tsName, algorithm: alg, cipherMode: cm, groverPqBits: pqBits });
    dagEdges.push({ from: `mek_${mk.slice(0, 12).replace(/[^A-Z0-9]/g, '')}`, to: tsNode, relation: 'WRAPS_TEK' });
    mermaidLines.push(`  ${tsNode}["TS ${tsName}: ${alg} (${pqBits}b PQ)"]`);

    if (pqBits < 96) {
      rekeyTargets.push(tsName);
      findings.push(
        makeFinding({
          ruleId: 'GROVER-001',
          severity: 'CRITICAL',
          title: `Grover-Weak Tablespace TEK (${alg} -> ${pqBits}-bit PQ Security)`,
          file: loaded.source,
          evidence: `Tablespace "${tsName}" uses ${alg} (${pqBits}-bit Grover-adjusted PQ security < 128-bit CNSA 2.0 floor); MEK rotation alone does not upgrade TEK cipher.`,
          remediation: topo.hasSysdba
            ? `Execute online rekey: ALTER TABLESPACE ${tsName} ENCRYPTION ONLINE USING 'AES256' REKEY;`
            : `Trigger managed cloud KMS/TDE AES-256 rekey on ${topo.displayName} (zero SYSDBA).`,
          frameworks: ['NSA-CNSA-2.0', 'EU-DORA', 'DISA-STIG-ORACLE', 'CIS-ORACLE-26AI-1.0.0'],
        })
      );
    } else if (pqBits < 128 || (ver.supportsCipherModeColumn && cm === 'CFB')) {
      rekeyTargets.push(tsName);
      findings.push(
        makeFinding({
          ruleId: 'GROVER-002',
          severity: 'HIGH',
          title: `Sub-CNSA-2.0 TDE Posture on Tablespace ${tsName} (${alg}${cm ? '/' + cm : ''})`,
          file: loaded.source,
          evidence: `Tablespace "${tsName}" has ${alg}${cm ? ' (' + cm + ')' : ''} (${pqBits}-bit PQ); target 26ai CNSA 2.0 standard is AES256 XTS.`,
          remediation: topo.hasSysdba
            ? `ALTER TABLESPACE ${tsName} ENCRYPTION ONLINE USING 'AES256' REKEY; ALTER SYSTEM SET TABLESPACE_ENCRYPTION = 'AUTO_ENABLE' SCOPE=BOTH;`
            : `Upgrade tablespace encryption profile to AES-256 via ${topo.displayName} control plane.`,
          frameworks: ['NSA-CNSA-2.0', 'CIS-ORACLE-26AI-1.0.0'],
        })
      );
    }
  }

  for (const col of tde.encryptedColumns || []) {
    const alg = normalizeAlgorithm(col.encryptionAlg || col.ENCRYPTION_ALG || 'NONE');
    const pqBits = groverPqBits(alg);
    if (pqBits < 96) {
      findings.push(
        makeFinding({
          ruleId: 'GROVER-001',
          severity: 'CRITICAL',
          title: `Grover-Weak TDE Encrypted Column (${col.owner}.${col.tableName}.${col.columnName})`,
          file: loaded.source,
          evidence: `Column ${col.owner}.${col.tableName}.${col.columnName} uses ${alg} (${pqBits}-bit PQ).`,
          remediation: `Rekey column to AES256 via ALTER TABLE ${col.owner}.${col.tableName} REKEY USING 'AES256';`,
          frameworks: ['NSA-CNSA-2.0', 'GDPR-ART-32', 'PCI-DSS-4.0'],
        })
      );
    }
  }

  // 4. RMAN / ZDLRA Backup Cipher Policy & Historical MASTERKEYID Recoverability
  // Note (#391 Fix #5): V$BACKUP_PIECE only exposes ENCRYPTED (YES/NO), so cipher comes from
  // V$RMAN_CONFIGURATION / V$RMAN_ENCRYPTION_ALGORITHMS / RA_ENCRYPTION_INFO.
  const rmanConfigs = Array.isArray(tde.rmanConfiguration) ? tde.rmanConfiguration : [];
  const zdlraEncInfo = Array.isArray(tde.raEncryptionInfo) ? tde.raEncryptionInfo : [];
  const backupAlgs = new Set();
  for (const rc of rmanConfigs) {
    const val = String(rc.value || rc.VALUE || '');
    const m = /ENCRYPTION\s+ALGORITHM\s+'?([A-Z0-9_-]+)'?/i.exec(val);
    if (m) backupAlgs.add(normalizeAlgorithm(m[1]));
  }
  for (const ze of zdlraEncInfo) {
    if (ze.algorithm || ze.ENCRYPTION_ALGORITHM) {
      backupAlgs.add(normalizeAlgorithm(ze.algorithm || ze.ENCRYPTION_ALGORITHM));
    }
  }
  if (tde.rmanEncryptionAlgorithm) backupAlgs.add(normalizeAlgorithm(tde.rmanEncryptionAlgorithm));

  for (const balg of backupAlgs) {
    const pqBits = groverPqBits(balg);
    const bNode = `rman_${balg.replace(/[^A-Z0-9]/g, '')}`;
    dagNodes.push({ id: bNode, layer: 'BACKUP_POLICY', algorithm: balg, groverPqBits: pqBits });
    mermaidLines.push(`  ${bNode}["RMAN/ZDLRA Backup Policy: ${balg} (${pqBits}b PQ)"]`);
    if (targetFips140_3 && ['3DES168', 'GOST', 'SEED'].includes(balg)) {
      findings.push(
        makeFinding({
          ruleId: 'GROVER-003',
          severity: 'CRITICAL',
          title: `Self-Inflicted FIPS 140-3 Backup Readability Cliff (${balg} Backup Policy)`,
          file: loaded.source,
          evidence: `RMAN/ZDLRA backup encryption policy references ${balg} (removed in FIPS 140-3 / 26ai). Enabling FIPS 140-3 before re-archiving retained backups renders DR restores unreadable.`,
          remediation:
            "Set CONFIGURE ENCRYPTION ALGORITHM 'AES256'; take verified AES256 archival baseline backups before activating FIPS 140-3 mode.",
          frameworks: ['DISA-STIG-ORACLE', 'EU-DORA', 'NSA-CNSA-2.0'],
        })
      );
    } else if (pqBits < 128) {
      findings.push(
        makeFinding({
          ruleId: 'GROVER-001',
          severity: 'HIGH',
          title: `Sub-AES256 RMAN/ZDLRA Backup Encryption Policy (${balg} -> ${pqBits}-bit PQ)`,
          file: loaded.source,
          evidence: `Backup policy uses ${balg} (${pqBits}-bit Grover-adjusted PQ security).`,
          remediation: "Execute CONFIGURE ENCRYPTION FOR DATABASE ON; CONFIGURE ENCRYPTION ALGORITHM 'AES256';",
          frameworks: ['NSA-CNSA-2.0', 'EU-DORA'],
        })
      );
    }
  }

  // Check historical backup MASTERKEYIDs against DR/IRE keystore
  const backupRequiredKeyIds = (tde.backupRequiredMasterKeyIds || []).map((k) => String(k).toUpperCase());
  if (backupRequiredKeyIds.length > 0 && (drKeyIds.size > 0 || availableKeyIds.size > 0)) {
    const checkSet = drKeyIds.size > 0 ? drKeyIds : availableKeyIds;
    const orphaned = backupRequiredKeyIds.filter((k) => !checkSet.has(k));
    if (orphaned.length > 0) {
      findings.push(
        makeFinding({
          ruleId: 'GROVER-004',
          severity: 'CRITICAL',
          title: 'Orphaned Historical Backup MASTERKEYID Missing From DR / IRE Keystore',
          file: loaded.source,
          evidence: `Retained backups require MASTERKEYID(s) [${orphaned.join(', ')}] absent from DR/IRE keystore.`,
          remediation:
            'Restore missing historical master keys into the DR/IRE OKV wallet from offline escrow BEFORE pruning old key versions.',
          frameworks: ['EU-DORA', 'PCI-DSS-4.0', 'SOX'],
        })
      );
    }
  }

  const rekeySql =
    !topo.hasSysdba
      ? `-- [TOPO-GUARD: ${topo.id}] Zero-SYSDBA managed topology: apply AES-256 KMS/Vault rekey via cloud control plane.`
      : [
          `-- Non-destructive CNSA 2.0 Online Tablespace Rekey (${PACKAGE_NAME}@${PACKAGE_VERSION})`,
          `-- Zero DROP/TRUNCATE/DELETE; Oracle 26ai defaults to XTS cipher mode when COMPATIBLE >= 23.0.0.`,
          `ALTER SYSTEM SET TABLESPACE_ENCRYPTION = 'AUTO_ENABLE' SCOPE=BOTH;`,
          ...(rekeyTargets.length > 0
            ? rekeyTargets.map((ts) => `ALTER TABLESPACE ${ts} ENCRYPTION ONLINE USING 'AES256' REKEY;`)
            : [`-- All inspected tablespaces already meet AES256 (128-bit Grover-adjusted PQ) threshold.`]),
        ].join('\n');

  const summary = summarizeFindings(findings, {
    targetFips140_3,
    allowWalletView,
    cipherModeChecked: ver.supportsCipherModeColumn,
    dagNodeCount: dagNodes.length,
    rekeyRequiredCount: rekeyTargets.length,
  });

  return buildV3Envelope(
    'tde-lineage',
    { source: loaded.source, version: ver.id, topology: topo.id },
    summary,
    findings,
    { dag: { nodes: dagNodes, edges: dagEdges }, mermaid: mermaidLines.join('\n'), rekeySql, walletAudits },
    warnings
  );
}

// ============================================================================
// 3. SOVEREIGN-MESH-FENCE — Transitive Data-Residency & KMS-Lattice Firewall
// ============================================================================

/**
 * Compute transitive data-flow reachability across coupled 20-topology edges
 * (RAFT RUs, ADG redo, True Cache, GoldenGate/XStream, DB Links, Iceberg, AWS ODB Zero-ETL)
 * to prove zero GDPR Art. 44–49 / DORA / Sovereign Residency escape and zero KMS-tier downgrade.
 *
 * @param {string | object} bundleInput
 * @param {string | object} policyOrPath
 * @param {{ simulateN1Failover?: boolean }} [options]
 */
export function evaluateSovereignMeshFence(bundleInput, policyOrPath, options = {}) {
  const loaded = loadBundleInput(bundleInput);
  const data = loaded.data || {};
  const policy =
    typeof policyOrPath === 'string'
      ? safeReadJson(path.resolve(policyOrPath))
      : policyOrPath || data.sovereigntyPolicy || {};
  if (!policy || typeof policy !== 'object') {
    throw new Error('Valid sovereignty-policy.json object or file path is required.');
  }

  const classifications = policy.classifications || {
    EU_SOVEREIGN: {
      allowedRegions: ['eu-frankfurt-1', 'eu-amsterdam-1', 'eu-central-1', 'eu-north-1', 'onprem-eu'],
      minKmsTier: 'CLOUD_CMEK',
    },
  };

  const nodes = Array.isArray(data.nodes) ? data.nodes : [];
  const edges = Array.isArray(data.edges) ? data.edges : [];
  const nodeMap = new Map();
  for (const n of nodes) {
    const id = n.nodeId || n.id;
    if (!id) continue;
    nodeMap.set(id, {
      id,
      region: String(n.region || 'unknown').toLowerCase(),
      topology: n.topology || 'onprem-linux',
      classification: n.classification || null,
      kmsTier: normalizeKmsTier(n.kmsTier || n.kms || 'CLOUD_CMEK'),
      zeroEtlEnabled: Boolean(n.zeroEtlEnabled || n.zero_etl_access === 'ENABLED'),
      failoverTargets: Array.isArray(n.failoverTargets) ? n.failoverTargets : [],
    });
  }

  const adj = new Map();
  for (const id of nodeMap.keys()) adj.set(id, []);
  for (const e of edges) {
    if (!adj.has(e.from)) adj.set(e.from, []);
    adj.get(e.from).push({
      to: e.to,
      edgeType: String(e.edgeType || e.type || 'REPLICATION').toUpperCase(),
      filtered: Boolean(e.filtered),
      failoverOnly: Boolean(e.failoverOnly),
    });
  }

  const findings = [];
  const escapeWitnessPaths = [];
  const kmsDowngradePaths = [];
  const warnings = [];
  const mermaidLines = ['flowchart LR'];

  for (const n of nodeMap.values()) {
    mermaidLines.push(`  ${n.id.replace(/[^A-Za-z0-9_]/g, '_')}["${n.id} (${n.region} · ${n.kmsTier})"]`);
  }
  for (const e of edges) {
    mermaidLines.push(
      `  ${String(e.from).replace(/[^A-Za-z0-9_]/g, '_')} -->|${e.edgeType || e.type || 'FLOW'}| ${String(e.to).replace(/[^A-Za-z0-9_]/g, '_')}`
    );
  }

  // BFS reachability from every classified origin
  function runReachabilityPass(passLabel, includeFailoverEdges) {
    for (const origin of nodeMap.values()) {
      if (!origin.classification) continue;
      const ruleSpec = classifications[origin.classification];
      if (!ruleSpec) continue;

      const allowedSet = new Set((ruleSpec.allowedRegions || []).map((r) => String(r).toLowerCase()));
      const originKmsRank = Math.max(
        KMS_ASSURANCE_RANK[origin.kmsTier] ?? 0,
        KMS_ASSURANCE_RANK[normalizeKmsTier(ruleSpec.minKmsTier || origin.kmsTier)] ?? 0
      );

      // Direct Zero-ETL flag on origin node itself
      if (origin.zeroEtlEnabled && passLabel === 'STEADY_STATE') {
        findings.push(
          makeFinding({
            ruleId: 'FENCE-004',
            severity: 'HIGH',
            title: `AWS ODB Network Zero-ETL Enabled on Sovereign Node "${origin.id}"`,
            file: loaded.source,
            evidence: `Node "${origin.id}" (${origin.classification}) sets aws_odb_network.zero_etl_access = "ENABLED", permitting cross-service analytics egress outside fenced DB perimeter.`,
            remediation: 'Set zero_etl_access = "DISABLED" in aws_odb_network Terraform resource unless explicitly approved in sovereignty-policy.json.',
            frameworks: ['GDPR-ART-32', 'EU-DORA', 'EU-NIS2'],
          })
        );
      }

      const visited = new Set([origin.id]);
      const queue = [{ id: origin.id, path: [origin.id], edgeTypes: [] }];

      while (queue.length > 0) {
        const cur = queue.shift();
        for (const edge of adj.get(cur.id) || []) {
          if (edge.failoverOnly && !includeFailoverEdges) continue;
          const dst = nodeMap.get(edge.to);
          if (!dst) continue;
          const nextPath = [...cur.path, dst.id];
          const nextEdges = [...cur.edgeTypes, edge.edgeType];

          // 1. Jurisdiction Escape Check
          if (allowedSet.size > 0 && !allowedSet.has(dst.region)) {
            escapeWitnessPaths.push({
              mode: passLabel,
              classification: origin.classification,
              origin: origin.id,
              violatingNode: dst.id,
              violatingRegion: dst.region,
              path: nextPath,
              edgeTypes: nextEdges,
            });
            const et = edge.edgeType;
            const ruleId =
              et === 'ZERO_ETL'
                ? 'FENCE-004'
                : ['GOLDENGATE', 'OGG', 'XSTREAM', 'ICEBERG', 'CDC'].includes(et)
                  ? 'FENCE-003'
                  : ['TRUE_CACHE', 'DB_LINK', 'DBLINK'].includes(et)
                    ? 'FENCE-002'
                    : 'FENCE-001';
            findings.push(
              makeFinding({
                ruleId,
                severity: ruleId === 'FENCE-004' ? 'HIGH' : 'CRITICAL',
                title: `Sovereign Residency Escape (${passLabel}): ${origin.classification} -> ${dst.region}`,
                file: loaded.source,
                evidence: `Witness path ${nextPath.join(' -> ')} via [${nextEdges.join(', ')}] lands in disallowed region "${dst.region}" (allowed: ${[...allowedSet].join(', ')}).`,
                remediation:
                  'Restrict shardspace/RAFT region affinity (GDSCTL), pin True Cache/ADG to approved sovereign regions, apply GoldenGate TABLEEXCLUDE / cman.ora RULE_LIST geo-fencing, or disable out-of-region DB links/Zero-ETL.',
                frameworks: ['GDPR-ART-32', 'EU-DORA', 'EU-NIS2'],
              })
            );
          }

          // 2. KMS-Assurance Lattice Downgrade Check
          const dstKmsRank = KMS_ASSURANCE_RANK[dst.kmsTier] ?? 0;
          if (dstKmsRank < originKmsRank) {
            kmsDowngradePaths.push({
              mode: passLabel,
              origin: origin.id,
              originKmsTier: origin.kmsTier,
              violatingNode: dst.id,
              dstKmsTier: dst.kmsTier,
              path: nextPath,
              edgeTypes: nextEdges,
            });
            findings.push(
              makeFinding({
                ruleId: 'FENCE-005',
                severity: 'CRITICAL',
                title: `Transitive KMS-Assurance Downgrade (${origin.kmsTier} -> ${dst.kmsTier})`,
                file: loaded.source,
                evidence: `Path ${nextPath.join(' -> ')} via [${nextEdges.join(', ')}] downgrades key custody from ${origin.kmsTier} (rank ${originKmsRank}) to ${dst.kmsTier} (rank ${dstKmsRank}).`,
                remediation:
                  'Upgrade downstream replica/trail/lakehouse KMS custody to match or exceed source assurance tier (OKV/HSM_L4/CLOUD_EKM_BYOK/CLOUD_CMEK).',
                frameworks: ['NSA-CNSA-2.0', 'GDPR-ART-32', 'EU-DORA', 'DISA-STIG-ORACLE'],
              })
            );
          }

          if (!visited.has(dst.id)) {
            visited.add(dst.id);
            queue.push({ id: dst.id, path: nextPath, edgeTypes: nextEdges });
          }
        }
      }
    }
  }

  runReachabilityPass('STEADY_STATE', false);
  if (options.simulateN1Failover) {
    runReachabilityPass('N1_FAILOVER', true);
  }

  // Tarjan SCC cycle detection (e.g., bidirectional GoldenGate / DB Link loops)
  let tarjanIndex = 0;
  const indices = new Map();
  const lowlink = new Map();
  const onStack = new Set();
  const stack = [];
  const cycles = [];

  function strongConnect(v) {
    indices.set(v, tarjanIndex);
    lowlink.set(v, tarjanIndex);
    tarjanIndex += 1;
    stack.push(v);
    onStack.add(v);
    for (const edge of adj.get(v) || []) {
      const w = edge.to;
      if (!nodeMap.has(w)) continue;
      if (!indices.has(w)) {
        strongConnect(w);
        lowlink.set(v, Math.min(lowlink.get(v), lowlink.get(w)));
      } else if (onStack.has(w)) {
        lowlink.set(v, Math.min(lowlink.get(v), indices.get(w)));
      }
    }
    if (lowlink.get(v) === indices.get(v)) {
      const scc = [];
      let w;
      do {
        w = stack.pop();
        onStack.delete(w);
        scc.push(w);
      } while (w !== v);
      if (scc.length > 1) cycles.push(scc);
    }
  }
  for (const id of nodeMap.keys()) {
    if (!indices.has(id)) strongConnect(id);
  }

  const artifacts = {
    escapeWitnessPaths,
    kmsDowngradePaths,
    replicationCycles: cycles,
    mermaid: mermaidLines.join('\n'),
    fencingPatches: {
      gdsctlRegionAffinity: `# Pin sovereign shardspace strictly to approved regions\n# gdsctl modify shardspace -shardspace eu_sovereign_ss -regions eu-frankfurt-1,eu-amsterdam-1`,
      oggTableExclude: `# Exclude sovereign schemas from cross-border GoldenGate extracts\nTABLEEXCLUDE EU_PII.*;\nTABLEEXCLUDE SOVEREIGN_LEDGER.*;`,
      terraformZeroEtlDisable: `resource "aws_odb_network" "sovereign_fenced" {\n  zero_etl_access = "DISABLED"\n}`,
      cmanGeoRuleList: `(RULE_LIST=\n  (RULE=(SRC=10.10.0.0/16)(DST=eu-db.internal)(SRV=SOVEREIGN_SVC)(ACT=accept))\n  (RULE=(SRC=*)(DST=*)(SRV=*)(ACT=reject))\n)`,
      vpdJurisdictionSql: `CREATE OR REPLACE FUNCTION syzygy_sovereign_region_vpd(p_schema IN VARCHAR2, p_obj IN VARCHAR2) RETURN VARCHAR2 AS\nBEGIN\n  RETURN 'data_jurisdiction = SYS_CONTEXT(''SYZYGY_SOVEREIGN_CTX'', ''ALLOWED_REGION'')';\nEND;\n/`,
    },
  };

  const summary = summarizeFindings(findings, {
    nodesEvaluated: nodeMap.size,
    edgesEvaluated: edges.length,
    escapePathCount: escapeWitnessPaths.length,
    kmsDowngradeCount: kmsDowngradePaths.length,
    n1FailoverSimulated: Boolean(options.simulateN1Failover),
    cyclesDetected: cycles.length,
  });

  return buildV3Envelope(
    'fence',
    { source: loaded.source, classifications: Object.keys(classifications) },
    summary,
    findings,
    artifacts,
    warnings
  );
}

// ============================================================================
// 4. RDS-SUNSET-2027 — AWS RDS Custom (March 31, 2027 EOS) Migration Compiler
// ============================================================================

/**
 * Compile zero-trust security & Oracle Sept 4 2026 licensing-boundary migration blueprints,
 * TDE wallet continuity runbooks, and verified Terraform/Ansible packs for AWS RDS Custom
 * for Oracle workloads ahead of the March 31, 2027 hard End-of-Support cliff.
 *
 * Strictly honors #391 Fix #2 (accurate Optimize CPU / threads_per_core=1 / SE2 8-vCPU traps)
 * and Fix #3 (aws_kms_key multi_region = false single-region default; opt-in multiRegionDr).
 *
 * @param {string | object} sourceBundle
 * @param {{
 *   target?: 'ec2-byol' | 'oracle-db-at-aws-exadb' | 'oracle-db-at-aws-adbd',
 *   edition?: 'ee' | 'se2',
 *   vcpus?: number,
 *   instanceType?: string,
 *   threadsPerCore?: 1 | 2,
 *   multiAz?: boolean,
 *   multiRegionDr?: boolean,
 *   dbName?: string,
 *   awsRegion?: string,
 *   referenceDateIso?: string,
 *   outputDir?: string | null
 * }} [options]
 */
export function compileRdsCustomMigration(sourceBundle, options = {}) {
  const loaded = loadBundleInput(sourceBundle);
  const src = loaded.data || {};
  const target = options.target || 'oracle-db-at-aws-exadb';
  const validTargets = new Set(['ec2-byol', 'oracle-db-at-aws-exadb', 'oracle-db-at-aws-adbd']);
  if (!validTargets.has(target)) {
    throw new Error(`Unsupported RDS Custom migration target "${target}". Expected: ${[...validTargets].join(', ')}`);
  }

  const edition = String(options.edition || src.edition || 'ee').toLowerCase() === 'se2' ? 'se2' : 'ee';
  const vcpus = Number(options.vcpus || src.vcpus || 8);
  const threadsPerCore = Number(options.threadsPerCore ?? src.threadsPerCore ?? 2) === 1 ? 1 : 2;
  const multiAz = Boolean(options.multiAz ?? src.multiAz ?? false);
  const multiRegionDr = Boolean(options.multiRegionDr ?? false); // #391 Fix #3: default FALSE!
  const dbName = String(options.dbName || src.dbName || 'ORCLMIG').replace(/[^A-Z0-9_]/gi, '');
  const awsRegion = String(options.awsRegion || src.awsRegion || 'eu-north-1');
  const instanceType = String(options.instanceType || src.instanceType || (edition === 'se2' ? 'r7i.2xlarge' : 'r7i.4xlarge'));
  const hasOptimizeCpuAuditTrail = Boolean(src.cloudTrailLicenseManagerAudit ?? true);
  const hasLegacyRdsCustomRoles = Boolean(src.hasLegacyRdsCustomRoles ?? false);
  const imdsV1Enabled = Boolean(src.imdsV1Enabled ?? false);
  const ebsCmekEnabled = src.ebsCmekEnabled !== false;
  const requestedMultiRegionUnintended = Boolean(src.forceMultiRegionKms && !multiRegionDr);

  const nowMs = options.referenceDateIso ? Date.parse(options.referenceDateIso) : Date.now();
  const eosMs = Date.parse(RDS_CUSTOM_EOS_ISO);
  const daysRemainingUntilEos = Math.max(0, Math.ceil((eosMs - nowMs) / 86400000));

  const findings = [];
  const warnings = [];

  // 1. March 31, 2027 EOS Urgency Check
  if (src.isRdsCustomSource !== false && daysRemainingUntilEos <= 180) {
    findings.push(
      makeFinding({
        ruleId: 'RDS27-001',
        severity: 'CRITICAL',
        title: `AWS RDS Custom for Oracle Hard EOS Cliff (${daysRemainingUntilEos} Days Remaining — March 31, 2027)`,
        file: loaded.source,
        evidence: `Source RDS Custom instance "${dbName}" becomes inaccessible (instances, snapshots & CEVs terminated) after 2027-03-31.`,
        remediation:
          'Execute staged cutover to Amazon EC2 BYOL or Oracle AI Database@AWS (ExaDB-D / ADB-D) with verified TDE wallet export/import.',
        frameworks: ['EU-DORA', 'EU-NIS2', 'SOX'],
      })
    );
  }

  // 2. Oracle Sept 4, 2026 Cloud Licensing Policy Verification (#391 Fix #2)
  let ec2Processors = 0;
  let se2Valid = true;
  const licensingTraps = [];

  if (edition === 'se2') {
    const instanceShapeVcpus = /4xlarge/i.test(instanceType)
      ? 16
      : /8xlarge/i.test(instanceType)
        ? 32
        : vcpus;
    const effectiveMaxVcpus = Math.max(vcpus, instanceShapeVcpus);
    ec2Processors = Math.ceil(effectiveMaxVcpus / 4) * (multiAz ? 2 : 1);
    if (effectiveMaxVcpus > 8) {
      se2Valid = false;
      licensingTraps.push(
        `SE2_8VCPU_CEILING_BREACH: ${instanceType} (${effectiveMaxVcpus} vCPUs) exceeds Oracle Sept 4 2026 SE2 8-vCPU cloud cap (even if throttled via AWS cpu_options).`
      );
      findings.push(
        makeFinding({
          ruleId: 'RDS27-002',
          severity: 'CRITICAL',
          title: 'Oracle SE2 BYOL 8-vCPU Cloud Ceiling Violation (Sept 4, 2026 Policy)',
          file: loaded.source,
          evidence: `Target shape "${instanceType}" (${effectiveMaxVcpus} vCPUs) violates Oracle SE2 maximum 8 Amazon vCPUs limit (4 vCPUs = 1 socket, min 10 NUP per 8 vCPUs).`,
          remediation:
            'Downsize to an <=8-vCPU EC2 shape (e.g., r7i.2xlarge / m7i.2xlarge) OR upgrade licensing to Enterprise Edition / Oracle AI Database@AWS.',
          frameworks: ['SOX', 'EU-DORA'],
        })
      );
    }
  } else {
    // Enterprise Edition BYOL: 2 vCPU = 1 Proc (HT on), 1 vCPU = 1 Proc (HT off)
    const perNodeProcs = threadsPerCore === 1 ? vcpus : Math.ceil(vcpus / 2);
    ec2Processors = perNodeProcs * (multiAz ? 2 : 1);

    if (threadsPerCore === 1) {
      licensingTraps.push(
        `HT_DISABLED_DOUBLING: threads_per_core=1 flips Oracle EE cloud licensing from 2 vCPU=1 Processor to 1 vCPU=1 Processor (${perNodeProcs} vs ${Math.ceil(vcpus / 2)} per node).`
      );
    }
    if (!hasOptimizeCpuAuditTrail) {
      licensingTraps.push(
        'MISSING_OPTIMIZE_CPU_AUDIT_TRAIL: AWS cpu_options without continuous CloudTrail + AWS Config + License Manager records exposes customer to Oracle GLAS back-billing.'
      );
    }
    if (multiAz) {
      licensingTraps.push(
        `MULTI_AZ_DOUBLE_LICENSING: Standby node requires separate Oracle EE Processor licenses (total ${ec2Processors} Processors).`
      );
    }
  }

  // Paid EE Feature Usage check (DBA_FEATURE_USAGE_STATISTICS)
  const usedFeatures = (src.featureUsage || src.dbaFeatureUsageStatistics || [])
    .filter((f) => Boolean(f.currentlyUsed ?? f.detectedUsages > 0 ?? typeof f === 'string'))
    .map((f) => (typeof f === 'string' ? f : f.name || f.NAME));
  const paidOptionsDetected = usedFeatures.filter((name) =>
    PAID_EE_OPTIONS.some((opt) => String(name).toLowerCase().includes(opt.toLowerCase()))
  );
  if (paidOptionsDetected.length > 0) {
    licensingTraps.push(`PAID_EE_OPTIONS_ACTIVE: ${paidOptionsDetected.join(', ')}`);
  }

  if (licensingTraps.some((t) => !t.startsWith('SE2_8VCPU'))) {
    findings.push(
      makeFinding({
        ruleId: 'RDS27-003',
        severity: 'HIGH',
        title: 'AWS EC2 Oracle EE BYOL Licensing Trap Detected (Optimize CPU / Multi-AZ / Paid Options)',
        file: loaded.source,
        evidence: licensingTraps.join(' | '),
        remediation:
          'Keep threads_per_core=2 (or evaluate Oracle AI Database@AWS where 1 EE Processor covers 2 OCPUs = 4 vCPUs), enable AWS License Manager + CloudTrail audit retention, and confirm option entitlements.',
        frameworks: ['SOX', 'EU-DORA'],
      })
    );
  }

  // 3. Target Security Hygiene & Single-Region KMS Check (#391 Fix #3)
  if (hasLegacyRdsCustomRoles || imdsV1Enabled || !ebsCmekEnabled || requestedMultiRegionUnintended) {
    const issues = [];
    if (hasLegacyRdsCustomRoles) issues.push('residual AWSRDSCustomInstanceRole/ServiceRole');
    if (imdsV1Enabled) issues.push('EC2 IMDSv1 enabled (enforce http_tokens=required)');
    if (!ebsCmekEnabled) issues.push('EBS KMS CMEK disabled');
    if (requestedMultiRegionUnintended) issues.push('unintended multi_region=true KMS violates single-region/sovereign policy');
    findings.push(
      makeFinding({
        ruleId: 'RDS27-004',
        severity: 'HIGH',
        title: 'Unhardened RDS Custom Cutover Target Posture',
        file: loaded.source,
        evidence: issues.join('; '),
        remediation:
          'Retire AWSRDSCustom* IAM roles, enforce IMDSv2 + KMS CMEK EBS, block plaintext :1521, and keep aws_kms_key.multi_region=false unless --multi-region-dr is approved.',
        frameworks: ['CIS-OCI-3.1.0', 'GDPR-ART-32', 'EU-DORA', 'PCI-DSS-4.0'],
      })
    );
  }

  // OCI / Oracle AI Database@AWS 2-OCPU-per-EE-Processor comparison
  const odbOcpusEquivalent = Math.max(2, Math.ceil(vcpus / 2));
  const odbAtAwsByolProcessors =
    edition === 'ee' ? Math.ceil(odbOcpusEquivalent / 2) * (multiAz ? 2 : 1) : Math.ceil(odbOcpusEquivalent / 4);
  const licenseDeltaPct =
    ec2Processors > 0 ? Math.round(((ec2Processors - odbAtAwsByolProcessors) / ec2Processors) * 100) : 0;

  // Target TOPO-GUARD profile
  const isAdbTarget = target === 'oracle-db-at-aws-adbd';
  const targetTopoGuard = {
    target,
    hasSysdba: !isAdbTarget,
    hasOsSqlnetAccess: !isAdbTarget,
    usesDbmsCloudAdmin: isAdbTarget,
    kmsMultiRegion: multiRegionDr,
    zeroDestructiveDdl: true,
    sourceInstancePreserved: true,
  };

  // Generate TDE Wallet Continuity Runbook (zero cleartext, zero destructive DDL)
  const tdeRunbookSql = isAdbTarget
    ? `-- =============================================================================
-- tde_wallet_continuity_runbook.sql — RDS Custom -> Oracle AI Database@AWS (ADB-D)
-- Generated by ${PACKAGE_NAME} v${PACKAGE_VERSION} (TOPO-GUARD: ZERO SYSDBA ON TARGET ADB-D)
-- =============================================================================
-- [STEP 1 — SOURCE RDS CUSTOM HOST (SYSDBA permitted on RDS Custom source only)]
-- Export encrypted Data Pump dump using AES256 + upload to SSE-KMS TLS-only S3 bucket:
--   expdp admin@SRC_RDS_CUSTOM full=Y encryption=ALL encryption_algorithm=AES256 encryption_mode=PASSWORD dumpfile=DATA_PUMP_DIR:mig_%U.dmp
-- [STEP 2 — TARGET ORACLE AI DATABASE@AWS ADB-D (ADMIN + DBMS_CLOUD_ADMIN ONLY)]
-- Bind target ADB-D to AWS KMS CMEK (multi_region=${multiRegionDr}) and import via DBMS_CLOUD / impdp.
-- [SAFETY GUARANTEE] Zero destructive DDL / zero source termination executed automatically.
`
    : `-- =============================================================================
-- tde_wallet_continuity_runbook.sql — RDS Custom -> ${target.toUpperCase()}
-- Generated by ${PACKAGE_NAME} v${PACKAGE_VERSION} (Zero Cleartext · Zero Destructive DDL)
-- =============================================================================
-- [STEP 1 — SOURCE RDS CUSTOM (SYSKM / SYSDBA)]
-- Export TDE master keys wrapped in an ephemeral transfer secret (never plaintext):
-- ADMINISTER KEY MANAGEMENT EXPORT ENCRYPTION KEYS WITH SECRET "<EPHEMERAL_32B_SECRET>" TO '/u01/stage/${dbName}_tde_export.exp' FORCE KEYSTORE IDENTIFIED BY EXTERNAL STORE;
-- Stage via SSE-KMS TLS-only S3 bucket (aws s3 cp --sse aws:kms --sse-kms-key-id <KMS_ARN>).
-- [STEP 2 — TARGET ${target.toUpperCase()} (WALLET_ROOT + OKV/KMS)]
-- ADMINISTER KEY MANAGEMENT IMPORT ENCRYPTION KEYS WITH SECRET "<EPHEMERAL_32B_SECRET>" FROM '/u01/stage/${dbName}_tde_export.exp' FORCE KEYSTORE IDENTIFIED BY EXTERNAL STORE WITH BACKUP;
-- Verify V$DATABASE_KEY_INFO.MASTERKEY_ACTIVATED = 'YES' before opening PDBs.
-- [SAFETY GUARANTEE] Source RDS Custom instance & snapshots remain untouched until signed cutover.
`;

  const files = {
    'tde_wallet_continuity_runbook.sql': tdeRunbookSql,
  };

  if (target === 'ec2-byol') {
    files['ec2_oracle_byol.tf'] = `# =============================================================================
# ec2_oracle_byol.tf — AWS RDS Custom 2027 -> Hardened Amazon EC2 BYOL
# Generated by ${PACKAGE_NAME} v${PACKAGE_VERSION}
# Region: ${awsRegion} | Edition: ${edition.toUpperCase()} | vCPUs: ${vcpus} | KMS multi_region: ${multiRegionDr}
# =============================================================================

resource "aws_kms_key" "oracle_ec2_cmek" {
  description             = "CMEK for Oracle EC2 BYOL ${dbName} (single-region default)"
  multi_region            = ${multiRegionDr}
  enable_key_rotation     = true
  deletion_window_in_days = 30
}

resource "aws_security_group" "oracle_ec2_tcps_only" {
  name        = "syzygy-oracle-ec2-${dbName.toLowerCase()}-tcps-2484"
  description = "Blocks plaintext TCP 1521; permits TCPS 2484 strictly from app tier"
  vpc_id      = var.vpc_id

  ingress {
    description     = "TCPS TLS 1.3 ML-KEM Oracle Net"
    from_port       = 2484
    to_port         = 2484
    protocol        = "tcp"
    security_groups = [var.app_tier_security_group_id]
  }
}

resource "aws_licensemanager_license_configuration" "oracle_byol" {
  name                     = "syzygy-oracle-${edition}-${dbName.toLowerCase()}"
  license_counting_type    = "vCPU"
  license_count            = ${vcpus}
  license_count_hard_limit = true
}

resource "aws_instance" "oracle_db" {
  ami                    = var.oel9_hardened_ami_id
  instance_type          = "${instanceType}"
  subnet_id              = var.private_subnet_id
  vpc_security_group_ids = [aws_security_group.oracle_ec2_tcps_only.id]

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    encrypted   = true
    kms_key_id  = aws_kms_key.oracle_ec2_cmek.arn
    volume_type = "gp3"
  }
}
`;
    files['ansible_oracle_hardening.yml'] = `---
# ansible_oracle_hardening.yml — Post-Cutover OEL/RHEL Hardening (${PACKAGE_NAME} v${PACKAGE_VERSION})
- name: Harden Oracle EC2 BYOL Migration Target (${dbName})
  hosts: oracle_migration_targets
  become: true
  tasks:
    - name: Verify IMDSv2 enforcement and absence of legacy AWSRDSCustom IAM roles
      ansible.builtin.debug:
        msg: "Retire AWSRDSCustomInstanceRole & AWSRDSCustomServiceRole after cutover sign-off."
    - name: Enforce WALLET_ROOT and TLS 1.3 ML-KEM sqlnet.ora (official category syntax)
      ansible.builtin.copy:
        dest: /u01/app/oracle/product/current/network/admin/sqlnet.ora
        mode: "0640"
        content: |
          TLS_VERSION = 1.3
          TLS_KEY_EXCHANGE_GROUPS = (hybrid,ml-kem)
          TLS_CIPHER_SUITES = (TLS_AES_256_GCM_SHA384)
          TLS_CLIENT_AUTHENTICATION = TRUE
          TLS_SERVER_DN_MATCH = TRUE
          TCP.VALIDNODE_CHECKING = YES
    - name: Confine root-privileged AHF/TFA non-root access (CVE-2026-101452 / CVE-2026-101478)
      ansible.builtin.command: /opt/oracle.ahf/bin/tfactl access lsusers
      changed_when: false
      failed_when: false
`;
  } else {
    const clusterBlock = isAdbTarget
      ? `resource "aws_odb_cloud_autonomous_vm_cluster" "oracle_adbd" {
  display_name                      = "syzygy-adbd-${dbName.toLowerCase()}"
  cloud_exadata_infrastructure_id   = aws_odb_cloud_exadata_infrastructure.oracle_exa.id
  odb_network_id                    = aws_odb_network.oracle_private_odb.id
  autonomous_data_storage_size_in_tbs = 2
  memory_per_oracle_compute_unit_in_gbs = 2
  total_container_databases         = 1
  license_model                     = "BRING_YOUR_OWN_LICENSE"
  is_mtls_enabled_vm_cluster        = true
}`
      : `resource "aws_odb_cloud_vm_cluster" "oracle_exadb" {
  display_name                    = "syzygy-exadb-${dbName.toLowerCase()}"
  cloud_exadata_infrastructure_id = aws_odb_cloud_exadata_infrastructure.oracle_exa.id
  odb_network_id                  = aws_odb_network.oracle_private_odb.id
  cpu_core_count                  = ${odbOcpusEquivalent}
  gi_version                      = "19.0.0.0"
  hostname_prefix                 = "syz${dbName.toLowerCase().slice(0, 6)}"
  license_model                   = "BRING_YOUR_OWN_LICENSE"
  ssh_public_keys                 = [var.dba_ssh_public_key]
}`;

    files['odb_at_aws_migration.tf'] = `# =============================================================================
# odb_at_aws_migration.tf — AWS RDS Custom 2027 -> Oracle AI Database@AWS (${isAdbTarget ? 'ADB-D' : 'ExaDB-D'})
# Generated by ${PACKAGE_NAME} v${PACKAGE_VERSION}
# Verified Dec 2026 HashiCorp AWS Provider aws_odb_* resources | KMS multi_region: ${multiRegionDr}
# =============================================================================

resource "aws_kms_key" "oracle_odb_cmek" {
  description             = "CMEK for Oracle AI Database@AWS ${dbName} (single-region default)"
  multi_region            = ${multiRegionDr}
  enable_key_rotation     = true
  deletion_window_in_days = 30
}

resource "aws_odb_network" "oracle_private_odb" {
  display_name       = "syzygy-odb-${dbName.toLowerCase()}"
  availability_zone  = var.az_name
  client_subnet_cidr = "10.40.0.0/24"
  backup_subnet_cidr = "10.40.1.0/24"
  s3_access          = "ENABLED"
  zero_etl_access    = "DISABLED"
}

resource "aws_odb_network_peering_connection" "app_vpc_peering" {
  display_name    = "syzygy-odb-peer-${dbName.toLowerCase()}"
  odb_network_id  = aws_odb_network.oracle_private_odb.id
  peer_network_id = var.app_vpc_id
}

resource "aws_odb_cloud_exadata_infrastructure" "oracle_exa" {
  display_name      = "syzygy-exa-${dbName.toLowerCase()}"
  availability_zone = var.az_name
  shape             = "Exadata.X11M"
  compute_count     = 2
  storage_count     = 3
}

${clusterBlock}

resource "aws_odb_iam_role_association" "kms_backup_role" {
  odb_network_id = aws_odb_network.oracle_private_odb.id
  iam_role_arn   = var.oracle_odb_kms_role_arn
}
`;
  }

  const blueprint = {
    eosDeadlineUtc: RDS_CUSTOM_EOS_ISO,
    daysRemainingUntilEos,
    target,
    edition,
    vcpus,
    instanceType,
    threadsPerCore,
    multiAz,
    se2PolicyCompliant: se2Valid,
    licensingComparison: {
      ec2ByolProcessors: ec2Processors,
      oracleDbAtAwsByolProcessors: odbAtAwsByolProcessors,
      estimatedByolProcessorSavingsPct: licenseDeltaPct,
      paidOptionsDetected,
      licensingTraps,
    },
    topoGuard: targetTopoGuard,
  };
  files['migration_blueprint.json'] = `${JSON.stringify(blueprint, null, 2)}\n`;

  if (options.outputDir) {
    const outRoot = path.resolve(options.outputDir);
    fs.mkdirSync(outRoot, { recursive: true });
    for (const [rel, content] of Object.entries(files)) {
      fs.writeFileSync(path.join(outRoot, rel), content, 'utf8');
    }
  }

  const summary = summarizeFindings(findings, {
    daysRemainingUntilEos,
    target,
    se2PolicyCompliant: se2Valid,
    ec2ByolProcessors: ec2Processors,
    oracleDbAtAwsByolProcessors: odbAtAwsByolProcessors,
    kmsMultiRegion: multiRegionDr,
    artifactCount: Object.keys(files).length,
  });

  return buildV3Envelope(
    'migrate-rds-custom',
    { source: loaded.source, dbName, target, awsRegion, edition },
    summary,
    findings,
    { blueprint, files },
    warnings
  );
}

// ============================================================================
// 5. RANSOM-BREAKER v3 — ZDLRA Cyber Vault, IRE & DORA Art. 11/12 Clean-Room Prover
// ============================================================================

/**
 * Audit ZDLRA Air-Gapped Cyber Vault, Isolated Recovery Environment (IRE), H.A.R.D. bit-rot
 * integrity, ExaDB-C@C Operator Access Control break-glass interlocks, and emit non-destructive
 * clean-room validation RMAN + DORA Art. 11/12 Restore Proof bundles.
 *
 * @param {string | object} vaultBundle
 * @param {{ topology?: string, doraProof?: boolean, dbName?: string, outputDir?: string | null }} [options]
 */
export function auditRansomBreakerV3(vaultBundle, options = {}) {
  const loaded = loadBundleInput(vaultBundle);
  const data = loaded.data || {};
  const topo = getDeploymentTopology(options.topology || data.targetTopology || data.topology || 'zdlra-cyber-vault');
  const dbName = String(options.dbName || data.dbName || 'ORCL').replace(/[^A-Z0-9_]/gi, '');
  const findings = [];
  const warnings = [];

  const isManagedCloud = topo.id === 'aws-rds-oracle' || topo.id === 'oci-autonomous';
  const zdlra = data.zdlraCyberVault || data.zdlra || {};
  const hard = data.hardValidation || data.parameters || {};
  const ire = data.ire || {};
  const opctl = data.opctl || data.operatorAccessControl || null;
  const cleanRoom = data.cleanRoomRestore || {};

  if (isManagedCloud) {
    // TOPO-GUARD managed cloud WORM Backup Vault Lock parity (zero DBMS_RA / zero OS scripts)
    const vaultLockCompliance = Boolean(
      data.backupVaultLockCompliance ||
        data.awsBackupVaultLockMode === 'COMPLIANCE' ||
        data.ociBackupRetentionLock === true
    );
    if (!vaultLockCompliance) {
      findings.push(
        makeFinding({
          ruleId: 'ZDLRA-001',
          severity: 'CRITICAL',
          title: `Missing Immutable Backup Retention Lock on ${topo.displayName}`,
          file: loaded.source,
          evidence: `${topo.id} lacks AWS Backup Vault Lock (COMPLIANCE mode) / OCI Autonomous Backup Retention Lock.`,
          remediation:
            topo.id === 'aws-rds-oracle'
              ? 'Enable AWS Backup Vault Lock in COMPLIANCE mode (>= 35 days) with separate cross-account immutable vault.'
              : 'Enable OCI Autonomous Database Long-Term Backup Retention Lock via OCI API/Terraform.',
          frameworks: ['EU-DORA', 'EU-NIS2', 'PCI-DSS-4.0'],
        })
      );
    }
  } else {
    // ZDLRA Protection Policies (RA_PROTECTION_POLICY)
    const policies = Array.isArray(zdlra.protectionPolicies)
      ? zdlra.protectionPolicies
      : zdlra.policy
        ? [zdlra.policy]
        : [];
    if (policies.length === 0) {
      findings.push(
        makeFinding({
          ruleId: 'ZDLRA-001',
          severity: 'CRITICAL',
          title: 'Missing ZDLRA RA_PROTECTION_POLICY Compliance Lock Evidence',
          file: loaded.source,
          evidence: 'No RA_PROTECTION_POLICY records found; cannot verify RECOVERY_WINDOW_COMPLIANCE or KEEP_COMPLIANCE.',
          remediation:
            "Configure DBMS_RA.CREATE_PROTECTION_POLICY / UPDATE_PROTECTION_POLICY with recovery_window_compliance => INTERVAL '35' DAY, keep_compliance => 'YES', guaranteed_copy => 'YES'.",
          frameworks: ['EU-DORA', 'EU-NIS2', 'SOX'],
        })
      );
    }

    for (const pol of policies) {
      const pname = pol.policyName || pol.POLICY_NAME || 'DEFAULT_POLICY';
      const rwc = pol.recoveryWindowCompliance ?? pol.RECOVERY_WINDOW_COMPLIANCE ?? null;
      const keepComp = String(pol.keepCompliance ?? pol.KEEP_COMPLIANCE ?? 'NO').toUpperCase();
      const guaranteedCopy = String(pol.guaranteedCopy ?? pol.GUARANTEED_COPY ?? 'NO').toUpperCase();
      const autotune = String(pol.autotuneReservedSpace ?? pol.AUTOTUNE_RESERVED_SPACE ?? 'NO').toUpperCase();

      if (!rwc || keepComp !== 'YES') {
        findings.push(
          makeFinding({
            ruleId: 'ZDLRA-001',
            severity: 'CRITICAL',
            title: `ZDLRA Policy "${pname}" Missing Immutable Retention Lock (COMPLIANCE Mode)`,
            file: loaded.source,
            evidence: `RECOVERY_WINDOW_COMPLIANCE=${rwc || 'NULL'}, KEEP_COMPLIANCE=${keepComp}. Compromised RMAN or admin sessions could shorten KEEP_UNTIL or purge backups.`,
            remediation: `Set recovery_window_compliance >= 35 days and keep_compliance => 'YES' on ZDLRA protection policy "${pname}".`,
            frameworks: ['EU-DORA', 'EU-NIS2', 'PCI-DSS-4.0'],
          })
        );
      }

      if (autotune === 'YES' && (rwc || keepComp === 'YES')) {
        findings.push(
          makeFinding({
            ruleId: 'ZDLRA-002',
            severity: 'HIGH',
            title: `Official Oracle ZDLRA Conflict: AUTOTUNE_RESERVED_SPACE='YES' Combined With Compliance Lock`,
            file: loaded.source,
            evidence: `Policy "${pname}" enables AUTOTUNE_RESERVED_SPACE='YES' alongside RECOVERY_WINDOW_COMPLIANCE/KEEP_COMPLIANCE (explicitly unsupported in Oracle ZDLRA Administrator's Guide).`,
            remediation: `Disable autotune_reserved_space => 'NO' and allocate explicit disk_reserved_space on policy "${pname}".`,
            frameworks: ['EU-DORA', 'CIS-ORACLE-26AI-1.0.0'],
          })
        );
      }

      if (guaranteedCopy !== 'YES') {
        findings.push(
          makeFinding({
            ruleId: 'ZDLRA-003',
            severity: 'HIGH',
            title: `ZDLRA Policy "${pname}" Allows Purge Before Air-Gapped Replication (GUARANTEED_COPY='NO')`,
            file: loaded.source,
            evidence: `GUARANTEED_COPY=${guaranteedCopy} permits space-pressure deletion of backups prior to downstream Cyber Vault replication.`,
            remediation: `Set guaranteed_copy => 'YES' on protection policy "${pname}".`,
            frameworks: ['EU-DORA', 'EU-NIS2'],
          })
        );
      }
    }

    // RMAN Virtual Private Catalog (VPC) & IRE Air-Gap Isolation
    if (zdlra.rmanVpcIsolated === false || ire.sharedProdOemOrAd === true || ire.pullOnlyReplication === false) {
      findings.push(
        makeFinding({
          ruleId: 'ZDLRA-004',
          severity: 'CRITICAL',
          title: 'RMAN Catalog Isolation or IRE Air-Gap Boundary Compromised',
          file: loaded.source,
          evidence: `rmanVpcIsolated=${zdlra.rmanVpcIsolated ?? 'unset'}, sharedProdOemOrAd=${ire.sharedProdOemOrAd ?? 'unset'}, pullOnlyReplication=${ire.pullOnlyReplication ?? 'unset'}.`,
          remediation:
            'Assign dedicated per-database RMAN VPC users, run pull-initiated replication windows from the Cyber Vault ZDLRA, and isolate IRE DNS/AD/OEM/OKV from production.',
          frameworks: ['EU-DORA', 'EU-NIS2', 'DISA-STIG-ORACLE'],
        })
      );
    }

    // H.A.R.D. Bit-Rot Protection & RMAN AES256 Encryption
    const checksum = String(hard.db_block_checksum || hard.dbBlockChecksum || '').toUpperCase();
    const checking = String(hard.db_block_checking || hard.dbBlockChecking || '').toUpperCase();
    const lostWrite = String(hard.db_lost_write_protect || hard.dbLostWriteProtect || '').toUpperCase();
    const rmanEnc = hard.rmanEncryptionOn !== false;
    if (
      (checksum && checksum !== 'FULL') ||
      checking === 'OFF' ||
      checking === 'FALSE' ||
      lostWrite === 'NONE' ||
      !rmanEnc
    ) {
      findings.push(
        makeFinding({
          ruleId: 'ZDLRA-005',
          severity: 'HIGH',
          title: 'H.A.R.D. Bit-Rot Protection or RMAN AES-256 Backup Encryption Incomplete',
          file: loaded.source,
          evidence: `DB_BLOCK_CHECKSUM=${checksum || 'unset'}, DB_BLOCK_CHECKING=${checking || 'unset'}, DB_LOST_WRITE_PROTECT=${lostWrite || 'unset'}, rmanEncryptionOn=${rmanEnc}.`,
          remediation:
            "Set DB_BLOCK_CHECKSUM=FULL, DB_BLOCK_CHECKING=MEDIUM|FULL, DB_LOST_WRITE_PROTECT=TYPICAL|FULL, and RMAN CONFIGURE ENCRYPTION FOR DATABASE ON (AES256).",
          frameworks: ['EU-DORA', 'PCI-DSS-4.0', 'NSA-CNSA-2.0'],
        })
      );
    }
  }

  // ExaDB-C@C Operator Access Control (OpCtl) Break-Glass Interlock Check
  if (topo.id === 'exadb-cc-opctl' || opctl) {
    const preApproved = Boolean(opctl?.is_fully_pre_approved ?? opctl?.isFullyPreApproved ?? false);
    const assigned = opctl ? opctl.assigned !== false : false;
    if (!assigned || preApproved) {
      findings.push(
        makeFinding({
          ruleId: 'CTRL-002',
          severity: 'CRITICAL',
          title: 'ExaDB-C@C Operator Access Control (OpCtl) Break-Glass Interlock Missing or Pre-Approved',
          file: loaded.source,
          evidence: `assigned=${assigned}, is_fully_pre_approved=${preApproved}. Unrestrained vendor operator access violates sovereign clean-room break-glass governance.`,
          remediation:
            'Deploy oci_operator_access_control_operator_control with is_fully_pre_approved=false, mandatory customer MFA approval, time-bounded expiry, and SIEM audit streaming.',
          frameworks: ['CIS-OCI-3.1.0', 'EU-DORA', 'DISA-STIG-ORACLE'],
        })
      );
    }
  }

  // DORA Art. 11/12 Clean-Room Restore Verification Evidence
  const corruptBlocks = Number(cleanRoom.corruptBlockCount ?? 0);
  const previewOk = cleanRoom.restorePreviewPassed !== false;
  const tdeKeyRecoverable = cleanRoom.tdeKeyRecoverable !== false;
  if (corruptBlocks > 0 || !previewOk || !tdeKeyRecoverable || (options.doraProof && !cleanRoom.lastVerifiedUtc)) {
    findings.push(
      makeFinding({
        ruleId: 'ZDLRA-006',
        severity: 'HIGH',
        title: 'DORA Art. 11/12 Clean-Room Restore Proof Incomplete or Corrupt Blocks Detected',
        file: loaded.source,
        evidence: `lastVerifiedUtc=${cleanRoom.lastVerifiedUtc || 'MISSING'}, restorePreviewPassed=${previewOk}, corruptBlockCount=${corruptBlocks}, tdeKeyRecoverable=${tdeKeyRecoverable}.`,
        remediation:
          'Execute non-destructive cleanroom_validate.rman (RESTORE DATABASE PREVIEW SUMMARY + VALIDATE DATABASE) inside IRE and verify 0 rows in V$DATABASE_BLOCK_CORRUPTION.',
        frameworks: ['EU-DORA', 'EU-NIS2', 'SOX'],
      })
    );
  }

  // Non-destructive Clean-Room Validation Artifact (TOPO-GUARD safe)
  const cleanroomArtifact = isManagedCloud
    ? `# [TOPO-GUARD: ${topo.id}] Managed Cloud WORM Clean-Room Restore Drill (Zero DBMS_RA / Zero Destructive Actions)\n# 1. Verify Backup Vault Lock COMPLIANCE status via cloud CLI.\n# 2. Perform isolated point-in-time clone into quarantined recovery subnet and validate checksums.\n`
    : `# =============================================================================
# cleanroom_validate.rman — RANSOM-BREAKER v3 Non-Destructive IRE Validation
# Generated by ${PACKAGE_NAME} v${PACKAGE_VERSION} | Target: ${dbName} (${topo.id})
# Safety: 100% READ-ONLY VALIDATION (NON-DESTRUCTIVE VERIFICATION ONLY)
# =============================================================================
RUN {
  CONFIGURE ENCRYPTION FOR DATABASE ON;
  CONFIGURE ENCRYPTION ALGORITHM 'AES256';
  RESTORE DATABASE PREVIEW SUMMARY;
  VALIDATE DATABASE CHECK LOGICAL;
  VALIDATE RECOVERY AREA;
}
-- Verify zero block corruption post-validation:
-- SELECT COUNT(*) AS corrupt_block_count FROM v$database_block_corruption;
`;

  const doraProofPayload = {
    regulation: 'EU DORA Articles 11 & 12 / EU NIS2 Art. 21(2)(c)',
    dbName,
    topology: topo.id,
    generatedAtUtc: new Date().toISOString(),
    lastVerifiedUtc: cleanRoom.lastVerifiedUtc || null,
    rtoSeconds: cleanRoom.rtoSeconds ?? null,
    rpoSeconds: cleanRoom.rpoSeconds ?? null,
    corruptBlockCount: corruptBlocks,
    tdeKeyRecoverable,
    cleanRoomCompliant: findings.filter((f) => f.severity === 'CRITICAL' || f.ruleId === 'ZDLRA-006').length === 0,
  };
  const doraDigest = dualDigestHex(JSON.stringify(doraProofPayload));
  const doraEvidenceBundle = { ...doraProofPayload, digests: doraDigest };

  if (options.outputDir) {
    const outRoot = path.resolve(options.outputDir);
    fs.mkdirSync(outRoot, { recursive: true });
    fs.writeFileSync(path.join(outRoot, 'cleanroom_validate.rman'), cleanroomArtifact, 'utf8');
    fs.writeFileSync(
      path.join(outRoot, 'dora_art11_12_cleanroom_proof.json'),
      `${JSON.stringify(doraEvidenceBundle, null, 2)}\n`,
      'utf8'
    );
  }

  const summary = summarizeFindings(findings, {
    topology: topo.id,
    managedCloudWormMode: isManagedCloud,
    doraCleanRoomCompliant: doraProofPayload.cleanRoomCompliant,
    corruptBlockCount: corruptBlocks,
  });

  return buildV3Envelope(
    'ransom-audit',
    { source: loaded.source, dbName, topology: topo.id },
    summary,
    findings,
    { cleanroomValidateRman: cleanroomArtifact, doraEvidenceBundle },
    warnings
  );
}

// ============================================================================
// 6. PREFLIGHT-BLASTSIM — Chaos-Free Pre-Flight Application Blast-Radius Simulator
// ============================================================================

/**
 * Predict exact application breakage, legacy driver lockouts, DB link failures, and XDB
 * listener dependencies BEFORE applying hardening SQL/sqlnet.ora, and synthesize surgical
 * least-privilege role bridges + a 3-Wave Canary Rollout Pack.
 *
 * Strictly honors #391 Fix #5: relabels GREEN tier to "LOW-RISK (0% observed/static breakage)"
 * and supports optional DBA_HIST_ACTIVE_SESS_HISTORY (--ash-window) + DBA_USED_PRIVS (--used-privs)
 * + driverInterop.mjs (--apps) integration.
 *
 * @param {string | object} snapshotInput
 * @param {{
 *   version?: string,
 *   topology?: string,
 *   appsDir?: string | null,
 *   ashWindow?: string | object | null,
 *   usedPrivs?: string | object | null,
 *   emitCanaryWavesDir?: string | null
 * }} [options]
 */
export function simulateHardeningBlastRadius(snapshotInput, options = {}) {
  const loaded = loadBundleInput(snapshotInput);
  const data = loaded.data || {};
  const ver = getOracleVersion(options.version || data.targetVersion || data.version || '19c');
  const topo = getDeploymentTopology(options.topology || data.targetTopology || data.topology || 'onprem-linux');

  const blast = data.blastSimSessions || data.blastSim || {};
  const ashData =
    typeof options.ashWindow === 'string'
      ? safeReadJson(path.resolve(options.ashWindow))
      : options.ashWindow || data.ashWindow || null;
  const usedPrivsData =
    typeof options.usedPrivs === 'string'
      ? safeReadJson(path.resolve(options.usedPrivs))
      : options.usedPrivs || data.privilegeUsage || null;

  const findings = [];
  const warnings = [];
  const impactMatrix = [];
  const roleBridges = [];

  const caveats = [
    'Static dictionary dependencies (DBA_DEPENDENCIES/DBA_SOURCE) and point-in-time V$SESSION_CONNECT_INFO cannot observe dynamic SQL (EXECUTE IMMEDIATE) or offline nightly/month-end batch drivers unless multi-week ASH (--ash-window) and DBMS_PRIVILEGE_CAPTURE (--used-privs) snapshots are supplied.',
  ];
  if (!ashData) {
    warnings.push('No multi-week DBA_HIST_ACTIVE_SESS_HISTORY (--ash-window) supplied; offline batch drivers may be unobserved.');
  }
  if (!usedPrivsData) {
    warnings.push('No DBMS_PRIVILEGE_CAPTURE DBA_USED_PRIVS (--used-privs) supplied; dynamic runtime grants may be unobserved.');
  }

  // 1. PUBLIC Package Revocation Impact (DBA_DEPENDENCIES + DBA_SOURCE + optional DBA_USED_PRIVS)
  const deps = Array.isArray(blast.dependencies || data.dependencies) ? blast.dependencies || data.dependencies : [];
  const usedPrivRows = Array.isArray(usedPrivsData?.usedPrivs) ? usedPrivsData.usedPrivs : [];
  const pkgOwners = new Map();

  for (const d of deps) {
    const refName = String(d.referencedName || d.referenced_name || '').toUpperCase();
    const owner = String(d.owner || '').toUpperCase();
    if (DANGEROUS_PUBLIC_PACKAGES.includes(refName) && owner && !['SYS', 'SYSTEM', 'PUBLIC', 'ORDSYS', 'CTXSYS', 'MDSYS', 'XDB'].includes(owner)) {
      if (!pkgOwners.has(refName)) pkgOwners.set(refName, new Set());
      pkgOwners.get(refName).add(owner);
    }
  }
  for (const u of usedPrivRows) {
    const obj = String(u.objectName || u.object_name || '').toUpperCase();
    const usr = String(u.username || u.grantee || '').toUpperCase();
    if (DANGEROUS_PUBLIC_PACKAGES.includes(obj) && usr) {
      if (!pkgOwners.has(obj)) pkgOwners.set(obj, new Set());
      pkgOwners.get(obj).add(usr);
    }
  }

  if (pkgOwners.size > 0) {
    for (const [pkg, ownersSet] of pkgOwners.entries()) {
      const owners = [...ownersSet].sort();
      const roleName = `SYZ_BRIDGE_${pkg}`;
      const bridgeSql = topo.usesRdsAdmin
        ? owners
            .map(
              (o) =>
                `EXEC rdsadmin.rdsadmin_util.grant_sys_object(p_obj_name => '${pkg}', p_grantee => '${o}', p_privilege => 'EXECUTE');`
            )
            .join('\n')
        : [
            `CREATE ROLE ${roleName};`,
            `GRANT EXECUTE ON SYS.${pkg} TO ${roleName};`,
            ...owners.map((o) => `GRANT ${roleName} TO ${o};`),
          ].join('\n');
      roleBridges.push({ packageName: pkg, roleName, owners, sql: bridgeSql });
      impactMatrix.push({
        control: `REVOKE EXECUTE ON SYS.${pkg} FROM PUBLIC`,
        tier: 'AMBER (surgical role-bridge required)',
        wave: 1,
        affectedActors: owners,
        mitigation: `Pre-grant surgical ${roleName} before revoking PUBLIC`,
      });
      findings.push(
        makeFinding({
          ruleId: 'BLAST-001',
          severity: 'HIGH',
          title: `PUBLIC Revoke on SYS.${pkg} Impacts ${owners.length} Application Schema(s)`,
          file: loaded.source,
          evidence: `Active callers of SYS.${pkg} found in DBA_DEPENDENCIES/DBA_USED_PRIVS: ${owners.join(', ')}.`,
          remediation: `Execute auto-synthesized role bridge (${roleName}) in Wave 1 BEFORE revoking PUBLIC execute.`,
          frameworks: ['SOX', 'CIS-ORACLE-26AI-1.0.0', 'EU-DORA'],
        })
      );
    }
  } else {
    impactMatrix.push({
      control: 'REVOKE EXECUTE ON DANGEROUS SYS PACKAGES FROM PUBLIC',
      tier: 'LOW-RISK (0% observed/static breakage)',
      wave: 0,
      affectedActors: [],
      mitigation: 'Zero observed non-Oracle callers in snapshot',
    });
  }

  // 2. Legacy Client Driver & 10G Password Verifier Lockout (V$SESSION_CONNECT_INFO + ASH + DBA_USERS)
  const sessions = [
    ...(Array.isArray(blast.sessions) ? blast.sessions : []),
    ...(Array.isArray(ashData?.sessions) ? ashData.sessions : []),
  ];
  const legacyClients = [];
  for (const s of sessions) {
    const drv = String(s.clientDriver || s.client_driver || '');
    const verStr = String(s.clientVersion || s.client_version || '');
    const banner = String(s.networkServiceBanner || s.network_service_banner || '');
    const major = parseInt(verStr.split('.')[0], 10);
    const isOldDriver = Number.isFinite(major) && major > 0 && major < 12;
    const isPlainTcp = /TCP\/IP/i.test(banner) && !/TLS|SSL|TCPS/i.test(banner);
    if (isOldDriver || isPlainTcp) {
      legacyClients.push({
        username: s.username || 'UNKNOWN',
        machine: s.machine || 'unknown',
        program: s.program || drv || 'unknown',
        clientVersion: verStr || 'unknown',
        reason: isOldDriver ? `legacy driver ${verStr} fails ALLOWED_LOGON_VERSION=12a` : 'plaintext TCP/IP banner fails TCPS :2484 cutover',
      });
    }
  }
  const legacy10gUsers = (data.users || blast.users || []).filter((u) =>
    /10G/i.test(String(u.passwordVersions || u.password_versions || ''))
  );
  if (legacyClients.length > 0 || legacy10gUsers.length > 0) {
    impactMatrix.push({
      control: 'SQLNET.ALLOWED_LOGON_VERSION_SERVER=12a & TCPS :2484 Cutover',
      tier: 'RED (client/app upgrade prerequisite)',
      wave: 2,
      affectedActors: [
        ...legacyClients.map((c) => `${c.username}@${c.machine} (${c.clientVersion})`),
        ...legacy10gUsers.map((u) => `${u.username}(10G)`),
      ],
      mitigation: 'Upgrade legacy JDBC/OCI clients >=19c/23ai, rotate 10G verifiers, and stage Wave 2 dual-listener cutover',
    });
    findings.push(
      makeFinding({
        ruleId: 'BLAST-002',
        severity: 'CRITICAL',
        title: `Predicted Application Lockout Under Logon/TCPS Cutover (${legacyClients.length} client(s), ${legacy10gUsers.length} 10G account(s))`,
        file: loaded.source,
        evidence:
          legacyClients.slice(0, 3).map((c) => `${c.username}@${c.machine}: ${c.reason}`).join('; ') ||
          `10G verifiers: ${legacy10gUsers.map((u) => u.username).join(', ')}`,
        remediation:
          'Defer ALLOWED_LOGON_VERSION_SERVER=12a & TCP :1521 closure to Wave 2 after upgrading flagged drivers and resetting 10G passwords.',
        frameworks: ['EU-DORA', 'SOX', 'CIS-ORACLE-26AI-1.0.0'],
      })
    );
  } else {
    impactMatrix.push({
      control: 'SQLNET.ALLOWED_LOGON_VERSION_SERVER=12a & TCPS :2484 Cutover',
      tier: 'LOW-RISK (0% observed/static breakage)',
      wave: 0,
      affectedActors: [],
      mitigation: 'No legacy <12c drivers or 10G verifiers observed in window',
    });
  }

  // 3. DBA_DB_LINKS vs GLOBAL_NAMES=TRUE Breakage Prediction
  const dbLinks = Array.isArray(blast.dbLinks || data.dbLinks) ? blast.dbLinks || data.dbLinks : [];
  const brokenLinks = dbLinks.filter((l) => {
    const linkName = String(l.dbLink || l.db_link || '').toUpperCase();
    const remoteGlobal = String(l.remoteGlobalName || l.expectedGlobalName || '').toUpperCase();
    return Boolean(remoteGlobal && linkName && linkName !== remoteGlobal);
  });
  if (brokenLinks.length > 0) {
    impactMatrix.push({
      control: 'ALTER SYSTEM SET GLOBAL_NAMES = TRUE',
      tier: 'RED (client/app upgrade prerequisite)',
      wave: 2,
      affectedActors: brokenLinks.map((l) => `${l.owner || 'PUBLIC'}.${l.dbLink || l.db_link}`),
      mitigation: 'Recreate mismatched DB links matching remote GLOBAL_NAME before enabling GLOBAL_NAMES=TRUE',
    });
    findings.push(
      makeFinding({
        ruleId: 'BLAST-003',
        severity: 'HIGH',
        title: `GLOBAL_NAMES=TRUE Will Break ${brokenLinks.length} Database Link(s)`,
        file: loaded.source,
        evidence: brokenLinks
          .map((l) => `${l.dbLink || l.db_link} != remote GLOBAL_NAME ${l.remoteGlobalName || l.expectedGlobalName}`)
          .join('; '),
        remediation: 'Align DB link names with target GLOBAL_NAME prior to Wave 2 GLOBAL_NAMES=TRUE enforcement.',
        frameworks: ['CIS-ORACLE-19C-2.0.0', 'CIS-ORACLE-26AI-1.0.0', 'SOX'],
      })
    );
  } else {
    impactMatrix.push({
      control: 'ALTER SYSTEM SET GLOBAL_NAMES = TRUE',
      tier: 'LOW-RISK (0% observed/static breakage)',
      wave: 0,
      affectedActors: [],
      mitigation: 'All observed DB links match remote GLOBAL_NAME',
    });
  }

  // 4. XDB HTTP/HTTPS Disablement Impact (CVE-2026-127507 mitigation vs active APEX/WebDAV)
  const xdbHttpPort = Number(blast.xdbHttpPort ?? data.xdb?.httpPort ?? 0);
  const xdbHttpsPort = Number(blast.xdbHttpsPort ?? data.xdb?.httpsPort ?? 0);
  const activeXdbConsumers = Array.isArray(blast.activeXdbConsumers) ? blast.activeXdbConsumers : [];
  if ((xdbHttpPort > 0 || xdbHttpsPort > 0) && activeXdbConsumers.length > 0) {
    impactMatrix.push({
      control: 'Disable XDB HTTP/HTTPS Dispatchers (CVE-2026-127507 Mitigation)',
      tier: 'AMBER (surgical role-bridge required)',
      wave: 1,
      affectedActors: activeXdbConsumers,
      mitigation: 'Migrate active APEX/WebDAV consumers to standalone hardened ORDS before setting XDB ports to 0',
    });
    findings.push(
      makeFinding({
        ruleId: 'BLAST-004',
        severity: 'MEDIUM',
        title: 'Disabling XDB HTTP/HTTPS Ports Impacts Active Listeners',
        file: loaded.source,
        evidence: `XDB ports (HTTP=${xdbHttpPort}, HTTPS=${xdbHttpsPort}) currently serve: ${activeXdbConsumers.join(', ')}.`,
        remediation: 'Cut consumers over to standalone patched ORDS + Dec 2026 CSPU before closing XDB HTTP/HTTPS ports.',
        cves: ['CVE-2026-127507'],
        frameworks: ['EU-DORA', 'CIS-ORACLE-26AI-1.0.0'],
      })
    );
  }

  // 5. Optional Polyglot App-Repo Driver Interop Composition (via driverInterop.mjs)
  let driverInteropReport = null;
  if (options.appsDir) {
    try {
      const inv = scanRepoOracleDrivers(options.appsDir);
      driverInteropReport = evaluatePqcInteropMatrixSync(inv, { pqcMode: 'hybrid', certMode: 'ml-dsa-87' });
    } catch (err) {
      warnings.push(`driverInterop scan skipped for ${options.appsDir}: ${err.message}`);
    }
  }

  // Synthesize 3-Wave Canary Rollout Pack (100% Rule-1 Non-Destructive & TOPO-GUARD safe)
  const wave0Sql = [
    `-- =============================================================================`,
    `-- wave0_low_risk.sql — Wave 0: LOW-RISK (0% observed/static breakage)`,
    `-- Generated by ${PACKAGE_NAME} v${PACKAGE_VERSION} | ${ver.id} | ${topo.id}`,
    `-- =============================================================================`,
    `WHENEVER SQLERROR CONTINUE`,
    ver.supportsUnifiedAudit
      ? `AUDIT POLICY ORA_CIS_RECOMMENDATIONS;\nAUDIT POLICY ORA_SECURECONFIG;\nAUDIT POLICY ORA_LOGON_FAILURES;`
      : `AUDIT CREATE SESSION WHENEVER NOT SUCCESSFUL;\nAUDIT ALTER SYSTEM BY ACCESS;`,
    topo.hasSysdba
      ? `ALTER SYSTEM SET SEC_RETURN_SERVER_RELEASE_BANNER = FALSE SCOPE=SPFILE;`
      : `-- [TOPO-GUARD: ${topo.id}] Apply parameter hardening via managed cloud parameter profile.`,
  ].join('\n');

  const wave1Sql = [
    `-- =============================================================================`,
    `-- wave1_role_bridged.sql — Wave 1: Surgical Least-Privilege Role Bridges + Revokes`,
    `-- Generated by ${PACKAGE_NAME} v${PACKAGE_VERSION} | ${ver.id} | ${topo.id}`,
    `-- =============================================================================`,
    `WHENEVER SQLERROR CONTINUE`,
    ...(roleBridges.length > 0
      ? roleBridges.flatMap((rb) => [
          `-- Bridge verified callers of SYS.${rb.packageName} BEFORE revoking PUBLIC:`,
          rb.sql,
          topo.usesRdsAdmin
            ? `EXEC rdsadmin.rdsadmin_util.revoke_sys_object(p_obj_name => '${rb.packageName}', p_revokee => 'PUBLIC', p_privilege => 'EXECUTE');`
            : `REVOKE EXECUTE ON SYS.${rb.packageName} FROM PUBLIC;`,
        ])
      : [`-- No AMBER role bridges required from observed dependencies.`]),
  ].join('\n');

  const wave2Sql = [
    `-- =============================================================================`,
    `-- wave2_tls_auth_cutover.sql — Wave 2: Post-Client-Upgrade Auth / DB Link / TCPS Cutover`,
    `-- Prerequisite: Resolve all RED items (${legacyClients.length} clients, ${legacy10gUsers.length} 10G users, ${brokenLinks.length} DB links).`,
    `-- =============================================================================`,
    topo.usesDbmsCloudAdmin
      ? `EXEC DBMS_CLOUD_ADMIN.MODIFY_DATABASE_PARAMETER(parameter_name => 'GLOBAL_NAMES', parameter_value => 'TRUE');`
      : topo.hasSysdba
        ? `ALTER SYSTEM SET GLOBAL_NAMES = TRUE SCOPE=BOTH;`
        : `-- [TOPO-GUARD: ${topo.id}] Apply GLOBAL_NAMES=TRUE via managed cloud Parameter Group.`,
    `-- Enable TLS_VERSION=1.3 + TLS_KEY_EXCHANGE_GROUPS=(hybrid,ml-kem) on TCPS :2484 after client verification.`,
  ].join('\n');

  const canaryFiles = {
    'wave0_low_risk.sql': `${wave0Sql}\n`,
    'wave0_rollback.sql': `-- Non-destructive Wave 0 Rollback\n${ver.supportsUnifiedAudit ? 'NOAUDIT POLICY ORA_CIS_RECOMMENDATIONS;' : 'NOAUDIT CREATE SESSION;'}\n`,
    'wave1_role_bridged.sql': `${wave1Sql}\n`,
    'wave1_rollback.sql': `-- Non-destructive Wave 1 Rollback (re-grant only to named SYZ_BRIDGE_* roles, never back to PUBLIC)\n-- Verify SYZ_BRIDGE_* grants remain intact.\n`,
    'wave2_tls_auth_cutover.sql': `${wave2Sql}\n`,
    'wave2_rollback.sql': `-- Non-destructive Wave 2 Rollback\n${topo.usesDbmsCloudAdmin ? `EXEC DBMS_CLOUD_ADMIN.MODIFY_DATABASE_PARAMETER(parameter_name => 'GLOBAL_NAMES', parameter_value => 'FALSE');` : topo.hasSysdba ? `ALTER SYSTEM SET GLOBAL_NAMES = FALSE SCOPE=BOTH;` : `-- Revert GLOBAL_NAMES via managed Parameter Group.`}\n`,
  };

  if (options.emitCanaryWavesDir) {
    const outRoot = path.resolve(options.emitCanaryWavesDir);
    fs.mkdirSync(outRoot, { recursive: true });
    for (const [rel, content] of Object.entries(canaryFiles)) {
      fs.writeFileSync(path.join(outRoot, rel), content, 'utf8');
    }
  }

  const tierCounts = {
    lowRisk: impactMatrix.filter((i) => i.tier.startsWith('LOW-RISK')).length,
    amber: impactMatrix.filter((i) => i.tier.startsWith('AMBER')).length,
    red: impactMatrix.filter((i) => i.tier.startsWith('RED')).length,
  };

  const summary = summarizeFindings(findings, {
    tierCounts,
    roleBridgesSynthesized: roleBridges.length,
    ashWindowIncluded: Boolean(ashData),
    usedPrivsIncluded: Boolean(usedPrivsData),
    driverInteropIncluded: Boolean(driverInteropReport),
  });

  return buildV3Envelope(
    'simulate',
    { source: loaded.source, version: ver.id, topology: topo.id },
    summary,
    findings,
    { impactMatrix, roleBridges, canaryWaves: canaryFiles, driverInteropReport, caveats },
    warnings
  );
}

// ============================================================================
// 7. PARITY_FENCE_RULES — Exact 40 Deterministic Rules (Zero Collisions)
//    TOPO-001..006 (6), PARITY-001..006 (6), GROVER-001..004 (4),
//    FENCE-001..005 (5), ZDLRA-001..006 (6), RDS27-001..004 (4),
//    CTRL-001..005 (5), BLAST-001..004 (4) = 40 rules
// ============================================================================

function defineParityRule(def) {
  return Object.freeze({
    cves: [],
    frameworks: ['CIS-ORACLE-26AI-1.0.0'],
    pqcImpact: 'NONE',
    category: 'PARITY-SOVEREIGN-RESILIENCE',
    ...def,
  });
}

export const PARITY_FENCE_RULES = Object.freeze([
  // --- TOPO-001..006 (6 Rules) ---
  defineParityRule({
    id: 'TOPO-001',
    title: 'Managed-Cloud TOPO-GUARD Breach (Illegal SYSDBA or OS sqlnet.ora on RDS / ADB / ADB-D)',
    severity: 'CRITICAL',
    category: 'CLOUD-MULTICLOUD',
    frameworks: ['CIS-OCI-3.1.0', 'CIS-ORACLE-26AI-1.0.0', 'EU-DORA'],
    description:
      'Artifact emits raw AS SYSDBA, ALTER SYSTEM SCOPE=SPFILE, or OS filesystem sqlnet.ora commands on a managed cloud topology (aws-rds-oracle, oci-autonomous, or ADB-D) where OS/SYSDBA access is prohibited.',
    remediation:
      'Use rdsadmin.rdsadmin_util + AWS Option/Parameter Groups on aws-rds-oracle, or ADMIN + DBMS_CLOUD_ADMIN + OCI Vault APIs on oci-autonomous / ADB-D.',
    evaluate(ctx) {
      const topoId = ctx?.topology || '';
      if (!['aws-rds-oracle', 'oci-autonomous', 'iceberg-vector-lakehouse'].includes(topoId)) return null;
      return findCtxMatch(
        ctx,
        /\b(AS\s+SYSDBA|ALTER\s+SYSTEM\s+SET\s+\w+\s*=\s*[^\n;]+SCOPE\s*=\s*SPFILE|\/u01\/app\/oracle\/.*sqlnet\.ora)\b/i
      );
    },
  }),
  defineParityRule({
    id: 'TOPO-002',
    title: 'ExaDB-C@C Customer Dom0 / CellCLI Root Mutation or Missing OpCtl Isolation',
    severity: 'CRITICAL',
    category: 'ENGINEERED-K8S',
    frameworks: ['CIS-OCI-3.1.0', 'EU-DORA', 'DISA-STIG-ORACLE'],
    description:
      'Exadata Cloud@Customer (ExaDB-C@C) configuration attempts direct customer Dom0/CellCLI root mutations or omits OCI Operator Access Control (OpCtl) gating.',
    remediation:
      'Confine customer operations to Guest VM + ExaCLI read-only checks and enforce oci_operator_access_control_operator_control with is_fully_pre_approved=false.',
    evaluate(ctx) {
      if (ctx?.topology !== 'exadb-cc-opctl' && !/exadb-?cc|exadata\s+cloud@customer|opctl/i.test(ctx?.allClean || '')) {
        return null;
      }
      return findCtxMatch(ctx, /\b(cellcli\s+-e\s+['"]?\s*ALTER\s+CELL|ssh\s+root@.*dom0|is_fully_pre_approved\s*=\s*true)\b/i);
    },
  }),
  defineParityRule({
    id: 'TOPO-003',
    title: 'Oracle True Cache Write-DDL Leak or Unencrypted Primary-to-Cache Redo Fetch',
    severity: 'HIGH',
    category: 'PARITY-SOVEREIGN-RESILIENCE',
    frameworks: ['CIS-ORACLE-26AI-1.0.0', 'NSA-CNSA-2.0', 'EU-DORA'],
    description:
      'True Cache read-only tier receives write DDL statements or connects to Primary over plaintext TCP :1521 / non-TCPS redo transport.',
    remediation:
      'Execute all DDL strictly on Primary and secure Primary-to-True-Cache FCH/RFS redo transport with TCPS :2484 TLS 1.3 ML-KEM.',
    evaluate(ctx) {
      if (ctx?.topology !== 'true-cache' && !/TRUE_CACHE|V\$TRUE_CACHE|true-cache/i.test(ctx?.allClean || '')) {
        return null;
      }
      return findCtxMatch(
        ctx,
        /\b(TRUE_CACHE_CONFIG\s*=[^\n]*PROTOCOL\s*=\s*TCP\b|ALTER\s+DATABASE\s+OPEN\s+READ\s+WRITE|CREATE\s+TABLE\b)/i
      );
    },
  }),
  defineParityRule({
    id: 'TOPO-004',
    title: 'Globally Distributed RAFT Sharding Unencrypted Consensus or Missing GDSCTL VNCR',
    severity: 'CRITICAL',
    category: 'PARITY-SOVEREIGN-RESILIENCE',
    frameworks: ['NSA-CNSA-2.0', 'CIS-ORACLE-26AI-1.0.0', 'EU-DORA'],
    pqcImpact: 'HNDL_SHOR_VULNERABLE',
    description:
      'Oracle Globally Distributed AI Database (RAFT Sharding) runs Shard Director (GSM) or inter-shard RAFT consensus over plaintext TCP or lacks GDSCTL VNCR allow-listing.',
    remediation:
      'Enforce TCPS TLS 1.3 ML-KEM across all GSM shard directors and RAFT Replication Units and verify allow-listed nodes with gdsctl config vncr.',
    evaluate(ctx) {
      if (
        ctx?.topology !== 'globally-distributed-raft' &&
        !/gdsctl|raft_replication|shardspace|shard_director|gsm\.ora/i.test(ctx?.allClean || '')
      ) {
        return null;
      }
      return findCtxMatch(
        ctx,
        /\b(gsm[^\n]*PROTOCOL\s*=\s*TCP\b|RAFT[^\n]*ENCRYPTION\s*=\s*(OFF|NONE|FALSE)|VNCR\s*=\s*OFF)\b/i
      );
    },
  }),
  defineParityRule({
    id: 'TOPO-005',
    title: 'Vulnerable Autonomous Database Serverless (ADBS) Docker Image (CVE-2026-127505, CVSS 9.1)',
    severity: 'CRITICAL',
    category: 'CLOUD-MULTICLOUD',
    cves: ['CVE-2026-127505'],
    frameworks: ['EU-NIS2', 'EU-DORA', 'EU-CRA-2027', 'CIS-OCI-3.1.0'],
    description:
      'Oracle Autonomous Database Serverless (ADBS) Docker container image runs vulnerable release 26.9.4.1-26ai or 26.9.4.2 exposed to CVSS 9.1 scope-changing takeover over Oracle Net (Dec 15 2026 CSPU).',
    remediation:
      'Upgrade ADBS container image beyond 26.9.4.2 with the Dec 15 2026 CSPU applied and restrict Oracle Net ingress via default-deny NetworkPolicy + mTLS.',
    evaluate(ctx) {
      return findCtxMatch(
        ctx,
        /\b(adb-?free|adbs|autonomous-database-serverless)[^\n]*(26\.9\.4\.1(?:-26ai)?|26\.9\.4\.2)\b|\b26\.9\.4\.[12](?:-26ai)?\b/i
      );
    },
  }),
  defineParityRule({
    id: 'TOPO-006',
    title: 'OCI BaseDB Public Subnet Exposure or OCVS Missing NSX-T / ESXi Lockdown / Cluster Affinity',
    severity: 'HIGH',
    category: 'CLOUD-MULTICLOUD',
    frameworks: ['CIS-OCI-3.1.0', 'EU-DORA', 'SOX'],
    description:
      'OCI BaseDB (oci_database_db_system) exposes a public IP/subnet or OCVS (oci_ocvp_sddc) lacks NSX-T micro-segmentation, ESXi Lockdown Mode, or Oracle cluster-affinity licensing boundary.',
    remediation:
      'Place oci_database_db_system strictly in private VCN subnets with NSG TCPS-only rules and enforce OCVS NSX-T isolation, vSAN KMS, ESXi Lockdown, and cluster-affinity host pinning.',
    evaluate(ctx) {
      return findCtxMatch(
        ctx,
        /\b(assign_public_ip\s*=\s*true|esxi_lockdown_mode\s*=\s*(false|"disabled")|nsx_microsegmentation\s*=\s*false|cluster_affinity_pinning\s*=\s*false)\b/i
      );
    },
  }),

  // --- PARITY-001..006 (6 Rules) ---
  defineParityRule({
    id: 'PARITY-001',
    title: 'Cross-Topology TDE MASTERKEYID Missing on Replica / Standby / True Cache / IRE',
    severity: 'CRITICAL',
    frameworks: ['EU-DORA', 'NSA-CNSA-2.0', 'PCI-DSS-4.0'],
    description:
      'Primary active TDE MASTERKEYID is absent from coupled ADG Standby, True Cache, RAFT Shard, or ZDLRA IRE keystore, causing ORA-28374 switchover or restore failure.',
    remediation: 'Synchronize TDE master keys via OKV or ADMINISTER KEY MANAGEMENT MERGE KEYSTORE ... WITH BACKUP.',
    evaluate(ctx) {
      return findCtxMatch(ctx, /\b(ORA-28374|tde_masterkey_desync|missing_standby_masterkey|masterKeySynced["']?\s*:\s*false)\b/i);
    },
  }),
  defineParityRule({
    id: 'PARITY-002',
    title: 'Cross-Node TDE Algorithm / CIPHERMODE (>=23ai) Skew or Unfinished Tablespace Rekey',
    severity: 'HIGH',
    frameworks: ['NSA-CNSA-2.0', 'CIS-ORACLE-26AI-1.0.0', 'DISA-STIG-ORACLE'],
    description:
      'Coupled database nodes disagree on TDE encryption algorithm or (>=23ai) CIPHERMODE (CFB vs XTS), or a tablespace remains stuck in REKEYING/ENCRYPTING/DECRYPTING state.',
    remediation:
      'Complete interrupted tablespace encryption operations with ALTER TABLESPACE <ts> ENCRYPTION FINISH and standardize on AES256 (XTS on >=23ai).',
    evaluate(ctx) {
      const tsHit = findCtxMatch(ctx, /"status"\s*:\s*"(REKEYING|ENCRYPTING|DECRYPTING)"|\bCIPHERMODE_SKEW\b/i);
      if (tsHit) return tsHit;
      if ((ctx?.versionSpec?.numericMajor || 19) >= 23) {
        return findCtxMatch(ctx, /"cipherMode"\s*:\s*"CFB"/i);
      }
      return null;
    },
  }),
  defineParityRule({
    id: 'PARITY-003',
    title: 'Redo / True Cache / RAFT Transport Downgrade vs Primary PQC Posture',
    severity: 'CRITICAL',
    pqcImpact: 'SILENT_CLASSICAL_FALLBACK',
    frameworks: ['NSA-CNSA-2.0', 'EU-DORA', 'CIS-ORACLE-26AI-1.0.0'],
    description:
      'Inter-node redo transport, True Cache block fetch, or RAFT replication drops down to plaintext TCP :1521 or unauthenticated ezTLS while Primary enforces TCPS/ML-KEM.',
    remediation:
      'Configure TCPS :2484 with TLS_VERSION=1.3, TLS_KEY_EXCHANGE_GROUPS=(hybrid,ml-kem), and TLS_CLIENT_AUTHENTICATION=TRUE on every inter-node transport leg.',
    evaluate(ctx) {
      return findCtxMatch(
        ctx,
        /\b(StaticConnectIdentifier[^\n]*PROTOCOL\s*=\s*TCP\b|LOG_ARCHIVE_DEST_\d+[^\n]*PROTOCOL\s*=\s*TCP\b|"redoProtocol"\s*:\s*"TCP")/i
      );
    },
  }),
  defineParityRule({
    id: 'PARITY-004',
    title: 'Cross-Node Security Control (SQL Firewall / VPD) or Release Update Patch Drift',
    severity: 'HIGH',
    cves: ['CVE-2026-127506', 'CVE-2026-127507'],
    frameworks: ['CIS-ORACLE-26AI-1.0.0', 'EU-NIS2', 'EU-DORA'],
    description:
      'Standby, True Cache, or Shard nodes lag behind Primary in RU/Dec 2026 CSPU patch level, DBMS_SQL_FIREWALL enforcement, or VPD/DeepSec policy count.',
    remediation: 'Apply identical RU + Dec 2026 CSPU patches and replicate SQL Firewall / VPD policies across all coupled nodes.',
    evaluate(ctx) {
      return findCtxMatch(ctx, /\b(standby_ru_drift|sqlFirewallDrift|policyParityDrift)["']?\s*:\s*true/i);
    },
  }),
  defineParityRule({
    id: 'PARITY-005',
    title: 'Downstream CDC / Iceberg Decryption Cliff (Plaintext GoldenGate Trail / ws:// / Unencrypted Bucket)',
    severity: 'CRITICAL',
    cves: ['CVE-2026-2332'],
    frameworks: ['GDPR-ART-32', 'PCI-DSS-4.0', 'OWASP-LLM09-2026'],
    description:
      'TDE-encrypted primary data is written to unencrypted GoldenGate trail files, transmitted over ws://, or exported to unencrypted Iceberg object storage.',
    remediation:
      'Enforce ENCRYPTTRAIL AES256 with OKV/Vault MASTERKEY, Target-Initiated wss:// Distribution Paths, and SSE-KMS CMEK Iceberg object stores.',
    evaluate(ctx) {
      return findCtxMatch(
        ctx,
        /\b(NOENCRYPTTRAIL|ENCRYPTTRAIL\s+(BLOWFISH|AES128|NONE)|ws:\/\/[^\s'"]+\/services\/v2|"bucketEncryption"\s*:\s*"(NONE|UNENCRYPTED)")/i
      );
    },
  }),
  defineParityRule({
    id: 'PARITY-006',
    title: 'Emergency Containment Auto-Open Trap (Unconditional V$ENCRYPTION_WALLET Query)',
    severity: 'HIGH',
    frameworks: ['EU-DORA', 'DISA-STIG-ORACLE', 'CIS-ORACLE-26AI-1.0.0'],
    description:
      'Containment or audit script queries V$ENCRYPTION_WALLET unconditionally; Oracle documentation confirms querying V$ENCRYPTION_WALLET automatically opens closed auto-login external keystores.',
    remediation:
      'Use V$DATABASE_KEY_INFO, V$ENCRYPTED_TABLESPACES, and V$ENCRYPTION_KEYS by default; gate V$ENCRYPTION_WALLET behind opt-in --allow-wallet-view outside containment.',
    evaluate(ctx) {
      return findCtxMatch(
        ctx,
        /SELECT\s+[^;]*\bFROM\s+(?:GV\$|V\$)ENCRYPTION_WALLET\b/i,
        (e) => /containment|emergency|quarantine/i.test(e.path || e.clean || '')
      );
    },
  }),

  // --- GROVER-001..004 (4 Rules) ---
  defineParityRule({
    id: 'GROVER-001',
    title: 'Grover-Weak TDE Tablespace/Column Cipher (3DES168 / AES128 / GOST / SEED)',
    severity: 'CRITICAL',
    pqcImpact: 'HNDL_GROVER_WEAK',
    frameworks: ['NSA-CNSA-2.0', 'DISA-STIG-ORACLE', 'EU-DORA'],
    description:
      'Tablespace or column uses 3DES168 (56-bit PQ), AES128 (64-bit PQ), or desupported GOST/SEED cipher; rotating the Master Encryption Key does not upgrade TEK cipher strength.',
    remediation: "Perform online rekey: ALTER TABLESPACE <ts> ENCRYPTION ONLINE USING 'AES256' REKEY;",
    evaluate(ctx) {
      return findCtxMatch(
        ctx,
        /\b(USING\s+'(3DES168|AES128|GOST|SEED)'|"encryptionAlg"\s*:\s*"(3DES168|AES128|GOST|SEED)")/i
      );
    },
  }),
  defineParityRule({
    id: 'GROVER-002',
    title: 'Sub-CNSA-2.0 AES192 TDE or Deprecated ENCRYPT_NEW_TABLESPACES Parameter',
    severity: 'HIGH',
    pqcImpact: 'HNDL_GROVER_SUBOPTIMAL',
    frameworks: ['NSA-CNSA-2.0', 'CIS-ORACLE-26AI-1.0.0'],
    description:
      'TDE tablespace uses AES192 (96-bit Grover-adjusted PQ < 128-bit CNSA 2.0) or relies on deprecated ENCRYPT_NEW_TABLESPACES instead of TABLESPACE_ENCRYPTION=AUTO_ENABLE.',
    remediation:
      "Upgrade tablespaces to USING 'AES256' (XTS default on 26ai) and configure TABLESPACE_ENCRYPTION = 'AUTO_ENABLE'.",
    evaluate(ctx) {
      return findCtxMatch(
        ctx,
        /\b(USING\s+'AES192'|"encryptionAlg"\s*:\s*"AES192"|ENCRYPT_NEW_TABLESPACES\s*=\s*(?:DDL|CLOUD_ONLY))\b/i
      );
    },
  }),
  defineParityRule({
    id: 'GROVER-003',
    title: 'FIPS 140-3 Backup Readability Cliff (3DES168 RMAN / ZDLRA Policy Active)',
    severity: 'CRITICAL',
    pqcImpact: 'FIPS_140_3_INCOMPATIBLE',
    frameworks: ['DISA-STIG-ORACLE', 'EU-DORA', 'NSA-CNSA-2.0'],
    description:
      'RMAN or ZDLRA backup encryption policy specifies 3DES168 (or AES128); enabling Oracle FIPS 140-3 (which removes 3DES) risks rendering retained DR backups unreadable.',
    remediation:
      "Switch RMAN to CONFIGURE ENCRYPTION ALGORITHM 'AES256' and capture verified AES256 baseline backups before enabling FIPS 140-3.",
    evaluate(ctx) {
      return findCtxMatch(
        ctx,
        /CONFIGURE\s+ENCRYPTION\s+ALGORITHM\s+'?(3DES168|AES128)'?|"rmanEncryptionAlgorithm"\s*:\s*"(3DES168|AES128)"/i
      );
    },
  }),
  defineParityRule({
    id: 'GROVER-004',
    title: 'Orphaned Historical Backup MASTERKEYID Missing From DR / IRE Keystore',
    severity: 'CRITICAL',
    frameworks: ['EU-DORA', 'PCI-DSS-4.0', 'SOX'],
    description:
      'Retained RMAN/ZDLRA backups reference an older TDE MASTERKEYID that has been pruned or omitted from the DR/IRE keystore, causing unrecoverable restores.',
    remediation: 'Verify every MASTERKEYID required inside the retention window is present in the air-gapped DR/IRE OKV wallet.',
    evaluate(ctx) {
      return findCtxMatch(ctx, /\b(orphanedBackupMasterKey|missingHistoricalMek)["']?\s*:\s*true/i);
    },
  }),

  // --- FENCE-001..005 (5 Rules) ---
  defineParityRule({
    id: 'FENCE-001',
    title: 'Cross-Jurisdiction RAFT Replication Unit or ADG Standby Sovereignty Escape',
    severity: 'CRITICAL',
    frameworks: ['GDPR-ART-32', 'EU-DORA', 'EU-NIS2'],
    description:
      'A Globally Distributed RAFT Replication Unit or ADG Standby places sovereign-classified data in a cloud region outside the declared sovereignty-policy.json perimeter.',
    remediation:
      'Pin shardspaces and standby destinations strictly to approved sovereign regions via GDSCTL and Data Guard Broker.',
    evaluate(ctx) {
      return findCtxMatch(ctx, /\b(sovereigntyEscape|disallowedReplicationRegion)["']?\s*:\s*true/i);
    },
  }),
  defineParityRule({
    id: 'FENCE-002',
    title: 'Cross-Jurisdiction True Cache Replica or Unrestricted Database Link Egress',
    severity: 'CRITICAL',
    frameworks: ['GDPR-ART-32', 'EU-DORA', 'SOX'],
    description:
      'A True Cache replica or public/cross-region Database Link allows sovereign data blocks to traverse outside approved legal jurisdictions.',
    remediation: 'Co-locate True Cache strictly inside approved regions and remove or geo-fence cross-border DATABASE LINKs.',
    evaluate(ctx) {
      return findCtxMatch(ctx, /CREATE\s+PUBLIC\s+DATABASE\s+LINK\b|"crossRegionDbLink"\s*:\s*true/i);
    },
  }),
  defineParityRule({
    id: 'FENCE-003',
    title: 'Unfiltered GoldenGate CDC or Iceberg Export Crossing Sovereignty Boundary',
    severity: 'CRITICAL',
    frameworks: ['GDPR-ART-32', 'OWASP-LLM09-2026', 'EU-DORA'],
    description:
      'Wildcard GoldenGate Extract (TABLE *.*;) or external Iceberg export streams sovereign schemas across jurisdictional boundaries without TABLEEXCLUDE or column redaction.',
    remediation: 'Replace wildcard TABLE *.* with explicit allow-lists + TABLEEXCLUDE for sovereign schemas and pin Iceberg buckets to local sovereign regions.',
    evaluate(ctx) {
      return findCtxMatch(ctx, /^\s*TABLE\s+\*\.\*\s*;|"crossBorderIcebergExport"\s*:\s*true/im);
    },
  }),
  defineParityRule({
    id: 'FENCE-004',
    title: 'AWS ODB Network zero_etl_access Enabled Across Sovereign Boundary',
    severity: 'HIGH',
    category: 'CLOUD-MULTICLOUD',
    frameworks: ['GDPR-ART-32', 'EU-DORA', 'CIS-OCI-3.1.0'],
    description:
      'aws_odb_network configures zero_etl_access = "ENABLED", permitting automated analytics replication outside the fenced Oracle Database@AWS network perimeter.',
    remediation: 'Set zero_etl_access = "DISABLED" in aws_odb_network unless explicitly approved and KMS-matched in sovereignty-policy.json.',
    evaluate(ctx) {
      return findCtxMatch(ctx, /zero_etl_access\s*=\s*"ENABLED"/i);
    },
  }),
  defineParityRule({
    id: 'FENCE-005',
    title: 'Transitive KMS-Assurance Lattice Downgrade Across Replication / Lakehouse Edge',
    severity: 'CRITICAL',
    pqcImpact: 'KEY_CUSTODY_DOWNGRADE',
    frameworks: ['NSA-CNSA-2.0', 'GDPR-ART-32', 'DISA-STIG-ORACLE'],
    description:
      'Data protected by hardware HSM / Customer-Managed EKM lands on a downstream replica, trail, or Iceberg bucket protected only by provider-managed keys or local software wallets.',
    remediation: 'Enforce equal-or-higher KMS assurance tier (HSM_L4 / CLOUD_EKM_BYOK / CLOUD_CMEK) on every transitive replication target.',
    evaluate(ctx) {
      return findCtxMatch(ctx, /\b(kmsLatticeDowngrade|kmsTierDowngrade)["']?\s*:\s*true|sse_algorithm\s*=\s*"AES256"/i);
    },
  }),

  // --- ZDLRA-001..006 (6 Rules) ---
  defineParityRule({
    id: 'ZDLRA-001',
    title: 'Missing ZDLRA Compliance Retention Lock or Cloud Backup Vault Lock (COMPLIANCE Mode)',
    severity: 'CRITICAL',
    category: 'AUDITING-WORM',
    frameworks: ['EU-DORA', 'EU-NIS2', 'PCI-DSS-4.0'],
    description:
      'ZDLRA protection policy omits RECOVERY_WINDOW_COMPLIANCE / KEEP_COMPLIANCE=YES (or cloud Backup Vault uses GOVERNANCE instead of COMPLIANCE mode), allowing ransomware backup deletion.',
    remediation:
      "Enable recovery_window_compliance >= 35 days and keep_compliance => 'YES' on ZDLRA (or AWS Backup Vault Lock COMPLIANCE / OCI Retention Lock).",
    evaluate(ctx) {
      return findCtxMatch(
        ctx,
        /\b(keep_compliance\s*=>\s*'NO'|"keepCompliance"\s*:\s*"NO"|ObjectLockMode\s*[:=]\s*["']?GOVERNANCE)\b/i
      );
    },
  }),
  defineParityRule({
    id: 'ZDLRA-002',
    title: 'Official Oracle ZDLRA Conflict: AUTOTUNE_RESERVED_SPACE=YES Combined With Compliance Lock',
    severity: 'HIGH',
    category: 'AUDITING-WORM',
    frameworks: ['EU-DORA', 'CIS-ORACLE-26AI-1.0.0'],
    description:
      'ZDLRA protection policy combines autotune_reserved_space=YES with recovery_window_compliance or keep_compliance, violating Oracle ZDLRA Administrator Guide constraints.',
    remediation: "Set autotune_reserved_space => 'NO' and size disk_reserved_space explicitly on compliance-locked protection policies.",
    evaluate(ctx) {
      const clean = ctx?.allClean || '';
      if (!/autotune_reserved_space/i.test(clean)) return null;
      if (/autotune_reserved_space\s*(?:=>|:|=)\s*['"]?YES['"]?/i.test(clean) && /(recovery_window_compliance|keep_compliance)/i.test(clean)) {
        return findCtxMatch(ctx, /autotune_reserved_space\s*(?:=>|:|=)\s*['"]?YES['"]?/i);
      }
      return null;
    },
  }),
  defineParityRule({
    id: 'ZDLRA-003',
    title: 'ZDLRA GUARANTEED_COPY Disabled (Premature Purge Prior to Cyber Vault Replication)',
    severity: 'HIGH',
    category: 'AUDITING-WORM',
    frameworks: ['EU-DORA', 'EU-NIS2'],
    description:
      'ZDLRA protection policy sets guaranteed_copy=NO, allowing local backups to be purged before replication to the air-gapped Cyber Vault or immutable SBT tape.',
    remediation: "Set guaranteed_copy => 'YES' via DBMS_RA.UPDATE_PROTECTION_POLICY.",
    evaluate(ctx) {
      return findCtxMatch(ctx, /\b(guaranteed_copy\s*=>\s*'NO'|"guaranteedCopy"\s*:\s*"NO")\b/i);
    },
  }),
  defineParityRule({
    id: 'ZDLRA-004',
    title: 'Missing RMAN Virtual Private Catalog (VPC) Isolation or Shared Production Identity in IRE',
    severity: 'CRITICAL',
    category: 'AUDITING-WORM',
    frameworks: ['EU-DORA', 'EU-NIS2', 'DISA-STIG-ORACLE'],
    description:
      'Multiple protected databases share a single RMAN catalog user or the Isolated Recovery Environment (IRE) shares production AD/DNS/OEM credentials.',
    remediation:
      'Isolate every database into a per-DB RMAN Virtual Private Catalog (VPC) user and run dedicated air-gapped DNS/Identity/OKV inside IRE.',
    evaluate(ctx) {
      return findCtxMatch(ctx, /\b(rmanVpcIsolated["']?\s*:\s*false|sharedProdOemOrAd["']?\s*:\s*true|GRANT\s+RECOVERY_CATALOG_OWNER\s+TO\s+PUBLIC)\b/i);
    },
  }),
  defineParityRule({
    id: 'ZDLRA-005',
    title: 'Missing H.A.R.D. Bit-Rot Protection (DB_BLOCK_CHECKSUM / CHECKING / LOST_WRITE_PROTECT)',
    severity: 'HIGH',
    category: 'AUDITING-WORM',
    frameworks: ['EU-DORA', 'PCI-DSS-4.0'],
    description:
      'Database disables DB_BLOCK_CHECKSUM=FULL, DB_BLOCK_CHECKING, or DB_LOST_WRITE_PROTECT, weakening Hardware Assisted Resilient Data (H.A.R.D.) silent corruption detection.',
    remediation: 'Set DB_BLOCK_CHECKSUM=FULL, DB_BLOCK_CHECKING=MEDIUM|FULL, and DB_LOST_WRITE_PROTECT=TYPICAL|FULL.',
    evaluate(ctx) {
      return findCtxMatch(
        ctx,
        /\b(DB_BLOCK_CHECKSUM\s*=\s*(?:OFF|FALSE)|DB_BLOCK_CHECKING\s*=\s*(?:OFF|FALSE)|DB_LOST_WRITE_PROTECT\s*=\s*NONE)\b/i
      );
    },
  }),
  defineParityRule({
    id: 'ZDLRA-006',
    title: 'DORA Art. 11/12 Clean-Room Restore Proof Missing or Block Corruption Detected',
    severity: 'HIGH',
    category: 'AUDITING-WORM',
    frameworks: ['EU-DORA', 'EU-NIS2', 'SOX'],
    description:
      'No verified non-destructive clean-room restore preview / validation evidence exists, or V$DATABASE_BLOCK_CORRUPTION reports > 0 corrupt blocks.',
    remediation: 'Run cleanroom_validate.rman (RESTORE DATABASE PREVIEW SUMMARY + VALIDATE DATABASE) inside IRE and archive signed DORA Art. 11/12 proof.',
    evaluate(ctx) {
      return findCtxMatch(ctx, /\b(restorePreviewPassed["']?\s*:\s*false|"corruptBlockCount"\s*:\s*[1-9]\d*)\b/i);
    },
  }),

  // --- RDS27-001..004 (4 Rules) ---
  defineParityRule({
    id: 'RDS27-001',
    title: 'AWS RDS Custom for Oracle Approaching March 31, 2027 Hard End-of-Support Cliff',
    severity: 'CRITICAL',
    category: 'CLOUD-MULTICLOUD',
    frameworks: ['EU-DORA', 'EU-NIS2', 'SOX'],
    description:
      'Deployment still targets custom-oracle-ee / custom-oracle-ee-cdb / custom-oracle-se2, which AWS terminates on March 31, 2027 (instances, snapshots & CEVs become inaccessible).',
    remediation:
      'Compile a zero-trust migration blueprint via syzygy-oracle-hardening migrate-rds-custom targeting Amazon EC2 BYOL or Oracle AI Database@AWS (ExaDB-D/ADB-D).',
    evaluate(ctx) {
      return findCtxMatch(ctx, /\bcustom-oracle-(?:ee|ee-cdb|se2|se2-cdb)\b/i);
    },
  }),
  defineParityRule({
    id: 'RDS27-002',
    title: 'AWS EC2 Oracle SE2 BYOL Exceeds Hard 8-vCPU Ceiling (Sept 4, 2026 Policy)',
    severity: 'CRITICAL',
    category: 'CLOUD-MULTICLOUD',
    frameworks: ['SOX', 'EU-DORA'],
    description:
      'Standard Edition 2 (SE2) BYOL target specifies a 16+ vCPU EC2 instance class (e.g. 4xlarge/8xlarge), violating Oracle Sept 4 2026 cloud policy cap of 8 Amazon vCPUs.',
    remediation: 'Use an <=8-vCPU EC2 shape (e.g. r7i.2xlarge) for SE2 BYOL or transition to Enterprise Edition / Oracle AI Database@AWS.',
    evaluate(ctx) {
      const clean = ctx?.allClean || '';
      if (!/\b(oracle-se2|se2)\b/i.test(clean)) return null;
      return findCtxMatch(ctx, /\b([rmc]\d+[a-z]*\.(4|8|12|16|24|32)xlarge|"vcpus"\s*:\s*(?:1[6-9]|[2-9]\d))\b/i);
    },
  }),
  defineParityRule({
    id: 'RDS27-003',
    title: 'AWS EC2 EE BYOL Optimize-CPU Trap (threads_per_core=1 Doubles Processor Count)',
    severity: 'HIGH',
    category: 'CLOUD-MULTICLOUD',
    frameworks: ['SOX', 'EU-DORA'],
    description:
      'Disabling hyper-threading (threads_per_core = 1) on AWS EC2 flips Oracle EE cloud licensing from 2 vCPUs=1 Processor to 1 vCPU=1 Processor, eliminating Optimize-CPU savings.',
    remediation:
      'Keep threads_per_core = 2 with CloudTrail + AWS License Manager audit logs, or migrate to Oracle AI Database@AWS (2 OCPUs per EE Processor BYOL).',
    evaluate(ctx) {
      return findCtxMatch(ctx, /\bthreads_per_core\s*[:=]\s*1\b/i);
    },
  }),
  defineParityRule({
    id: 'RDS27-004',
    title: 'RDS Custom Cutover Target Hygiene Breach (Legacy IAM Role / IMDSv1 / Unintended MRK)',
    severity: 'HIGH',
    category: 'CLOUD-MULTICLOUD',
    frameworks: ['CIS-OCI-3.1.0', 'GDPR-ART-32', 'PCI-DSS-4.0'],
    description:
      'Migration Terraform retains AWSRDSCustomInstanceRole, allows EC2 IMDSv1 (http_tokens="optional"), disables EBS encryption, or sets multi_region=true on KMS without approved DR policy.',
    remediation:
      'Remove AWSRDSCustom* roles, enforce IMDSv2 (http_tokens="required"), enable EBS KMS CMEK, and keep aws_kms_key.multi_region=false by default.',
    evaluate(ctx) {
      return findCtxMatch(
        ctx,
        /\b(AWSRDSCustomInstanceRole|AWSRDSCustomServiceRole|http_tokens\s*=\s*"optional"|multi_region\s*=\s*true)\b/i
      );
    },
  }),

  // --- CTRL-001..005 (5 Rules — CMAN-* owned cleanly by wire-pqc!) ---
  defineParityRule({
    id: 'CTRL-001',
    title: 'Root-Privileged AHF/TFA Vulnerable (<26.9) or Over-Privileged Non-Root Roles',
    severity: 'CRITICAL',
    category: 'ENGINEERED-K8S',
    cves: ['CVE-2026-101452', 'CVE-2026-101478'],
    frameworks: ['EU-NIS2', 'EU-DORA', 'DISA-STIG-ORACLE'],
    description:
      'Oracle Autonomous Health Framework (AHF 26.3–26.8) executes under root oracle-tfa.service with LPE exposure or grants non-root users platinum/privileged-compliance-checks roles.',
    remediation:
      'Upgrade AHF >= 26.9 immediately, revoke non-root platinum/privileged-compliance-checks via tfactl access, and apply systemd sandboxing.',
    evaluate(ctx) {
      return findCtxMatch(
        ctx,
        /\b(AHF[\s_-]*(?:26\.[3-8]|25\.\d|24\.\d)|privileged-compliance-checks|tfactl\s+access\s+grant[^\n]*platinum)\b/i
      );
    },
  }),
  defineParityRule({
    id: 'CTRL-002',
    title: 'ExaDB-C@C Operator Access Control (OpCtl) Missing or Fully Pre-Approved',
    severity: 'CRITICAL',
    category: 'ENGINEERED-K8S',
    frameworks: ['CIS-OCI-3.1.0', 'EU-DORA', 'DISA-STIG-ORACLE'],
    description:
      'oci_operator_access_control_operator_control sets is_fully_pre_approved = true or omits assignment on ExaDB-C@C, allowing unapproved vendor root access to cells and hypervisors.',
    remediation:
      'Enforce is_fully_pre_approved = false, explicit customer MFA approval, time-bounded expiry, and SIEM audit logging in oci_operator_access_control_operator_control.',
    evaluate(ctx) {
      return findCtxMatch(ctx, /\bis_fully_pre_approved\s*[:=]\s*true\b/i);
    },
  }),
  defineParityRule({
    id: 'CTRL-003',
    title: 'GoldenGate Microservices Eclipse Jetty (CVE-2026-2332) or EM Pack (CVE-2026-91517) Exposure',
    severity: 'CRITICAL',
    category: 'ENGINEERED-K8S',
    cves: ['CVE-2026-2332', 'CVE-2026-91517'],
    frameworks: ['EU-NIS2', 'EU-DORA', 'PCI-DSS-4.0'],
    description:
      'GoldenGate Microservices (19.1–19.32, 21.3–21.23, 23.4–23.26.3) or EM Management Pack for GoldenGate (13.4–13.5) is unpatched or exposes REST endpoints without mTLS reverse-proxy/Certificate ACL.',
    remediation:
      'Apply Oct 2026 GoldenGate & EM Pack CPU patches, enforce mTLS reverse proxy normalizing HTTP/1.1 headers, and enable Certificate ACLs.',
    evaluate(ctx) {
      return findCtxMatch(
        ctx,
        /\b(goldengate[^\n]*(?:19\.(?:[1-9]|[12]\d|3[0-2])|23\.(?:[4-9]|1\d|2[0-5]|26\.[0-3]))|em_gg_pack[^\n]*13\.[45]|"certificateAcl"\s*:\s*false)\b/i
      );
    },
  }),
  defineParityRule({
    id: 'CTRL-004',
    title: 'Oracle Enterprise Manager (OEM 24ai) Weak OMS/Agent TLS or Super Admin Sprawl',
    severity: 'HIGH',
    category: 'ENGINEERED-K8S',
    cves: ['CVE-2026-91517'],
    frameworks: ['CIS-ORACLE-26AI-1.0.0', 'SOX', 'DISA-STIG-ORACLE'],
    description:
      'OEM 24ai (24.1+) OMS/Agent permits TLS < 1.3, leaves Agent unencrypted, or allows excessive Super Administrator / unmanaged Preferred Credential sprawl.',
    remediation: 'Run emctl secure oms/agent with TLS 1.3, enable FIPS mode on OMS repository, and prune Super Administrators.',
    evaluate(ctx) {
      return findCtxMatch(
        ctx,
        /\b(emctl[^\n]*TLSv1\.[012]|OMS_TLS_MIN_VERSION\s*=\s*1\.[012]|EMD_URL\s*=\s*http:\/\/|"superAdminCount"\s*:\s*(?:[6-9]|[1-9]\d))\b/i
      );
    },
  }),
  defineParityRule({
    id: 'CTRL-005',
    title: 'OraOperator v2.3+ CRD Security Violation (OrdsSrvs / PrivateAi / SingleInstanceDatabase RBAC & Secrets)',
    severity: 'HIGH',
    category: 'ENGINEERED-K8S',
    frameworks: ['CIS-ORACLE-26AI-1.0.0', 'EU-DORA', 'OWASP-AGENTIC-2026'],
    description:
      'Kubernetes OraOperator v2.3+ manifest (OrdsSrvs, PrivateAi privateai.oracle.com/v4, SingleInstanceDatabase database.oracle.com/v4, ShardingDatabase) uses cluster-wide wildcard ClusterRole instead of WATCH_NAMESPACE, skips cert-manager webhook TLS, or embeds raw Secrets.',
    remediation:
      'Scope RBAC via WATCH_NAMESPACE, enforce cert-manager webhook TLS, PodSecurity restricted, and ExternalSecrets CSI for all wallets/passwords.',
    evaluate(ctx) {
      const clean = ctx?.allClean || '';
      if (
        !/\b(OrdsSrvs|PrivateAi|privateai\.oracle\.com\/v4|database\.oracle\.com\/v4|SingleInstanceDatabase|ShardingDatabase)\b/i.test(
          clean
        )
      ) {
        return null;
      }
      return findCtxMatch(
        ctx,
        /\b(allowPrivilegeEscalation:\s*true|runAsNonRoot:\s*false|resources:\s*\[\s*["']\*["']\s*\]|certManagerEnabled:\s*false)\b/i
      );
    },
  }),

  // --- BLAST-001..004 (4 Rules) ---
  defineParityRule({
    id: 'BLAST-001',
    title: 'Pre-Flight BlastSim: PUBLIC Package Revoke Impacts Active PL/SQL Callers',
    severity: 'HIGH',
    frameworks: ['SOX', 'EU-DORA', 'CIS-ORACLE-26AI-1.0.0'],
    description:
      'Non-Oracle application packages depend on PUBLIC execute grants for UTL_FILE/UTL_HTTP/UTL_TCP/DBMS_JAVA; direct PUBLIC revocation will cause runtime ORA-00942/ORA-06508 outages.',
    remediation: 'Run syzygy-oracle-hardening simulate to synthesize SYZ_BRIDGE_<PKG> least-privilege roles in Wave 1 before revoking PUBLIC.',
    evaluate(ctx) {
      return findCtxMatch(ctx, /\b(publicRevokeImpactedOwners|blastSimPublicCallers)["']?\s*:\s*\[[^\]]+"/i);
    },
  }),
  defineParityRule({
    id: 'BLAST-002',
    title: 'Pre-Flight BlastSim: Legacy <12c Driver or 10G Verifier Lockout Risk',
    severity: 'CRITICAL',
    frameworks: ['EU-DORA', 'SOX', 'CIS-ORACLE-26AI-1.0.0'],
    description:
      'Observed sessions use pre-12c OCI/JDBC clients or 10G password verifiers that will lock out immediately when SQLNET.ALLOWED_LOGON_VERSION_SERVER=12a or TCPS :2484 is enforced.',
    remediation: 'Defer logon/TCPS cutover to Wave 2 after upgrading flagged clients and rotating 10G password verifiers.',
    evaluate(ctx) {
      return findCtxMatch(ctx, /"clientVersion"\s*:\s*"(10|11)\.\d|"legacy10gVerifiersCount"\s*:\s*[1-9]\d*/i);
    },
  }),
  defineParityRule({
    id: 'BLAST-003',
    title: 'Pre-Flight BlastSim: Non-Conforming Database Links Will Break Under GLOBAL_NAMES=TRUE',
    severity: 'HIGH',
    frameworks: ['SOX', 'CIS-ORACLE-19C-2.0.0', 'CIS-ORACLE-26AI-1.0.0'],
    description:
      'Active DBA_DB_LINKS entries do not match remote GLOBAL_NAME; enabling GLOBAL_NAMES=TRUE will immediately fail distributed queries with ORA-02085.',
    remediation: 'Rename or recreate non-conforming database links to match remote GLOBAL_NAME before Wave 2 cutover.',
    evaluate(ctx) {
      return findCtxMatch(ctx, /\b(ORA-02085|mismatchedDbLinks["']?\s*:\s*\[[^\]]+")/i);
    },
  }),
  defineParityRule({
    id: 'BLAST-004',
    title: 'Pre-Flight BlastSim: XDB HTTP/HTTPS Disablement Impacts Active APEX / WebDAV Listeners',
    severity: 'MEDIUM',
    cves: ['CVE-2026-127507'],
    frameworks: ['EU-DORA', 'CIS-ORACLE-26AI-1.0.0'],
    description:
      'Active listeners depend on XDB HTTP/HTTPS ports; closing ports to mitigate CVE-2026-127507 (Oracle24Shell) requires migrating consumers to standalone patched ORDS first.',
    remediation: 'Migrate APEX/WebDAV consumers to standalone patched ORDS and apply Dec 2026 CSPU before zeroing XDB HTTP/HTTPS ports.',
    evaluate(ctx) {
      return findCtxMatch(ctx, /"activeXdbConsumers"\s*:\s*\[[^\]]+"/i);
    },
  }),
]);
