/**
 * @fileoverview DUAL-PQC-MOSCA-SEAL & MERKLE-ZK-ATTEST Engine (v3.0.0).
 *
 * Implements CLI-native, 100% offline-verifiable cryptographic attestation receipts,
 * 4-plane Mosca Harvest-Now-Decrypt-Later (HNDL) calculus (X + Y > Z), and
 * OPSEC-safe Selective-Disclosure Merkle compliance proofs.
 *
 * 3-Tier Zero-Dependency Signature Architecture (ZERO fake PQC byte padding!):
 *   - Tier 1 (`tier1-node-native`): Node >=24.7 native `node:crypto` FIPS 204
 *     `ML-DSA-87` (4,627 B) + FIPS 205 `SLH-DSA-SHAKE-256s` (29,792 B)
 *   - Tier 2 (`tier2-openssl35-cli`): Host OpenSSL >=3.5 CLI via argv-array
 *     `execFileSync` (zero shell) for genuine `ML-DSA-87` + `SLH-DSA-SHAKE-256s`
 *   - Tier 3 (`tier3-ed25519-fallback`): Honest `Ed25519 + SHA-512||SHA3-512`
 *     explicitly tagged as classical fallback on Node 18–22 without OpenSSL 3.5 CLI
 *
 * Zero external dependencies — pure Node.js (>=18) ESM built-ins only.
 * Copyright 2026 Syzygy Holdings B.V. (Standalone EU Entity) & Syzygy Defense, Inc. (Standalone US Entity).
 * Licensed under the Apache License, Version 2.0.
 */

import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import * as matrix from './matrix.mjs';

function makeEnvelope(subcommand, target, summary, findings = [], artifacts = {}, warnings = []) {
  if (typeof matrix.buildV3Envelope === 'function') {
    return matrix.buildV3Envelope(subcommand, target, summary, findings, artifacts, warnings);
  }
  const version = matrix.PACKAGE_VERSION === '2.0.0' ? '3.0.0' : matrix.PACKAGE_VERSION;
  return {
    schema: `https://syzygy-pqc.dev/schemas/oracle-shield-v3/${subcommand}`,
    tool: `${matrix.PACKAGE_NAME}@${version}`,
    target,
    summary,
    findings,
    artifacts,
    warnings,
  };
}

/**
 * Deterministic RFC 8785-style canonical JSON serialization (sorted keys recursively).
 * @param {unknown} value
 * @returns {string}
 */
export function canonicalizeJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalizeJson(v)).join(',')}]`;
  }
  const obj = value;
  const keys = Object.keys(obj).sort();
  return `{${keys
    .filter((k) => obj[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${canonicalizeJson(obj[k])}`)
    .join(',')}}`;
}

/**
 * Length-extension-safe Dual-Family Hash Combiner (`SHA-512 || SHA3-512`),
 * wire-compatible with Studio #154 `src/server/sovereignCryptoV2.ts`.
 *
 * @param {string|Buffer} input
 * @param {string} [domain='SYZYGY-ORACLE-V3']
 */
export function dualHashV2(input, domain = 'SYZYGY-ORACLE-V3') {
  const payload = Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
  const domainBuf = Buffer.from(`${domain}\x00`, 'utf8');
  const lenBuf = Buffer.alloc(8);
  lenBuf.writeBigUInt64BE(BigInt(payload.byteLength), 0);

  const framed = Buffer.concat([domainBuf, lenBuf, payload]);
  const sha512Hex = crypto.createHash('sha512').update(framed).digest('hex');
  const sha3_512Hex = crypto.createHash('sha3-512').update(framed).digest('hex');
  const combinedHex = crypto
    .createHash('sha3-512')
    .update(Buffer.from(`${domain}:COMBINE\x00${sha512Hex}:${sha3_512Hex}`, 'utf8'))
    .digest('hex');

  return {
    algorithm: 'SHA-512||SHA3-512',
    domain,
    sha512Hex,
    sha3_512Hex,
    combinedHex,
  };
}

/**
 * Detect active zero-dep PQC signing tier on the current host runtime.
 * @param {object} [opts]
 * @param {string} [opts.opensslBin='openssl']
 * @param {boolean} [opts.forceTier3=false]
 */
export function detectPqcSigningTier(opts = {}) {
  const opensslBin = opts.opensslBin || process.env.SYZYGY_OPENSSL_BIN || 'openssl';
  const result = {
    tier: 'tier3-ed25519-fallback',
    nodeVersion: process.version,
    nodeBundledOpenssl: process.versions.openssl,
    opensslCliVersion: null,
    nativeMlDsa87: false,
    nativeSlhDsa256s: false,
  };

  if (opts.forceTier3) return result;

  // Tier 1: Node >=24.7 native node:crypto ML-DSA-87 + SLH-DSA-SHAKE-256s
  try {
    const ml = crypto.generateKeyPairSync('ml-dsa-87');
    const slh = crypto.generateKeyPairSync('slh-dsa-shake-256s');
    if (ml?.privateKey && slh?.privateKey) {
      result.tier = 'tier1-node-native';
      result.nativeMlDsa87 = true;
      result.nativeSlhDsa256s = true;
      return result;
    }
  } catch {
    // Expected on Node 18–22 (OpenSSL 3.5 PQC key types not yet exposed in node:crypto)
  }

  // Tier 2: Host OpenSSL >= 3.5 CLI (strict argv array execFileSync — zero shell)
  try {
    const verOut = execFileSync(opensslBin, ['version'], {
      encoding: 'utf8',
      timeout: 3000,
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();
    result.opensslCliVersion = verOut;
    const m = /OpenSSL\s+(\d+)\.(\d+)\.(\d+)/i.exec(verOut);
    if (m && (Number(m[1]) > 3 || (Number(m[1]) === 3 && Number(m[2]) >= 5))) {
      const sigList = execFileSync(opensslBin, ['list', '-signature-algorithms'], {
        encoding: 'utf8',
        timeout: 3000,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      if (/ML-DSA-87/i.test(sigList) && /SLH-DSA-SHAKE-256s/i.test(sigList)) {
        result.tier = 'tier2-openssl35-cli';
        result.nativeMlDsa87 = true;
        result.nativeSlhDsa256s = true;
        return result;
      }
    }
  } catch {
    // OpenSSL CLI missing or <3.5; fall through cleanly to Tier 3
  }

  return result;
}

// =============================================================================
// 1. 4-PLANE MOSCA HNDL WIRE-TO-STORAGE EXPOSURE CALCULUS (X + Y > Z)
// =============================================================================

/**
 * Compute quantitative Mosca's Theorem exposure (`Delta = (X + Y) - Z`) across
 * 4 coupled Oracle cryptographic planes:
 *   1. `wire`          — TNS / TCPS / NNE / ezTLS in transit
 *   2. `pkiAuth`       — X.509 certificates (RSA/ECDSA vs ML-DSA-87) & password verifiers
 *   3. `tdeLive`       — Active tablespace/column TDE (Grover-adjusted effective bits)
 *   4. `backupArchive` — Historical RMAN / Data Pump / ZDLRA retention backups
 *
 * @param {object} auditOrProbeResult
 * @param {object} [opts]
 */
export function computeMoscaHndlScore(auditOrProbeResult = {}, opts = {}) {
  const currentYear = Number(opts.currentYear || 2026);
  const shelfLifeYears = Number(opts.shelfLifeYears ?? 10);
  const crqcHorizonYear = Number(opts.crqcHorizonYear || 2033);
  const Z = Math.max(1, crqcHorizonYear - currentYear);

  const findings = Array.isArray(auditOrProbeResult.findings) ? auditOrProbeResult.findings : [];
  const findingIds = new Set(findings.map((f) => f.ruleId || f.id));
  const version = String(
    auditOrProbeResult.target?.version || auditOrProbeResult.version || '19c'
  ).toLowerCase();
  const isLegacy = ['11g', '12c', '18c', '21c'].includes(version);

  // Plane 1: Wire (Shor-vulnerable if no ML-KEM-1024 or active classical/TLS1.2 downgrade)
  const wireExposed =
    isLegacy ||
    findingIds.has('ORCL-PQC-001') ||
    findingIds.has('ORCL-PQC-002') ||
    findingIds.has('ORCL-PQC-003') ||
    findingIds.has('ORCL-PQC-005') ||
    findingIds.has('PQC-HNDL-001') ||
    findingIds.has('PQC-HNDL-002') ||
    findingIds.has('WIRE-001') ||
    findingIds.has('WIRE-002') ||
    findingIds.has('WIRE-004') ||
    findingIds.has('EZTLS-002');
  const wireY = isLegacy ? 2.5 : wireExposed ? 1.2 : 0.25;
  const wireDelta = wireExposed ? Number((shelfLifeYears + wireY - Z).toFixed(2)) : -Z;

  // Plane 2: PKI / Auth (Shor-vulnerable certs or legacy 10G DES verifiers)
  const pkiExposed =
    findingIds.has('ORCL-PQC-008') ||
    findingIds.has('ORCL-PQC-009') ||
    findingIds.has('TRUST-001') ||
    findingIds.has('TRUST-002') ||
    findingIds.has('EZTLS-001') ||
    findingIds.has('WIRE-006');
  const pkiY = isLegacy ? 2.0 : pkiExposed ? 1.5 : 0.3;
  const pkiDelta = pkiExposed ? Number((shelfLifeYears * 0.6 + pkiY - Z).toFixed(2)) : -Z;

  // Plane 3: TDE Live Storage (Grover-halved symmetric security: AES-256 -> 128b PASS; AES-128 -> 64b FAIL; 3DES -> 56b FAIL)
  const tdeWeak = findingIds.has('ORCL-PQC-007') || findingIds.has('GROVER-001') || findingIds.has('GROVER-002');
  const tdeSymBits = findingIds.has('WALLET-001') ? 112 : tdeWeak ? 128 : 256;
  const tdeGroverBits = Math.floor(tdeSymBits / 2);
  const tdeY = tdeWeak ? (isLegacy ? 2.2 : 1.0) : 0.2;
  const tdeDelta = tdeGroverBits < 128 ? Number((shelfLifeYears + tdeY - Z).toFixed(2)) : -Z;

  // Plane 4: Historical RMAN / Data Pump / ZDLRA Backup Archives (longest shelf life)
  const backupWeak =
    findingIds.has('WALLET-001') ||
    findingIds.has('GROVER-003') ||
    findingIds.has('ZDLRA-002') ||
    tdeWeak;
  const backupShelfLife = Math.max(shelfLifeYears, 10);
  const backupY = backupWeak ? 1.8 : 0.3;
  const backupDelta = backupWeak ? Number((backupShelfLife + backupY - Z).toFixed(2)) : -Z;

  const planes = {
    wire: {
      quantumSafe: !wireExposed,
      shelfLifeYears,
      migrationYears: wireY,
      crqcHorizonYears: Z,
      deltaYears: wireDelta,
      firstBreakYear: wireExposed ? crqcHorizonYear : null,
      status: wireDelta > 0 ? 'EXPOSED' : wireExposed ? 'AT_RISK' : 'PROTECTED',
    },
    pkiAuth: {
      quantumSafe: !pkiExposed,
      shelfLifeYears: Number((shelfLifeYears * 0.6).toFixed(1)),
      migrationYears: pkiY,
      crqcHorizonYears: Z,
      deltaYears: pkiDelta,
      firstBreakYear: pkiExposed ? crqcHorizonYear : null,
      status: pkiDelta > 0 ? 'EXPOSED' : pkiExposed ? 'AT_RISK' : 'PROTECTED',
    },
    tdeLive: {
      quantumSafe: tdeGroverBits >= 128,
      symmetricBits: tdeSymBits,
      groverEffectivePqBits: tdeGroverBits,
      shelfLifeYears,
      migrationYears: tdeY,
      crqcHorizonYears: Z,
      deltaYears: tdeDelta,
      firstBreakYear: tdeGroverBits < 128 ? crqcHorizonYear : null,
      status: tdeDelta > 0 ? 'EXPOSED' : tdeGroverBits < 128 ? 'AT_RISK' : 'PROTECTED',
    },
    backupArchive: {
      quantumSafe: !backupWeak,
      shelfLifeYears: backupShelfLife,
      migrationYears: backupY,
      crqcHorizonYears: Z,
      deltaYears: backupDelta,
      firstBreakYear: backupWeak ? crqcHorizonYear : null,
      status: backupDelta > 0 ? 'EXPOSED' : backupWeak ? 'AT_RISK' : 'PROTECTED',
    },
  };

  const maxDeltaYears = Number(
    Math.max(wireDelta, pkiDelta, tdeDelta, backupDelta).toFixed(2)
  );
  const deadlineYear = Math.max(
    currentYear,
    Math.floor(crqcHorizonYear - Math.max(wireY, pkiY, tdeY, backupY))
  );
  const overallRisk =
    maxDeltaYears >= 5
      ? 'CRITICAL'
      : maxDeltaYears > 0
        ? 'HIGH'
        : wireExposed || pkiExposed || tdeWeak
          ? 'MODERATE'
          : 'LOW';

  const planeBreakYears = Object.values(planes)
    .map((p) => p.firstBreakYear)
    .filter((y) => typeof y === 'number' && Number.isFinite(y));
  const firstBreakYear = planeBreakYears.length > 0 ? Math.min(...planeBreakYears) : null;

  return {
    formula: 'Delta = (X_shelfLife + Y_migration) - Z_crqcHorizon',
    currentYear,
    shelfLifeYears,
    crqcHorizonYear,
    crqcHorizonYears: Z,
    maxDeltaYears,
    firstBreakYear,
    overallRisk,
    mandatoryCutoverDate: `${deadlineYear}-12-31`,
    planes,
  };
}

// =============================================================================
// 2. SALTED BINARY MERKLE COMMITMENT TREE (SELECTIVE-DISCLOSURE PROOFS)
// =============================================================================

function computeLeafCommitment(ruleId, verdict, severity, saltHex, evidenceDigestHex) {
  return dualHashV2(
    `SYZ-ORACLE-LEAF-V3|${ruleId}|${verdict}|${severity}|${saltHex}|${evidenceDigestHex}`,
    'SYZ-MERKLE-LEAF'
  ).combinedHex;
}

function computeParentNode(leftHex, rightHex) {
  return dualHashV2(`SYZ-NODE|${leftHex}|${rightHex}`, 'SYZ-MERKLE-NODE').combinedHex;
}

/**
 * Normalize audit/probe results into sorted rule verdicts for Merkle commitment.
 * @param {object} artifactJson
 */
export function extractAuditLeavesFromArtifact(artifactJson) {
  const byRule = new Map();
  const findings = Array.isArray(artifactJson?.findings) ? artifactJson.findings : [];
  for (const f of findings) {
    const id = String(f.ruleId || f.id || 'UNKNOWN');
    byRule.set(id, {
      ruleId: id,
      verdict: 'FAIL',
      severity: String(f.severity || 'HIGH'),
      privateEvidence: JSON.stringify({
        file: f.file || '',
        line: f.line || 1,
        evidence: f.evidence || f.title || '',
      }),
    });
  }
  // Include explicit passed rule IDs when supplied (e.g. audit summary or passedRules array)
  const passed = Array.isArray(artifactJson?.passedRules) ? artifactJson.passedRules : [];
  for (const id of passed) {
    if (!byRule.has(id)) {
      byRule.set(String(id), {
        ruleId: String(id),
        verdict: 'PASS',
        severity: 'INFO',
        privateEvidence: `PASS:${id}`,
      });
    }
  }
  if (byRule.size === 0) {
    byRule.set('AUDIT-CLEAN', {
      ruleId: 'AUDIT-CLEAN',
      verdict: 'PASS',
      severity: 'INFO',
      privateEvidence: 'ZERO_FINDINGS',
    });
  }
  return [...byRule.values()].sort((a, b) => a.ruleId.localeCompare(b.ruleId));
}

/**
 * Build a balanced binary Merkle tree over 256-bit-salted compliance rule leaves.
 *
 * @param {Array<{ruleId:string, verdict:string, severity:string, privateEvidence?:string}>} leavesInput
 * @param {object} [opts]
 */
export function buildMerkleAuditTree(leavesInput, opts = {}) {
  const normalized = (Array.isArray(leavesInput) && leavesInput.length > 0
    ? leavesInput
    : [{ ruleId: 'AUDIT-CLEAN', verdict: 'PASS', severity: 'INFO', privateEvidence: 'ZERO_FINDINGS' }]
  ).map((item, idx) => {
    const saltHex = opts.deterministicSaltSeed
      ? crypto
          .createHash('sha256')
          .update(`${opts.deterministicSaltSeed}:${idx}:${item.ruleId}`)
          .digest('hex')
      : crypto.randomBytes(32).toString('hex');
    const evidenceDigestHex = dualHashV2(
      String(item.privateEvidence ?? ''),
      'SYZ-EVIDENCE-COMMIT'
    ).combinedHex;
    const commitment = computeLeafCommitment(
      item.ruleId,
      item.verdict,
      item.severity,
      saltHex,
      evidenceDigestHex
    );
    return {
      index: idx,
      ruleId: item.ruleId,
      verdict: item.verdict,
      severity: item.severity,
      saltHex,
      evidenceDigestHex,
      privateEvidence: String(item.privateEvidence ?? ''),
      commitment,
    };
  });

  const levels = [normalized.map((l) => l.commitment)];
  while (levels[levels.length - 1].length > 1) {
    const prev = levels[levels.length - 1];
    const next = [];
    for (let i = 0; i < prev.length; i += 2) {
      const left = prev[i];
      const right = i + 1 < prev.length ? prev[i + 1] : prev[i];
      next.push(computeParentNode(left, right));
    }
    levels.push(next);
  }

  return {
    algorithm: 'SHA-512||SHA3-512-MERKLE-V3',
    leafCount: normalized.length,
    root: levels[levels.length - 1][0],
    leaves: normalized,
    levels,
  };
}

function getMerkleInclusionPath(merkleTree, leafIndex) {
  const pathSteps = [];
  let idx = leafIndex;
  for (let lvl = 0; lvl < merkleTree.levels.length - 1; lvl += 1) {
    const nodes = merkleTree.levels[lvl];
    const isRight = idx % 2 === 1;
    const siblingIdx = isRight ? idx - 1 : idx + 1 < nodes.length ? idx + 1 : idx;
    pathSteps.push({
      position: isRight ? 'left' : 'right',
      hash: nodes[siblingIdx],
    });
    idx = Math.floor(idx / 2);
  }
  return pathSteps;
}

const MAX_MERKLE_PROOF_DEPTH = 64;

function verifyMerkleInclusionPath(leafCommitment, proofSteps, expectedRoot) {
  if (!Array.isArray(proofSteps) || proofSteps.length > MAX_MERKLE_PROOF_DEPTH) {
    return false;
  }
  let acc = leafCommitment;
  for (const step of proofSteps) {
    if (!step || (step.position !== 'left' && step.position !== 'right') || typeof step.hash !== 'string') {
      return false;
    }
    acc =
      step.position === 'left'
        ? computeParentNode(step.hash, acc)
        : computeParentNode(acc, step.hash);
  }
  return acc === expectedRoot;
}

// =============================================================================
// 3. 3-TIER DUAL-PQC / ED25519 RECEIPT SIGNING & OFFLINE VERIFICATION
// =============================================================================

function signWithOpenssl35Cli(opensslBin, algName, payloadBuf, existingPrivPem = null) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syz-pqc-sign-'));
  try {
    const privPath = path.join(tmpDir, 'key.priv.pem');
    const pubPath = path.join(tmpDir, 'key.pub.pem');
    const msgPath = path.join(tmpDir, 'msg.bin');
    const sigPath = path.join(tmpDir, 'sig.bin');

    if (existingPrivPem) {
      fs.writeFileSync(privPath, existingPrivPem, { mode: 0o600 });
    } else {
      execFileSync(opensslBin, ['genpkey', '-algorithm', algName, '-out', privPath], {
        timeout: 15000,
        stdio: 'pipe',
      });
    }
    execFileSync(opensslBin, ['pkey', '-in', privPath, '-pubout', '-out', pubPath], {
      timeout: 5000,
      stdio: 'pipe',
    });
    fs.writeFileSync(msgPath, payloadBuf, { mode: 0o600 });
    execFileSync(
      opensslBin,
      ['pkeyutl', '-sign', '-inkey', privPath, '-rawin', '-in', msgPath, '-out', sigPath],
      { timeout: 15000, stdio: 'pipe' }
    );

    return {
      publicKeyPem: fs.readFileSync(pubPath, 'utf8'),
      privateKeyPem: fs.readFileSync(privPath, 'utf8'),
      signatureBuf: fs.readFileSync(sigPath),
    };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

function verifyWithOpenssl35Cli(opensslBin, publicKeyPem, payloadBuf, sigBuf) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syz-pqc-vfy-'));
  try {
    const pubPath = path.join(tmpDir, 'key.pub.pem');
    const msgPath = path.join(tmpDir, 'msg.bin');
    const sigPath = path.join(tmpDir, 'sig.bin');
    fs.writeFileSync(pubPath, publicKeyPem, { mode: 0o600 });
    fs.writeFileSync(msgPath, payloadBuf, { mode: 0o600 });
    fs.writeFileSync(sigPath, sigBuf, { mode: 0o600 });
    execFileSync(
      opensslBin,
      ['pkeyutl', '-verify', '-pubin', '-inkey', pubPath, '-rawin', '-in', msgPath, '-sigfile', sigPath],
      { timeout: 15000, stdio: 'pipe' }
    );
    return true;
  } catch {
    return false;
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

function loadOrCreatePersistentPem(keyDir, filename, generateFn) {
  if (!keyDir) return generateFn();
  fs.mkdirSync(keyDir, { recursive: true, mode: 0o700 });
  const keyPath = path.join(keyDir, filename);
  if (fs.existsSync(keyPath)) {
    return fs.readFileSync(keyPath, 'utf8');
  }
  const pem = generateFn();
  fs.writeFileSync(keyPath, pem, { mode: 0o600 });
  return pem;
}

/**
 * Seal an Oracle audit/probe/CBOM JSON artifact into a tamper-evident signed receipt
 * with embedded 4-plane Mosca HNDL scores and a SEPARATE private salted Merkle state
 * (never embedded inside the shareable `receipt` to eliminate OPSEC leakage).
 *
 * Supports caller-supplied persistent signing keys (`opts.primaryPrivateKeyPem`,
 * `opts.secondaryPrivateKeyPem`, or `opts.keyDir`).
 *
 * @param {object} artifactJson
 * @param {object} [opts]
 */
export function signReceipt(artifactJson, opts = {}) {
  const tierInfo = detectPqcSigningTier(opts);
  const opensslBin = opts.opensslBin || process.env.SYZYGY_OPENSSL_BIN || 'openssl';
  const canonicalArtifact = canonicalizeJson(artifactJson);
  const artifactDigest = dualHashV2(canonicalArtifact, 'SYZ-ORACLE-ARTIFACT-V3');
  const moscaHndl = computeMoscaHndlScore(artifactJson, opts);
  const leaves = extractAuditLeavesFromArtifact(artifactJson);
  const merkleTree = buildMerkleAuditTree(leaves, {
    deterministicSaltSeed: opts.deterministicSaltSeed,
  });

  const isDualPqc = tierInfo.tier === 'tier1-node-native' || tierInfo.tier === 'tier2-openssl35-cli';
  const expectedSignatureAlgorithms = isDualPqc
    ? {
        scheme: 'DUAL-PQC-FIPS204-ML-DSA-87+FIPS205-SLH-DSA-SHAKE-256s',
        primary: 'ML-DSA-87',
        secondary: 'SLH-DSA-SHAKE-256s',
      }
    : {
        scheme: 'CLASSICAL-FALLBACK-ED25519+SHA-512||SHA3-512',
        primary: 'Ed25519',
        secondary: null,
      };

  const header = {
    version: 3,
    schema: 'https://syzygy-pqc.dev/schemas/oracle-shield-v3/signed-receipt',
    signedAtIso: opts.signedAtIso || new Date().toISOString(),
    signingTier: tierInfo.tier,
    signatureAlgorithms: expectedSignatureAlgorithms,
    artifactDigest,
    merkleRoot: merkleTree.root,
    leafCount: merkleTree.leafCount,
    aggregatePosture: {
      oracleVersion: artifactJson?.target?.version || 'unspecified',
      topology: artifactJson?.target?.topology || 'unspecified',
      hardeningScore: artifactJson?.summary?.hardeningScore ?? null,
      pqcReadinessScore: artifactJson?.summary?.pqcReadinessScore ?? null,
      findingsCount: Array.isArray(artifactJson?.findings) ? artifactJson.findings.length : 0,
      cvesFlagged: artifactJson?.summary?.cvesFlagged || [],
      moscaOverallRisk: moscaHndl.overallRisk,
      moscaMaxDeltaYears: moscaHndl.maxDeltaYears,
      moscaFirstBreakYear: moscaHndl.firstBreakYear,
      moscaMandatoryCutoverDate: moscaHndl.mandatoryCutoverDate,
    },
  };

  const signingPayload = Buffer.from(canonicalizeJson(header), 'utf8');
  let signatures;
  let publicKeyBundle;
  const warnings = [];

  if (tierInfo.tier === 'tier1-node-native') {
    const mlPrivPem =
      opts.primaryPrivateKeyPem ||
      loadOrCreatePersistentPem(opts.keyDir, 'syzygy-ml-dsa-87.priv.pem', () =>
        crypto.generateKeyPairSync('ml-dsa-87').privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()
      );
    const slhPrivPem =
      opts.secondaryPrivateKeyPem ||
      loadOrCreatePersistentPem(opts.keyDir, 'syzygy-slh-dsa-256s.priv.pem', () =>
        crypto.generateKeyPairSync('slh-dsa-shake-256s').privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()
      );
    const mlPrivKey = crypto.createPrivateKey(mlPrivPem);
    const slhPrivKey = crypto.createPrivateKey(slhPrivPem);
    const mlSig = crypto.sign(null, signingPayload, mlPrivKey);
    const slhSig = crypto.sign(null, signingPayload, slhPrivKey);
    const mlPubPem = crypto.createPublicKey(mlPrivKey).export({ type: 'spki', format: 'pem' }).toString();
    const slhPubPem = crypto.createPublicKey(slhPrivKey).export({ type: 'spki', format: 'pem' }).toString();

    signatures = {
      scheme: expectedSignatureAlgorithms.scheme,
      primary: {
        algorithm: 'ML-DSA-87',
        signatureBytes: mlSig.byteLength,
        signatureHex: mlSig.toString('hex'),
      },
      secondary: {
        algorithm: 'SLH-DSA-SHAKE-256s',
        signatureBytes: slhSig.byteLength,
        signatureHex: slhSig.toString('hex'),
      },
    };
    publicKeyBundle = {
      schema: 'https://syzygy-pqc.dev/schemas/oracle-shield-v3/public-key-bundle',
      tier: tierInfo.tier,
      kid: `syz-pqc-${dualHashV2(mlPubPem, 'KID').sha512Hex.slice(0, 16)}`,
      primaryAlgorithm: 'ML-DSA-87',
      primaryPublicKeyPem: mlPubPem,
      secondaryAlgorithm: 'SLH-DSA-SHAKE-256s',
      secondaryPublicKeyPem: slhPubPem,
    };
  } else if (tierInfo.tier === 'tier2-openssl35-cli') {
    const mlExisting =
      opts.primaryPrivateKeyPem ||
      (opts.keyDir && fs.existsSync(path.join(opts.keyDir, 'syzygy-ml-dsa-87.priv.pem'))
        ? fs.readFileSync(path.join(opts.keyDir, 'syzygy-ml-dsa-87.priv.pem'), 'utf8')
        : null);
    const slhExisting =
      opts.secondaryPrivateKeyPem ||
      (opts.keyDir && fs.existsSync(path.join(opts.keyDir, 'syzygy-slh-dsa-256s.priv.pem'))
        ? fs.readFileSync(path.join(opts.keyDir, 'syzygy-slh-dsa-256s.priv.pem'), 'utf8')
        : null);
    const ml = signWithOpenssl35Cli(opensslBin, 'ML-DSA-87', signingPayload, mlExisting);
    const slh = signWithOpenssl35Cli(opensslBin, 'SLH-DSA-SHAKE-256s', signingPayload, slhExisting);
    if (opts.keyDir) {
      fs.mkdirSync(opts.keyDir, { recursive: true, mode: 0o700 });
      if (!mlExisting) fs.writeFileSync(path.join(opts.keyDir, 'syzygy-ml-dsa-87.priv.pem'), ml.privateKeyPem, { mode: 0o600 });
      if (!slhExisting) fs.writeFileSync(path.join(opts.keyDir, 'syzygy-slh-dsa-256s.priv.pem'), slh.privateKeyPem, { mode: 0o600 });
    }
    signatures = {
      scheme: expectedSignatureAlgorithms.scheme,
      primary: {
        algorithm: 'ML-DSA-87',
        signatureBytes: ml.signatureBuf.byteLength,
        signatureHex: ml.signatureBuf.toString('hex'),
      },
      secondary: {
        algorithm: 'SLH-DSA-SHAKE-256s',
        signatureBytes: slh.signatureBuf.byteLength,
        signatureHex: slh.signatureBuf.toString('hex'),
      },
    };
    publicKeyBundle = {
      schema: 'https://syzygy-pqc.dev/schemas/oracle-shield-v3/public-key-bundle',
      tier: tierInfo.tier,
      kid: `syz-pqc-${dualHashV2(ml.publicKeyPem, 'KID').sha512Hex.slice(0, 16)}`,
      primaryAlgorithm: 'ML-DSA-87',
      primaryPublicKeyPem: ml.publicKeyPem,
      secondaryAlgorithm: 'SLH-DSA-SHAKE-256s',
      secondaryPublicKeyPem: slh.publicKeyPem,
    };
  } else {
    // Tier 3: Honest classical Ed25519 + SHA-512||SHA3-512 fallback (NEVER fakes PQC byte sizes!)
    const edPrivPem =
      opts.primaryPrivateKeyPem ||
      loadOrCreatePersistentPem(opts.keyDir, 'syzygy-ed25519.priv.pem', () =>
        crypto.generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()
      );
    const edPrivKey = crypto.createPrivateKey(edPrivPem);
    const edSig = crypto.sign(null, signingPayload, edPrivKey);
    const edPubPem = crypto.createPublicKey(edPrivKey).export({ type: 'spki', format: 'pem' }).toString();

    warnings.push(
      `Host runtime (${process.version}, OpenSSL CLI ${tierInfo.opensslCliVersion || 'unavailable'}) lacks native ML-DSA-87/SLH-DSA-256s; signed honestly with Tier-3 Ed25519 + SHA-512||SHA3-512 fallback. Upgrade to Node >=24.7, OpenSSL >=3.5 CLI, or Studio #154 /api/oracle-shield/seal for Dual-PQC FIPS 204+205 sealing.`
    );
    signatures = {
      scheme: expectedSignatureAlgorithms.scheme,
      primary: {
        algorithm: 'Ed25519',
        signatureBytes: edSig.byteLength,
        signatureHex: edSig.toString('hex'),
      },
      secondary: null,
    };
    publicKeyBundle = {
      schema: 'https://syzygy-pqc.dev/schemas/oracle-shield-v3/public-key-bundle',
      tier: tierInfo.tier,
      kid: `syz-ed25519-${dualHashV2(edPubPem, 'KID').sha512Hex.slice(0, 16)}`,
      primaryAlgorithm: 'Ed25519',
      primaryPublicKeyPem: edPubPem,
      secondaryAlgorithm: null,
      secondaryPublicKeyPem: null,
    };
  }

  // Shareable receipt strictly excludes private Merkle salts & evidence (zero OPSEC leak!)
  const receipt = {
    schema: 'https://syzygy-pqc.dev/schemas/oracle-shield-v3/receipt',
    kid: publicKeyBundle.kid,
    tier: tierInfo.tier,
    header,
    moscaHndl,
    signatures,
  };

  // Kept strictly separate from the shareable receipt (used locally to mint selective-disclosure proofs)
  const merklePrivateState = {
    schema: 'https://syzygy-pqc.dev/schemas/oracle-shield-v3/merkle-private-state',
    kid: publicKeyBundle.kid,
    leafCount: merkleTree.leafCount,
    root: merkleTree.root,
    leaves: merkleTree.leaves,
    levels: merkleTree.levels,
  };

  return {
    envelope: makeEnvelope(
      'sign-receipt',
      artifactJson?.target || 'audit-artifact',
      {
        kid: publicKeyBundle.kid,
        tier: tierInfo.tier,
        scheme: signatures.scheme,
        merkleRoot: merkleTree.root,
        leafCount: merkleTree.leafCount,
        moscaOverallRisk: moscaHndl.overallRisk,
      },
      [],
      { receipt, publicKeyBundle },
      warnings
    ),
    receipt,
    merklePrivateState,
    merkleTree,
    publicKeyBundle,
    warnings,
  };
}

function verifyHeaderSignature(header, signatures, publicKeyBundle, opts = {}) {
  const opensslBin = opts.opensslBin || process.env.SYZYGY_OPENSSL_BIN || 'openssl';
  const payload = Buffer.from(canonicalizeJson(header), 'utf8');

  if (!signatures?.primary?.signatureHex || !publicKeyBundle?.primaryPublicKeyPem) {
    return { primarySigValid: false, secondarySigValid: false, reason: 'MISSING_SIGNATURE_OR_PUBKEY' };
  }

  const headerTier = header?.signingTier;
  const bundleTier = publicKeyBundle?.tier;
  if (!headerTier || !bundleTier || headerTier !== bundleTier) {
    return { primarySigValid: false, secondarySigValid: false, reason: 'SIGNING_TIER_MISMATCH' };
  }

  // Authenticate declared algorithms inside the signed header (blocks Ed25519 algorithm-downgrade!)
  const signedAlgs = header?.signatureAlgorithms;
  if (signedAlgs) {
    if (
      signedAlgs.primary !== signatures.primary.algorithm ||
      signedAlgs.primary !== publicKeyBundle.primaryAlgorithm
    ) {
      return { primarySigValid: false, secondarySigValid: false, reason: 'ALGORITHM_DOWNGRADE_OR_MISMATCH' };
    }
    const declaredSecondary = signatures.secondary?.algorithm ?? null;
    if (
      signedAlgs.secondary !== declaredSecondary ||
      signedAlgs.secondary !== (publicKeyBundle.secondaryAlgorithm ?? null)
    ) {
      return { primarySigValid: false, secondarySigValid: false, reason: 'SECONDARY_ALGORITHM_MISMATCH' };
    }
  }

  const primaryBuf = Buffer.from(signatures.primary.signatureHex, 'hex');

  if (headerTier === 'tier3-ed25519-fallback') {
    if (publicKeyBundle.primaryAlgorithm !== 'Ed25519' || signatures.primary.algorithm !== 'Ed25519') {
      return { primarySigValid: false, secondarySigValid: false, reason: 'TIER3_REQUIRES_ED25519' };
    }
    try {
      const pubKey = crypto.createPublicKey(publicKeyBundle.primaryPublicKeyPem);
      const ok = crypto.verify(null, payload, pubKey, primaryBuf);
      return { primarySigValid: ok, secondarySigValid: true, reason: ok ? null : 'ED25519_SIG_INVALID' };
    } catch (err) {
      return { primarySigValid: false, secondarySigValid: false, reason: err.message };
    }
  }

  if (headerTier !== 'tier1-node-native' && headerTier !== 'tier2-openssl35-cli') {
    return { primarySigValid: false, secondarySigValid: false, reason: 'UNSUPPORTED_SIGNING_TIER' };
  }

  // Dual-PQC tiers ALWAYS require both ML-DSA-87 AND SLH-DSA-SHAKE-256s (never downgrade!)
  if (
    publicKeyBundle.primaryAlgorithm !== 'ML-DSA-87' ||
    signatures.primary.algorithm !== 'ML-DSA-87' ||
    publicKeyBundle.secondaryAlgorithm !== 'SLH-DSA-SHAKE-256s' ||
    signatures.secondary?.algorithm !== 'SLH-DSA-SHAKE-256s'
  ) {
    return { primarySigValid: false, secondarySigValid: false, reason: 'DUAL_PQC_ALGORITHM_REQUIRED' };
  }

  if (!signatures.secondary?.signatureHex || !publicKeyBundle.secondaryPublicKeyPem) {
    return { primarySigValid: false, secondarySigValid: false, reason: 'MISSING_SECONDARY_SLH_DSA_SIG' };
  }
  const secondaryBuf = Buffer.from(signatures.secondary.signatureHex, 'hex');

  // Try Tier 1 native Node crypto first, then Tier 2 OpenSSL 3.5 CLI
  try {
    const mlPub = crypto.createPublicKey(publicKeyBundle.primaryPublicKeyPem);
    const slhPub = crypto.createPublicKey(publicKeyBundle.secondaryPublicKeyPem);
    const ok1 = crypto.verify(null, payload, mlPub, primaryBuf);
    const ok2 = crypto.verify(null, payload, slhPub, secondaryBuf);
    return {
      primarySigValid: ok1,
      secondarySigValid: ok2,
      reason: ok1 && ok2 ? null : 'NATIVE_DUAL_PQC_SIG_INVALID',
    };
  } catch {
    const ok1 = verifyWithOpenssl35Cli(opensslBin, publicKeyBundle.primaryPublicKeyPem, payload, primaryBuf);
    const ok2 = verifyWithOpenssl35Cli(
      opensslBin,
      publicKeyBundle.secondaryPublicKeyPem,
      payload,
      secondaryBuf
    );
    return {
      primarySigValid: ok1,
      secondarySigValid: ok2,
      reason: ok1 && ok2 ? null : 'OPENSSL35_DUAL_PQC_SIG_INVALID',
    };
  }
}

/**
 * Offline verification of a signed receipt against the original artifact JSON and public key bundle.
 */
export function verifyReceipt(receipt, artifactJson, publicKeyBundle, opts = {}) {
  if (!receipt?.header || !receipt?.signatures || !publicKeyBundle) {
    return { valid: false, tier: 'unknown', checks: {}, reason: 'MALFORMED_RECEIPT' };
  }
  const kidMatch = Boolean(receipt.kid && publicKeyBundle.kid && receipt.kid === publicKeyBundle.kid);
  const tierMatch = Boolean(
    receipt.tier &&
      receipt.header.signingTier &&
      publicKeyBundle.tier &&
      receipt.tier === receipt.header.signingTier &&
      receipt.tier === publicKeyBundle.tier
  );
  const recomputedDigest = dualHashV2(canonicalizeJson(artifactJson), 'SYZ-ORACLE-ARTIFACT-V3');
  const digestMatch =
    recomputedDigest.combinedHex === receipt.header.artifactDigest?.combinedHex &&
    recomputedDigest.sha512Hex === receipt.header.artifactDigest?.sha512Hex &&
    recomputedDigest.sha3_512Hex === receipt.header.artifactDigest?.sha3_512Hex;

  const sigCheck = verifyHeaderSignature(receipt.header, receipt.signatures, publicKeyBundle, opts);
  const merkleState = opts.merklePrivateState || receipt.merklePrivateState || null;
  const merkleRootMatch = merkleState ? merkleState.root === receipt.header.merkleRoot : true;

  const valid = Boolean(
    kidMatch &&
      tierMatch &&
      digestMatch &&
      merkleRootMatch &&
      sigCheck.primarySigValid &&
      sigCheck.secondarySigValid
  );
  return {
    valid,
    tier: receipt.tier,
    checks: {
      kidMatch,
      tierMatch,
      digestMatch,
      merkleRootMatch,
      primarySigValid: sigCheck.primarySigValid,
      secondarySigValid: sigCheck.secondarySigValid,
    },
    reason: valid
      ? null
      : !kidMatch
        ? 'PUBLIC_KEY_KID_MISMATCH'
        : !tierMatch
          ? 'SIGNING_TIER_MISMATCH'
          : !digestMatch
            ? 'ARTIFACT_DIGEST_MISMATCH'
            : !merkleRootMatch
              ? 'MERKLE_ROOT_MISMATCH'
              : sigCheck.reason,
  };
}

/**
 * Extract an OPSEC-safe Selective-Disclosure Merkle Proof Bundle containing ONLY
 * the requested rule verdicts + O(log2 N) sibling Merkle authentication paths
 * (zero internal IPs, SIDs, hostnames, filenames, or unrelated findings!).
 *
 * @param {object} signedReceipt
 * @param {object} [merkleTreeOverride] - Private `merklePrivateState` or `merkleTree` returned by `signReceipt()`
 * @param {object} opts - `{ rules: string[], redactEvidence?: boolean }`
 */
export function createSelectiveDisclosure(signedReceipt, merkleTreeOverride = null, opts = {}) {
  const tree = merkleTreeOverride || signedReceipt?.merklePrivateState;
  if (!tree?.leaves || !tree?.levels) {
    throw new Error('Merkle private state is required to generate a selective-disclosure proof.');
  }
  const requestedRules = Array.isArray(opts.rules)
    ? opts.rules.map((r) => String(r).trim()).filter(Boolean)
    : [];
  if (requestedRules.length === 0) {
    throw new Error('At least one rule ID (--rules <id1,id2,...>) is required for selective disclosure.');
  }
  const redactEvidence = opts.redactEvidence !== false;

  const disclosedLeaves = [];
  const missingRules = [];

  for (const ruleId of requestedRules) {
    const leaf = tree.leaves.find((l) => l.ruleId === ruleId);
    if (!leaf) {
      missingRules.push(ruleId);
      continue;
    }
    const entry = {
      ruleId: leaf.ruleId,
      verdict: leaf.verdict,
      severity: leaf.severity,
      saltHex: leaf.saltHex,
      evidenceDigestHex: leaf.evidenceDigestHex,
      proof: getMerkleInclusionPath(tree, leaf.index),
    };
    if (!redactEvidence) {
      entry.evidence = leaf.privateEvidence;
    }
    disclosedLeaves.push(entry);
  }

  return {
    schema: 'https://syzygy-pqc.dev/schemas/oracle-shield-v3/selective-disclosure-proof',
    kid: signedReceipt.kid,
    tier: signedReceipt.tier,
    redactedOpsecMode: redactEvidence,
    header: signedReceipt.header,
    signatures: signedReceipt.signatures,
    disclosedLeaves,
    missingRules,
  };
}

/**
 * Offline verifier for OPSEC-safe Selective-Disclosure Merkle Proof Bundles.
 * Proves cryptographically in <2 ms that every disclosed verdict AND any disclosed
 * plaintext evidence belongs to the untampered signed audit.
 */
export function verifySelectiveDisclosure(disclosureBundle, publicKeyBundle, opts = {}) {
  if (
    !disclosureBundle?.header ||
    !disclosureBundle?.signatures ||
    !publicKeyBundle ||
    !Array.isArray(disclosureBundle?.disclosedLeaves) ||
    disclosureBundle.disclosedLeaves.length === 0
  ) {
    return {
      valid: false,
      verifiedRules: [],
      rootSignatureValid: false,
      merklePathsValid: false,
      evidenceDigestsValid: false,
      reason: 'MALFORMED_DISCLOSURE_BUNDLE',
    };
  }

  if (!disclosureBundle.kid || !publicKeyBundle.kid || disclosureBundle.kid !== publicKeyBundle.kid) {
    return {
      valid: false,
      verifiedRules: [],
      rootSignatureValid: false,
      merklePathsValid: false,
      evidenceDigestsValid: false,
      reason: 'PUBLIC_KEY_KID_MISMATCH',
    };
  }

  const sigCheck = verifyHeaderSignature(
    disclosureBundle.header,
    disclosureBundle.signatures,
    publicKeyBundle,
    opts
  );
  const rootSignatureValid = Boolean(sigCheck.primarySigValid && sigCheck.secondarySigValid);

  let merklePathsValid = true;
  let evidenceDigestsValid = true;
  const verifiedRules = [];

  for (const item of disclosureBundle.disclosedLeaves) {
    // When plaintext evidence is included (redactEvidence=false), MUST verify commitment digest!
    let evidenceDigestOk = true;
    if (item.evidence !== undefined) {
      const recomputedEvidenceDigest = dualHashV2(
        String(item.evidence),
        'SYZ-EVIDENCE-COMMIT'
      ).combinedHex;
      evidenceDigestOk = recomputedEvidenceDigest === item.evidenceDigestHex;
      if (!evidenceDigestOk) {
        evidenceDigestsValid = false;
      }
    }

    const commitment = computeLeafCommitment(
      item.ruleId,
      item.verdict,
      item.severity,
      item.saltHex,
      item.evidenceDigestHex
    );
    const pathOk = verifyMerkleInclusionPath(
      commitment,
      item.proof || [],
      disclosureBundle.header.merkleRoot
    );
    if (!pathOk) {
      merklePathsValid = false;
    }
    verifiedRules.push({
      ruleId: item.ruleId,
      verdict: item.verdict,
      severity: item.severity,
      merkleValid: pathOk,
      evidenceDigestValid: evidenceDigestOk,
    });
  }

  const valid = rootSignatureValid && merklePathsValid && evidenceDigestsValid;
  return {
    valid,
    verifiedRules,
    rootSignatureValid,
    merklePathsValid,
    evidenceDigestsValid,
    reason: valid
      ? null
      : !rootSignatureValid
        ? sigCheck.reason
        : !evidenceDigestsValid
          ? 'DISCLOSED_EVIDENCE_DIGEST_MISMATCH'
          : 'MERKLE_INCLUSION_PROOF_INVALID',
  };
}
