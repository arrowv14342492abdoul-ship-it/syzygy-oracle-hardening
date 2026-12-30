/**
 * @fileoverview Output reporters for @syzygy-pqc/oracle-hardening v3.0.0:
 *   - formatTextReport(result)        -> Clean DBA/DevSecOps terminal report (179 rules / 16 CVEs / 14 frameworks)
 *   - formatMarkdownReport(result)    -> GitHub PR / CI Job Summary Markdown report
 *   - formatSarif210(result)          -> Valid SARIF 2.1.0 schema with codeFlows support for attack paths
 *   - formatCycloneDx16Cbom(result)   -> Valid CycloneDX 1.6 DB-CBOM with cryptoProperties & 4-plane Mosca HNDL
 *
 * Supports both classic auditDirectory/auditFiles results and canonical v3.0 URI envelopes.
 * Zero external dependencies — pure Node.js built-ins only.
 * Copyright 2026 Syzygy Holdings B.V. (Standalone EU Entity) & Syzygy Defense, Inc. (Standalone US Entity).
 * Licensed under the Apache License, Version 2.0.
 */

import crypto from 'node:crypto';
import {
  PACKAGE_NAME,
  PACKAGE_VERSION,
  PACKAGE_AUTHOR,
  ORACLE_CVE_REGISTRY,
} from './matrix.mjs';
import { AUDIT_RULES } from './rulesEngine.mjs';
import { computeMoscaHndlScore } from './pqcReceipt.mjs';

const REPO_URL = 'https://github.com/arrowv14342492abdoul-ship-it/syzygy-oracle-hardening';

/**
 * Map internal severity to SARIF 2.1.0 level and GitHub security-severity CVSS score.
 */
function severityToSarif(severity) {
  switch (severity) {
    case 'CRITICAL':
      return { level: 'error', score: '9.5' };
    case 'HIGH':
      return { level: 'error', score: '7.8' };
    case 'MEDIUM':
      return { level: 'warning', score: '5.5' };
    case 'LOW':
      return { level: 'note', score: '3.1' };
    default:
      return { level: 'note', score: '1.0' };
  }
}

/**
 * Normalize either a classic audit result or a v3.0 subcommand envelope into uniform reporter fields.
 */
function normalizeReportResult(result = {}) {
  const target = result.target || {};
  const summary = result.summary || {};
  const findings = Array.isArray(result.findings) ? result.findings : [];
  const bySeverity = summary.bySeverity || {
    CRITICAL: findings.filter((f) => f.severity === 'CRITICAL').length,
    HIGH: findings.filter((f) => f.severity === 'HIGH').length,
    MEDIUM: findings.filter((f) => f.severity === 'MEDIUM').length,
    LOW: findings.filter((f) => f.severity === 'LOW').length,
  };
  const cvesFlagged = Array.isArray(summary.cvesFlagged) ? summary.cvesFlagged : [];
  const frameworksImpacted = Array.isArray(summary.frameworksImpacted) ? summary.frameworksImpacted : [];
  return {
    target,
    summary: {
      totalRulesEvaluated: summary.totalRulesEvaluated ?? AUDIT_RULES.length,
      passedCount: summary.passedCount ?? Math.max(0, AUDIT_RULES.length - findings.length),
      findingsCount: summary.findingsCount ?? findings.length,
      hardeningScore: summary.hardeningScore ?? summary.score ?? 100,
      pqcReadinessScore: summary.pqcReadinessScore ?? summary.score ?? 100,
      hndlRiskLevel: summary.hndlRiskLevel || 'LOW',
      bySeverity,
      cvesFlagged,
      frameworksImpacted,
    },
    pqcHndlRadar: result.pqcHndlRadar || null,
    findings,
    artifacts: result.artifacts || {},
    timestamp: result.timestamp || result.generatedAt || new Date().toISOString(),
  };
}

/**
 * Extract accurate Mosca HNDL deficit and earliest exposed plane break year.
 */
function resolveMoscaDisplayMetrics(mosca = {}) {
  const deficitYears =
    typeof mosca.maxDeltaYears === 'number' && Number.isFinite(mosca.maxDeltaYears)
      ? mosca.maxDeltaYears
      : 0;
  const planeBreakYears = Object.values(mosca.planes || {})
    .map((p) => (p && typeof p.firstBreakYear === 'number' && Number.isFinite(p.firstBreakYear) ? p.firstBreakYear : null))
    .filter((y) => y !== null);
  const firstBreakYear =
    typeof mosca.firstBreakYear === 'number' && Number.isFinite(mosca.firstBreakYear)
      ? mosca.firstBreakYear
      : planeBreakYears.length > 0
        ? Math.min(...planeBreakYears)
        : null;
  const signedDelta = deficitYears > 0 ? `+${deficitYears}y` : `${deficitYears}y`;
  return { deficitYears, signedDelta, firstBreakYear };
}

/**
 * Format an audit or v3 subcommand result as a crisp plain-text CLI report.
 * @param {object} result
 * @returns {string}
 */
export function formatTextReport(result) {
  const { target, summary, pqcHndlRadar, findings } = normalizeReportResult(result);
  const mosca = computeMoscaHndlScore(result);
  const moscaMetrics = resolveMoscaDisplayMetrics(mosca);
  const lines = [
    `================================================================================`,
    `SYZYGY ORACLE HARDENING AUDIT REPORT (${PACKAGE_NAME} v${PACKAGE_VERSION})`,
    `================================================================================`,
    `Target Version    : ${target.versionDisplayName || target.version || 'auto'}`,
    `Target Topology   : ${target.topologyDisplayName || target.topology || target.source || 'auto'}`,
    `PQC Mode          : ${target.pqcMode || 'hybrid'}`,
    `Files Scanned     : ${target.filesScanned ?? 1}`,
    `Rules Evaluated   : ${summary.totalRulesEvaluated} (Passed: ${summary.passedCount} | Findings: ${summary.findingsCount})`,
    `Hardening Score   : ${summary.hardeningScore}/100`,
    `PQC Readiness     : ${summary.pqcReadinessScore}/100 (HNDL Risk: ${summary.hndlRiskLevel})`,
    `Mosca HNDL Deficit: Delta=${moscaMetrics.signedDelta} (Overall: ${mosca.overallRisk || 'LOW'} · First Break: ${moscaMetrics.firstBreakYear ?? 'N/A'} · Cutover: ${mosca.mandatoryCutoverDate || 'N/A'})`,
    `Severity Breakdown: CRITICAL=${summary.bySeverity.CRITICAL || 0} HIGH=${summary.bySeverity.HIGH || 0} MEDIUM=${summary.bySeverity.MEDIUM || 0} LOW=${summary.bySeverity.LOW || 0}`,
    `CVEs Flagged      : ${summary.cvesFlagged.length > 0 ? summary.cvesFlagged.join(', ') : 'None'}`,
    `Frameworks        : ${summary.frameworksImpacted.length > 0 ? summary.frameworksImpacted.join(', ') : 'All Evaluated Controls Passing'}`,
    `--------------------------------------------------------------------------------`,
  ];

  if (pqcHndlRadar) {
    lines.push(
      `PQC-HNDL-RADAR DIAGNOSTICS:`,
      `  - Listener vs sqlnet.ora Parity Drift : ${pqcHndlRadar.listenerSqlnetParityDrift ? 'DETECTED [CRITICAL]' : 'OK'}`,
      `  - TLS 1.2 Classical ECDHE Downgrade   : ${pqcHndlRadar.tls12DowngradeDetected ? 'DETECTED [CRITICAL]' : 'OK'}`,
      `  - False NNE Diffie-Hellman Safety     : ${pqcHndlRadar.falseNneQuantumSafetyDetected ? 'DETECTED [HIGH]' : 'OK'}`,
      `  - Deprecated SSL_*/WALLET_LOCATION    : ${pqcHndlRadar.deprecatedSslDirectivesDetected ? 'DETECTED [HIGH]' : 'OK'}`,
      `  - Missing ML-KEM / Hybrid KEX Groups  : ${pqcHndlRadar.missingMlKemGroupsDetected ? 'DETECTED [CRITICAL]' : 'OK'}`,
      `  - Legacy AES128/AES196/3DES TDE       : ${pqcHndlRadar.legacyTdeDetected ? 'DETECTED [HIGH]' : 'OK'}`,
      `  - Legacy 10G Password Verifiers       : ${pqcHndlRadar.legacy10gVerifiersDetected ? 'DETECTED [CRITICAL]' : 'OK'}`,
      `--------------------------------------------------------------------------------`
    );
  }

  if (findings.length === 0) {
    lines.push('PASS: Zero security findings detected across evaluated Oracle rules.');
  } else {
    lines.push(`FINDINGS (${findings.length}):`);
    for (const f of findings) {
      const cves = Array.isArray(f.cves) ? f.cves : [];
      const fws = Array.isArray(f.frameworks) ? f.frameworks : [];
      lines.push(
        ``,
        `[${f.severity}] ${f.ruleId} (${f.category || 'ORACLE'}) — ${f.title}`,
        `  Location   : ${f.file || 'inline-config'}:${f.line || 1}`,
        `  Evidence   : ${f.evidence || 'Policy violation detected'}`,
        ...(cves.length > 0 ? [`  CVEs       : ${cves.join(', ')}`] : []),
        ...(fws.length > 0 ? [`  Frameworks : ${fws.join(', ')}`] : []),
        `  Remediation: ${f.remediation || 'Review rule remediation guidance.'}`
      );
    }
  }

  lines.push(
    ``,
    `================================================================================`,
    `Generated by ${PACKAGE_AUTHOR}`,
    `================================================================================`
  );
  return `${lines.join('\n')}\n`;
}

/**
 * Format an audit or v3 result as GitHub-Flavored Markdown (PR comments / Actions Step Summary).
 * @param {object} result
 * @returns {string}
 */
export function formatMarkdownReport(result) {
  const { target, summary, pqcHndlRadar, findings } = normalizeReportResult(result);
  const mosca = computeMoscaHndlScore(result);
  const moscaMetrics = resolveMoscaDisplayMetrics(mosca);
  const lines = [
    `# Syzygy Oracle Hardening & PQC Audit Report (v${PACKAGE_VERSION})`,
    ``,
    `> **Scanner:** \`${PACKAGE_NAME} v${PACKAGE_VERSION}\` (Zero-Dependency Apache-2.0 · 179 Rules · 20 Topologies · 15 Verified CVEs · 14 Frameworks)  `,
    `> **Target:** \`${target.version || 'auto'}\` on \`${target.topology || target.source || 'auto'}\` (PQC Mode: \`${target.pqcMode || 'hybrid'}\`)  `,
    `> **Files Scanned:** ${target.filesScanned ?? 1} | **Rules Evaluated:** ${summary.totalRulesEvaluated}`,
    ``,
    `## Executive Scorecard`,
    ``,
    `| Metric | Value |`,
    `| :--- | :--- |`,
    `| **Hardening Score** | **${summary.hardeningScore} / 100** |`,
    `| **PQC Readiness Score** | **${summary.pqcReadinessScore} / 100** |`,
    `| **HNDL Quantum Risk** | \`${summary.hndlRiskLevel}\` (Mosca Overall: \`${mosca.overallRisk || 'LOW'}\`, Deficit: \`${moscaMetrics.signedDelta}\`, First Break: \`${moscaMetrics.firstBreakYear ?? 'N/A'}\`) |`,
    `| **Findings** | CRITICAL: **${summary.bySeverity.CRITICAL || 0}** · HIGH: **${summary.bySeverity.HIGH || 0}** · MEDIUM: **${summary.bySeverity.MEDIUM || 0}** · LOW: **${summary.bySeverity.LOW || 0}** |`,
    `| **CVEs Flagged** | ${summary.cvesFlagged.length > 0 ? summary.cvesFlagged.map((c) => `\`${c}\``).join(', ') : 'None'} |`,
    ``,
  ];

  if (pqcHndlRadar) {
    lines.push(
      `## PQC-HNDL-RADAR Diagnostics`,
      ``,
      `| Check | Status |`,
      `| :--- | :--- |`,
      `| Listener vs \`sqlnet.ora\` Parity Drift | ${pqcHndlRadar.listenerSqlnetParityDrift ? 'FAIL (CRITICAL)' : 'PASS'} |`,
      `| TLS 1.2 Classical ECDHE Downgrade | ${pqcHndlRadar.tls12DowngradeDetected ? 'FAIL (CRITICAL)' : 'PASS'} |`,
      `| False NNE Diffie-Hellman Quantum Safety | ${pqcHndlRadar.falseNneQuantumSafetyDetected ? 'FAIL (HIGH)' : 'PASS'} |`,
      `| Deprecated \`SSL_*\` / DB-Server \`WALLET_LOCATION\` | ${pqcHndlRadar.deprecatedSslDirectivesDetected ? 'FAIL (HIGH)' : 'PASS'} |`,
      `| Missing \`TLS_KEY_EXCHANGE_GROUPS=(hybrid,ml-kem)\` | ${pqcHndlRadar.missingMlKemGroupsDetected ? 'FAIL (CRITICAL)' : 'PASS'} |`,
      `| Legacy \`AES128\` / \`AES196\` / \`3DES\` TDE | ${pqcHndlRadar.legacyTdeDetected ? 'FAIL (HIGH)' : 'PASS'} |`,
      `| Legacy \`10G\` Password Verifiers | ${pqcHndlRadar.legacy10gVerifiersDetected ? 'FAIL (CRITICAL)' : 'PASS'} |`,
      ``
    );
  }

  if (findings.length === 0) {
    lines.push(`## Findings`, ``, `All ${summary.totalRulesEvaluated} evaluated controls passed with zero findings.`);
  } else {
    lines.push(
      `## Findings (${findings.length})`,
      ``,
      `| Severity | Rule ID | Category | Location | Title & Remediation |`,
      `| :--- | :--- | :--- | :--- | :--- |`
    );
    for (const f of findings) {
      const safeTitle = String(f.title || f.ruleId).replace(/\|/g, '\\|');
      const safeRem = String(f.remediation || '').replace(/\|/g, '\\|');
      lines.push(
        `| **${f.severity}** | \`${f.ruleId}\` | \`${f.category || 'ORACLE'}\` | \`${f.file || 'inline-config'}:${f.line || 1}\` | **${safeTitle}**<br/>${safeRem} |`
      );
    }
  }

  lines.push(
    ``,
    `---`,
    `*Published under Apache-2.0 by ${PACKAGE_AUTHOR}.*`
  );
  return `${lines.join('\n')}\n`;
}

/**
 * Format an audit or attack-path result as a valid SARIF 2.1.0 document for GitHub Code Scanning,
 * including SARIF 2.1.0 codeFlows when attack-path hops are present.
 * @param {object} result
 * @returns {object}
 */
export function formatSarif210(result) {
  const { findings, artifacts, timestamp } = normalizeReportResult(result);
  const ruleIndexMap = new Map();
  const sarifRules = AUDIT_RULES.map((rule, idx) => {
    ruleIndexMap.set(rule.id, idx);
    const { level, score } = severityToSarif(rule.severity);
    return {
      id: rule.id,
      name: rule.id.replace(/-/g, ''),
      shortDescription: {
        text: rule.title,
      },
      fullDescription: {
        text: rule.description,
      },
      helpUri: `${REPO_URL}#rule-catalog`,
      help: {
        text: `Remediation: ${rule.remediation}`,
        markdown: `**Category:** \`${rule.category}\`  \n**Severity:** \`${rule.severity}\`  \n**Frameworks:** ${(rule.frameworks || []).join(', ')}  \n\n### Remediation\n${rule.remediation}`,
      },
      defaultConfiguration: {
        level,
      },
      properties: {
        tags: ['security', 'oracle', String(rule.category).toLowerCase(), ...(rule.frameworks || []), ...(rule.cves || [])],
        precision: 'high',
        'security-severity': score,
      },
    };
  });

  // Extract optional attack-path codeFlows emitted by pathfinderGraph.mjs
  const pathCodeFlows = Array.isArray(artifacts?.shortestPaths)
    ? artifacts.shortestPaths.map((p) => p.sarifCodeFlow).filter(Boolean)
    : [];

  const sarifResults = findings.map((f) => {
    const { level } = severityToSarif(f.severity);
    const fingerprint = crypto
      .createHash('sha256')
      .update(`${f.ruleId}:${f.file}:${f.line}:${f.evidence}`)
      .digest('hex')
      .slice(0, 32);

    const codeFlows = [];
    if (f.sarifCodeFlow) {
      codeFlows.push(f.sarifCodeFlow);
    } else if (String(f.ruleId || '').startsWith('PATH-') && pathCodeFlows.length > 0) {
      codeFlows.push(...pathCodeFlows);
    }

    // SARIF 2.1.0 §3.27.5: only emit ruleIndex when ruleId exists in driver.rules (never default to 0)
    const knownRuleIndex = ruleIndexMap.has(f.ruleId) ? ruleIndexMap.get(f.ruleId) : undefined;

    return {
      ruleId: f.ruleId,
      ...(knownRuleIndex !== undefined ? { ruleIndex: knownRuleIndex } : {}),
      level,
      message: {
        text: `${f.title}. Evidence: ${f.evidence}. Remediation: ${f.remediation}`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: String(f.file || 'inline-config').replace(/^\/+/, ''),
            },
            region: {
              startLine: Math.max(1, Number(f.line) || 1),
            },
          },
        },
      ],
      ...(codeFlows.length > 0 ? { codeFlows } : {}),
      partialFingerprints: {
        primaryLocationLineHash: fingerprint,
      },
      properties: {
        category: f.category,
        severity: f.severity,
        cves: f.cves || [],
        frameworks: f.frameworks || [],
        pqcImpact: f.pqcImpact || 'NONE',
      },
    };
  });

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: PACKAGE_NAME,
            version: PACKAGE_VERSION,
            organization: PACKAGE_AUTHOR,
            informationUri: REPO_URL,
            rules: sarifRules,
          },
        },
        invocations: [
          {
            executionSuccessful: true,
            endTimeUtc: timestamp,
          },
        ],
        results: sarifResults,
      },
    ],
  };
}

/**
 * Format an audit result as a strict CycloneDX 1.6 Cryptographic Bill of Materials (DB-CBOM)
 * compliant with `bom-1.6.schema.json` (zero non-schema root properties; valid `bom-ref` algorithm
 * links on protocol cipherSuites; complete 4-plane Mosca HNDL & audit scores in `metadata.component.properties`).
 * @param {object} result
 * @param {{ shelfLifeYears?: number, crqcHorizonYear?: number }} [options]
 * @returns {object}
 */
export function formatCycloneDx16Cbom(result, options = {}) {
  const { target, summary, pqcHndlRadar, timestamp } = normalizeReportResult(result);
  const detected = pqcHndlRadar?.detectedAlgorithms || [];
  const mosca = computeMoscaHndlScore(result, options);
  const moscaMetrics = resolveMoscaDisplayMetrics(mosca);
  let quantumVulnerableCount = 0;
  let pqcReadyCount = 0;

  // Pre-assign stable bom-refs so protocol cipherSuites can reference real algorithm bom-refs
  const assetRefs = detected.map((asset, idx) => ({
    asset,
    bomRef: `crypto-asset-${idx + 1}-${String(asset.name || 'asset').toLowerCase().replace(/[^a-z0-9]+/g, '-')}`,
  }));
  const algoRefByNormalizedName = new Map();
  for (const { asset, bomRef } of assetRefs) {
    if ((asset.assetType || 'algorithm') === 'algorithm') {
      algoRefByNormalizedName.set(String(asset.name || '').toLowerCase(), bomRef);
    }
  }

  const extraAlgorithmComponents = [];
  const resolveCipherSuiteAlgorithmRefs = (cipherSuiteName) => {
    const lower = String(cipherSuiteName || '').toLowerCase();
    const matchedRefs = [];
    for (const [algoName, ref] of algoRefByNormalizedName.entries()) {
      if (algoName && (lower.includes(algoName) || algoName.includes(lower))) {
        matchedRefs.push(ref);
      }
    }
    if (matchedRefs.length > 0) return matchedRefs;
    const synthesizedRef = `crypto-algo-suite-${lower.replace(/[^a-z0-9]+/g, '-')}`;
    if (!algoRefByNormalizedName.has(lower)) {
      algoRefByNormalizedName.set(lower, synthesizedRef);
      const isAes256 = /aes_256|aes256|chacha20/i.test(lower);
      extraAlgorithmComponents.push({
        type: 'cryptographic-asset',
        'bom-ref': synthesizedRef,
        name: String(cipherSuiteName),
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: {
            primitive: /gcm|poly1305/i.test(lower) ? 'ae' : 'block-cipher',
            parameterSetIdentifier: isAes256 ? '256' : '128',
            cryptoFunctions: ['encrypt', 'decrypt', 'tag'],
            classicalSecurityLevel: isAes256 ? 256 : 128,
            nistQuantumSecurityLevel: isAes256 ? 5 : 1,
          },
        },
      });
    }
    return [synthesizedRef];
  };

  const components = assetRefs.map(({ asset, bomRef }) => {
    if (asset.quantumSafe) pqcReadyCount += 1;
    else quantumVulnerableCount += 1;

    const cryptoProperties = {
      assetType: asset.assetType || 'algorithm',
    };

    if ((asset.assetType || 'algorithm') === 'algorithm') {
      cryptoProperties.algorithmProperties = {
        primitive: asset.primitive || 'other',
        parameterSetIdentifier: String(asset.parameterSetIdentifier || ''),
        ...(asset.mode ? { mode: asset.mode } : {}),
        cryptoFunctions: asset.cryptoFunctions || ['other'],
        classicalSecurityLevel: asset.classicalSecurityLevel ?? 0,
        nistQuantumSecurityLevel: asset.nistQuantumSecurityLevel ?? 0,
      };
      if (asset.oid) {
        cryptoProperties.oid = asset.oid;
      }
    } else if (asset.assetType === 'protocol') {
      cryptoProperties.protocolProperties = {
        type: asset.protocolType || 'tls',
        version: asset.protocolVersion || '1.3',
        cipherSuites: (asset.cipherSuites || []).map((cs) => ({
          name: cs,
          algorithms: resolveCipherSuiteAlgorithmRefs(cs),
        })),
      };
    } else if (asset.assetType === 'related-crypto-material') {
      cryptoProperties.relatedCryptoMaterialProperties = {
        type: asset.materialType || 'secret-key',
        state: 'active',
        securedBy: {
          mechanism: asset.kmsProvider || 'HSM',
        },
      };
    }

    return {
      type: 'cryptographic-asset',
      'bom-ref': bomRef,
      name: asset.name,
      cryptoProperties,
      evidence: {
        occurrences: [
          {
            location: asset.file || 'oracle-config',
          },
        ],
      },
      properties: [
        { name: 'syzygy:quantumSafe', value: String(Boolean(asset.quantumSafe)) },
        { name: 'syzygy:oracleVersion', value: String(target.version || '19c') },
        { name: 'syzygy:topology', value: String(target.topology || 'onprem-linux') },
      ],
    };
  });

  const allComponents = [...components, ...extraAlgorithmComponents];

  const vulnerabilities = (summary.cvesFlagged || []).map((cveId) => {
    const info = ORACLE_CVE_REGISTRY[cveId];
    return {
      id: cveId,
      source: {
        name: 'Oracle CPU / CSPU / NVD',
        url: `https://nvd.nist.gov/vuln/detail/${cveId}`,
      },
      ratings: [
        {
          score: info?.cvss ?? 7.5,
          severity: String(info?.severity || 'HIGH').toLowerCase(),
          method: 'CVSSv31',
        },
      ],
      description: info?.summary || `Oracle security vulnerability ${cveId}`,
      recommendation: info?.remediation || 'Apply latest Oracle Release Update, Dec 2026 CSPU, and hardening controls.',
    };
  });

  const auditAndMoscaProperties = [
    { name: 'syzygy:audit:hardeningScore', value: String(summary.hardeningScore ?? 100) },
    { name: 'syzygy:audit:quantumReadinessScore', value: String(summary.pqcReadinessScore ?? 100) },
    { name: 'syzygy:audit:hndlRiskLevel', value: String(summary.hndlRiskLevel || 'LOW') },
    { name: 'syzygy:audit:quantumVulnerableCount', value: String(quantumVulnerableCount) },
    { name: 'syzygy:audit:pqcReadyCount', value: String(pqcReadyCount) },
    { name: 'syzygy:audit:findingsCount', value: String(summary.findingsCount ?? 0) },
    { name: 'syzygy:mosca:overallRisk', value: String(mosca.overallRisk || 'LOW') },
    { name: 'syzygy:mosca:deficitYears', value: String(moscaMetrics.deficitYears) },
    { name: 'syzygy:mosca:maxDeltaYears', value: String(moscaMetrics.deficitYears) },
    { name: 'syzygy:mosca:firstBreakYear', value: moscaMetrics.firstBreakYear !== null ? String(moscaMetrics.firstBreakYear) : 'N/A' },
    { name: 'syzygy:mosca:mandatoryCutoverDate', value: String(mosca.mandatoryCutoverDate || 'N/A') },
    { name: 'syzygy:mosca:planesEvaluated', value: 'wire,pkiAuth,tdeLive,backupArchive' },
    { name: 'syzygy:mosca:wireStatus', value: String(mosca.planes?.wire?.status || 'PROTECTED') },
    { name: 'syzygy:mosca:pkiAuthStatus', value: String(mosca.planes?.pkiAuth?.status || 'PROTECTED') },
    { name: 'syzygy:mosca:tdeLiveStatus', value: String(mosca.planes?.tdeLive?.status || 'PROTECTED') },
    { name: 'syzygy:mosca:backupArchiveStatus', value: String(mosca.planes?.backupArchive?.status || 'PROTECTED') },
  ];

  return {
    $schema: 'http://cyclonedx.org/schema/bom-1.6.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp,
      tools: {
        components: [
          {
            type: 'application',
            name: PACKAGE_NAME,
            version: PACKAGE_VERSION,
            author: PACKAGE_AUTHOR,
            licenses: [{ license: { id: 'Apache-2.0' } }],
            externalReferences: [{ type: 'vcs', url: REPO_URL }],
          },
        ],
      },
      component: {
        type: 'data',
        'bom-ref': `oracle-db-${target.version || '19c'}-${target.topology || 'onprem-linux'}`,
        name: `oracle-database-${target.version || '19c'}`,
        version: String(target.version || '19c'),
        properties: [
          { name: 'syzygy:deploymentTopology', value: String(target.topology || 'onprem-linux') },
          { name: 'syzygy:pqcMode', value: String(target.pqcMode || 'hybrid') },
          { name: 'syzygy:filesScanned', value: String(target.filesScanned ?? 0) },
          { name: 'syzygy:ruleCount', value: String(AUDIT_RULES.length) },
          ...auditAndMoscaProperties,
        ],
      },
      properties: auditAndMoscaProperties,
    },
    components: allComponents,
    ...(vulnerabilities.length > 0 ? { vulnerabilities } : {}),
  };
}
