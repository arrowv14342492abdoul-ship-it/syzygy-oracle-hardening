#!/usr/bin/env node
/* SYZYGY_W87_LICENSE_PLG_HOOK */
import {
  resolveSyzygyLicense as __syzResolveLic,
  verifySyzygyLicenseOffline as __syzVerifyLic,
  formatCiAttestationBadge as __syzFmtBadge,
  emitProUpgradeCta as __syzEmitCta,
} from './_syzygyLicenseClient.mjs';
try {
  const __syzArgv = process.argv.slice(2);
  const __syzFmtIdx = __syzArgv.indexOf('--format');
  const __syzFmtNext = __syzFmtIdx >= 0 ? String(__syzArgv[__syzFmtIdx + 1] || '').toLowerCase() : '';
  const __syzJson =
    __syzArgv.includes('--json') ||
    __syzArgv.includes('--sarif') ||
    __syzArgv[0] === 'cbom' ||
    __syzArgv[0] === 'receipt' ||
    __syzArgv[0] === 'sign-receipt' ||
    __syzArgv[0] === 'verify-receipt' ||
    __syzArgv[0] === 'disclose' ||
    __syzArgv[0] === 'verify-disclosure' ||
    ['json', 'sarif', 'sarif-2.1.0', 'cbom', 'cyclonedx'].includes(__syzFmtNext) ||
    __syzArgv.some((a) => /^--format=(?:json|sarif|sarif-2\.1\.0|cbom|cyclonedx)$/i.test(a));
  const __syzQuiet = __syzArgv.includes('--quiet') || process.env.SYZYGY_QUIET === '1';
  const __syzLic = __syzResolveLic(__syzArgv, process.env);
  if (__syzLic.present && __syzLic.certificate) {
    const __syzV = __syzVerifyLic(__syzLic.certificate, { crlObj: __syzLic.crl, env: process.env });
    const __syzBadge = __syzFmtBadge(__syzV);
    if (__syzBadge && !__syzJson && !__syzQuiet) process.stderr.write(`${__syzBadge}\n`);
  }
  process.on('exit', (code) => {
    try {
      __syzEmitCta({ pkgSlug: 'oracle-hardening', starterSkuId: 'syz-oracle-pqc-starter-mo', priceLabel: '€299/mo', cliffSlug: 'cnsa2-cra-nis2-jan1', quiet: __syzQuiet, jsonMode: __syzJson, exitCode: typeof code === 'number' ? code : 0 });
    } catch {}
  });
} catch {}
/* END_SYZYGY_W87_LICENSE_PLG_HOOK */
/**
 * @fileoverview Executable CLI for @syzygy-pqc/oracle-hardening v3.1.0.
 * Zero external dependencies — pure Node.js (>=22) ESM built-ins only.
 *
 * 17 Canonical Subcommands (7 preserved v2.0 + 10 v3.0 pillar verbs) + thin aliases:
 *   v2.0: audit, generate, pqc-check, cbom, emergency, collect-sql, list-rules
 *   v3.0: probe, airbag, trust-scan, receipt, attack-path, ai-shield, parity,
 *         migrate-rds-custom, ransom-audit, simulate
 *   Aliases: wallet-audit, sign-receipt, verify-receipt, disclose, verify-disclosure,
 *            cbac-audit, sqlfw-forge, mle-audit, policy-sat, tde-lineage, fence, pqc-interop
 *
 * Exit codes (uniform across all subcommands):
 *   0  Success (or findings below --fail-on threshold / valid cryptographic receipt or proof)
 *   1  Invalid arguments, IO error, or runtime error
 *   2  Findings >= --fail-on severity threshold OR cryptographic receipt/disclosure verification failed
 *
 * Copyright 2026 Syzygy Holdings B.V. (Standalone EU Entity) & Syzygy Defense, Inc. (Standalone US Entity).
 * Licensed under the Apache License, Version 2.0.
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  PACKAGE_NAME,
  PACKAGE_VERSION,
  PACKAGE_AUTHOR,
  ORACLE_VERSIONS,
  DEPLOYMENT_TOPOLOGIES,
  auditDirectory,
  exceedsFailThreshold,
  listRules,
  generateHardeningPack,
  generateEmergencyPlaybook,
  generateReadOnlyCollectorSql,
  formatTextReport,
  formatMarkdownReport,
  formatSarif210,
  formatCycloneDx16Cbom,
  runLiveWireProbe,
  compileLegacyAirbag,
  compileFips1403WalletMigration,
  inspectPkcs12Wallet,
  scanTrustStores,
  signReceipt,
  verifyReceipt,
  createSelectiveDisclosure,
  verifySelectiveDisclosure,
  scanRepoOracleDrivers,
  evaluatePqcInteropMatrix,
  runAttackPathAnalysis,
  analyzeCbacAndInheritHijacks,
  exportAttackGraphFormat,
  runAiAgentShieldAudit,
  runCrossTopologyParity,
  analyzeTdeGroverLineage,
  evaluateSovereignMeshFence,
  compileRdsCustomMigration,
  auditRansomBreakerV3,
  simulateHardeningBlastRadius,
} from '../src/index.mjs';

const HELP_TEXT = `${PACKAGE_NAME} v${PACKAGE_VERSION}
Zero-dependency Post-Quantum, Multi-Cloud & AI Oracle Database (11g–26ai) Security CLI
${PACKAGE_AUTHOR} | Apache-2.0 License
7 Versions · 20 Topologies · 179 Rules · 15 Verified CVEs · 14 Compliance Frameworks

USAGE:
  syzygy-oracle-hardening <subcommand> [path|target] [options]

CORE SUBCOMMANDS (7):
  audit [path]          Run full 179-rule Oracle security & PQC audit (default path: .)
  generate              Compile TOPO-GUARD 7V x 20T hardening pack + SHA-512/SHA3-512 manifest
  pqc-check [path]      Run focused PQC-HNDL-RADAR scan (ML-KEM, TLS 1.2, NNE, TDE, 10G, CSPU)
  cbom [path]           Emit CycloneDX 1.6 DB-CBOM with cryptoProperties & 4-plane Mosca HNDL
  emergency             Generate topology-safe RANSOM-BREAKER v3 containment & WORM PITR playbook
  collect-sql           Emit 100% read-only SQL*Plus/SQLcl JSON collector v3 (zero ORA-00942)
  list-rules            List all 179 deterministic audit rules across 12 categories

V3.0 PILLAR SUBCOMMANDS (10):
  probe <target>        Live non-destructive RFC 8446 ML-KEM HRR, 2-seg MSS, ezTLS, safe XDB & ORDS/MCP prober
  airbag                Compile LEGACY-AIRBAG v3 CMAN 26ai / Sidecar ML-KEM-1024 bridge
  trust-scan <path>     Binary JKS/PKCS#12 trust-store (eMudhra CVE-2026-114820) & passwordless wallet audit
  receipt <action>      Dual-PQC/Ed25519 receipt & Merkle ZK disclosure (sign|verify|disclose|verify-disclosure)
  attack-path <path>    5-tier ORACLE-PATHFINDER Yen's K-shortest + Dinic Min-Cut & CBAC hijack solver
  ai-shield <path>      AI Vector/GraphRAG/Iceberg, DeepSec/MCP, SQL Firewall, MLE JS/Wasm & Policy-SAT audit
  parity <path>         Cross-topology parity diff, TDE Grover DAG (--target-fips140-3) & residency (--policy)
  migrate-rds-custom    AWS RDS Custom (March 31 2027 EOS) zero-trust & Sept 4 2026 licensing migration compiler
  ransom-audit <path>   ZDLRA Cyber Vault, IRE, H.A.R.D., ExaDB-C@C OpCtl & DORA Art. 11/12 clean-room prover
  simulate <path>       PREFLIGHT-BLASTSIM 3-wave canary simulator + polyglot Oracle driver interop (--apps)

THIN ALIASES:
  wallet-audit -> trust-scan | sign-receipt, verify-receipt, disclose, verify-disclosure -> receipt
  cbac-audit -> attack-path | sqlfw-forge, mle-audit, policy-sat -> ai-shield
  tde-lineage, fence -> parity | pqc-interop -> simulate

COMMON OPTIONS:
  --version, --oracle-version <ver>   Oracle version: ${Object.keys(ORACLE_VERSIONS).join(', ')} (or auto)
  --topology <topo>                   20 topologies: ${Object.keys(DEPLOYMENT_TOPOLOGIES).join(', ')}
  --pqc-mode <mode>                   hybrid | pure-ml-kem | classical-audit (default: hybrid)
  --format <fmt>                      text | json | markdown | sarif | cbom | mermaid | dot
  --out <path>                        Write output file (or directory for pack generators)
  --fail-on <sev>                     Exit code 2 if finding >= critical | high | medium | low | none
  --json                              Print JSON output to stdout
  -V, --cli-version                   Print CLI version
  -h, --help                          Show this help message
`;

/**
 * Parse argv into flags and positional arguments.
 * @param {string[]} argv
 */
function parseArgs(argv) {
  const flags = {};
  const positionals = [];

  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '-h' || token === '--help') {
      flags.help = true;
    } else if (token === '-V' || token === '--cli-version') {
      flags.cliVersion = true;
    } else if (token === '--json') {
      flags.json = true;
    } else if (token.startsWith('--')) {
      const eq = token.indexOf('=');
      if (eq !== -1) {
        flags[token.slice(2, eq)] = token.slice(eq + 1);
      } else {
        const key = token.slice(2);
        const next = argv[i + 1];
        if (next !== undefined && !next.startsWith('-')) {
          flags[key] = next;
          i += 1;
        } else {
          flags[key] = true;
        }
      }
    } else {
      positionals.push(token);
    }
  }

  return { flags, positionals };
}

function emitOutput(content, outPath) {
  if (outPath) {
    const resolved = path.resolve(outPath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(resolved, content, 'utf8');
    return resolved;
  }
  process.stdout.write(content.endsWith('\n') ? content : `${content}\n`);
  return null;
}

function readJsonFile(filePath, label) {
  if (!filePath) throw new Error(`Missing required ${label} JSON file path.`);
  const resolved = path.resolve(String(filePath));
  if (!fs.existsSync(resolved)) throw new Error(`${label} file not found: ${resolved}`);
  return JSON.parse(fs.readFileSync(resolved, 'utf8'));
}

function formatStandardOutput(result, format) {
  const fmt = String(format || 'text').toLowerCase();
  if (fmt === 'json') return `${JSON.stringify(result, null, 2)}\n`;
  if (fmt === 'markdown' || fmt === 'md') return formatMarkdownReport(result);
  if (fmt === 'sarif' || fmt === 'sarif-2.1.0') {
    return `${JSON.stringify(formatSarif210(result), null, 2)}\n`;
  }
  if (fmt === 'cbom' || fmt === 'cyclonedx') {
    return `${JSON.stringify(formatCycloneDx16Cbom(result), null, 2)}\n`;
  }
  if (fmt === 'mermaid' && result.artifacts?.mermaid) {
    return `${result.artifacts.mermaid}\n`;
  }
  if (fmt === 'text') return formatTextReport(result);
  throw new Error(
    `Unsupported --format "${format}". Expected: text, json, markdown, sarif, cbom, mermaid, or dot.`
  );
}

function handleReceiptAction(action, positionals, flags) {
  const outPath = typeof flags.out === 'string' ? flags.out : null;
  const act = String(action || '').toLowerCase();

  if (act === 'sign') {
    const reportPath = positionals[0];
    const artifact = readJsonFile(reportPath, 'report');
    const signed = signReceipt(artifact, {
      keyDir: typeof flags['key-dir'] === 'string' ? flags['key-dir'] : undefined,
      shelfLifeYears: flags['shelf-life-years'] ? Number(flags['shelf-life-years']) : undefined,
      crqcHorizonYear: flags['crqc-year'] ? Number(flags['crqc-year']) : undefined,
    });
    const receiptObj = signed.receipt || signed;
    const pubOut = typeof flags['pub-out'] === 'string' ? flags['pub-out'] : null;
    if (pubOut && signed.publicKeyBundle) {
      emitOutput(`${JSON.stringify(signed.publicKeyBundle, null, 2)}\n`, pubOut);
    }
    const merkleOut =
      typeof flags['merkle-out'] === 'string'
        ? flags['merkle-out']
        : outPath
          ? `${outPath}.merkle.private.json`
          : null;
    if (merkleOut && signed.merklePrivateState) {
      emitOutput(`${JSON.stringify(signed.merklePrivateState, null, 2)}\n`, merkleOut);
    }
    emitOutput(`${JSON.stringify(outPath ? receiptObj : signed, null, 2)}\n`, outPath);
    return 0;
  }

  if (act === 'verify') {
    const receiptPath = positionals[0];
    const receipt = readJsonFile(receiptPath, 'receipt');
    const artifact = readJsonFile(flags.artifact || positionals[1], '--artifact');
    const pubkey = readJsonFile(flags.pubkey || positionals[2], '--pubkey');
    const verdict = verifyReceipt(receipt, artifact, pubkey);
    emitOutput(`${JSON.stringify(verdict, null, 2)}\n`, outPath);
    return verdict.valid ? 0 : 2;
  }

  if (act === 'disclose') {
    const receiptPath = positionals[0];
    const receipt = readJsonFile(receiptPath, 'receipt');
    let merklePrivateState = null;
    if (typeof flags.merkle === 'string') {
      merklePrivateState = readJsonFile(flags.merkle, '--merkle');
    } else if (receiptPath && fs.existsSync(path.resolve(`${receiptPath}.merkle.private.json`))) {
      merklePrivateState = readJsonFile(`${receiptPath}.merkle.private.json`, 'merkle private state');
    }
    const rulesRaw = typeof flags.rules === 'string' ? flags.rules : '';
    const rules = rulesRaw
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const proof = createSelectiveDisclosure(receipt, merklePrivateState, {
      rules,
      redactEvidence: flags['redact-evidence'] !== 'false',
    });
    emitOutput(`${JSON.stringify(proof, null, 2)}\n`, outPath);
    return 0;
  }

  if (act === 'verify-disclosure') {
    const proofPath = positionals[0];
    const proof = readJsonFile(proofPath, 'disclosure proof');
    const pubkey = readJsonFile(flags.pubkey || positionals[1], '--pubkey');
    const verdict = verifySelectiveDisclosure(proof, pubkey);
    emitOutput(`${JSON.stringify(verdict, null, 2)}\n`, outPath);
    return verdict.valid ? 0 : 2;
  }

  throw new Error(
    `Unknown receipt action "${action}". Expected: sign, verify, disclose, or verify-disclosure.`
  );
}

async function main() {
  const rawArgs = process.argv.slice(2);

  if (
    rawArgs.length === 1 &&
    (rawArgs[0] === '--version' || rawArgs[0] === '-V' || rawArgs[0] === 'version')
  ) {
    process.stdout.write(`${PACKAGE_NAME} v${PACKAGE_VERSION}\n`);
    return 0;
  }

  if (
    rawArgs.length === 0 ||
    rawArgs[0] === '--help' ||
    rawArgs[0] === '-h' ||
    rawArgs[0] === 'help'
  ) {
    process.stdout.write(HELP_TEXT);
    return 0;
  }

  const subcommand = rawArgs[0];
  const { flags, positionals } = parseArgs(rawArgs.slice(1));

  if (flags.cliVersion) {
    process.stdout.write(`${PACKAGE_NAME} v${PACKAGE_VERSION}\n`);
    return 0;
  }
  if (flags.help) {
    process.stdout.write(HELP_TEXT);
    return 0;
  }

  const oracleVersion =
    typeof flags['oracle-version'] === 'string'
      ? flags['oracle-version']
      : typeof flags.version === 'string'
        ? flags.version
        : undefined;
  const topology = typeof flags.topology === 'string' ? flags.topology : undefined;
  const pqcMode = typeof flags['pqc-mode'] === 'string' ? flags['pqc-mode'] : 'hybrid';
  const outPath = typeof flags.out === 'string' ? flags.out : null;
  const failOn = typeof flags['fail-on'] === 'string' ? flags['fail-on'] : 'none';
  const format = flags.json ? 'json' : typeof flags.format === 'string' ? flags.format : 'text';

  switch (subcommand) {
    // =========================================================================
    // 7 Preserved v2.0 Subcommands
    // =========================================================================
    case 'audit': {
      const targetPath = positionals[0] || '.';
      const result = auditDirectory(targetPath, {
        version: oracleVersion || 'auto',
        topology: topology || 'auto',
        pqcMode,
      });
      const written = emitOutput(formatStandardOutput(result, format), outPath);
      if (written) {
        process.stdout.write(
          `Audit complete: ${result.summary.findingsCount} findings (Hardening=${result.summary.hardeningScore}/100, PQC=${result.summary.pqcReadinessScore}/100). Wrote ${written}\n`
        );
      }
      return exceedsFailThreshold(result, failOn) ? 2 : 0;
    }

    case 'pqc-check': {
      const targetPath = positionals[0] || '.';
      const result = auditDirectory(targetPath, {
        version: oracleVersion || 'auto',
        topology: topology || 'auto',
        pqcMode,
        categories: ['PQC-HNDL-RADAR'],
      });
      const written = emitOutput(formatStandardOutput(result, format), outPath);
      if (written) {
        process.stdout.write(
          `PQC-HNDL-RADAR complete: ${result.summary.findingsCount} PQC findings (PQC Readiness=${result.summary.pqcReadinessScore}/100, HNDL Risk=${result.summary.hndlRiskLevel}). Wrote ${written}\n`
        );
      }
      return exceedsFailThreshold(result, failOn) ? 2 : 0;
    }

    case 'cbom': {
      const targetPath = positionals[0] || '.';
      const result = auditDirectory(targetPath, {
        version: oracleVersion || 'auto',
        topology: topology || 'auto',
        pqcMode,
      });
      const cbom = formatCycloneDx16Cbom(result, {
        shelfLifeYears: flags['shelf-life-years'] ? Number(flags['shelf-life-years']) : undefined,
        crqcHorizonYear: flags['crqc-year'] ? Number(flags['crqc-year']) : undefined,
      });
      const written = emitOutput(`${JSON.stringify(cbom, null, 2)}\n`, outPath);
      if (written) {
        process.stdout.write(
          `CycloneDX 1.6 DB-CBOM generated (${cbom.components.length} cryptographic assets). Wrote ${written}\n`
        );
      }
      return 0;
    }

    case 'generate': {
      const pack = generateHardeningPack({
        version: oracleVersion || '19c',
        topology: topology || 'onprem-linux',
        pqcMode,
        dbName: typeof flags['db-name'] === 'string' ? flags['db-name'] : 'ORCL',
        listenerName: typeof flags.listener === 'string' ? flags.listener : 'LISTENER',
        walletRoot: typeof flags['wallet-root'] === 'string' ? flags['wallet-root'] : undefined,
        multiRegionDr: Boolean(flags['multi-region-dr']),
        outputDir: outPath,
      });
      if (flags.json || !outPath) {
        process.stdout.write(`${JSON.stringify(pack, null, 2)}\n`);
      } else {
        process.stdout.write(
          `TOPO-GUARD hardening pack generated for Oracle ${pack.version} on ${pack.topology} (${Object.keys(pack.files).length} files including SHA-512/SHA3-512 manifest.json) -> ${pack.writtenPath}\n`
        );
      }
      return 0;
    }

    case 'emergency': {
      const playbook = generateEmergencyPlaybook({
        version: oracleVersion || '19c',
        topology: topology || 'onprem-linux',
        dbName: typeof flags['db-name'] === 'string' ? flags['db-name'] : 'ORCL',
        outputDir: outPath,
      });
      if (flags.json || !outPath) {
        process.stdout.write(`${JSON.stringify(playbook, null, 2)}\n`);
      } else {
        process.stdout.write(
          `RANSOM-BREAKER v3 emergency containment playbook generated for Oracle ${playbook.version} on ${playbook.topology} (${Object.keys(playbook.files).length} files) -> ${playbook.writtenPath}\n`
        );
      }
      return 0;
    }

    case 'collect-sql': {
      const collector = generateReadOnlyCollectorSql({
        version: oracleVersion || '19c',
        topology: topology || 'onprem-linux',
        allowWalletView: Boolean(flags['allow-wallet-view']),
        rowCap: flags['row-cap'] ? Number(flags['row-cap']) : undefined,
        outputFile: outPath,
      });
      if (outPath) {
        process.stdout.write(
          `100% read-only Oracle ${collector.version} (${collector.topology}) JSON collector v3 written to ${path.resolve(outPath)}\n`
        );
      } else {
        process.stdout.write(collector.sql);
      }
      return 0;
    }

    case 'list-rules': {
      const rules = listRules({
        category: typeof flags.category === 'string' ? flags.category : undefined,
        severity: typeof flags.severity === 'string' ? flags.severity : undefined,
      });
      if (flags.json || flags.format === 'json') {
        process.stdout.write(`${JSON.stringify(rules, null, 2)}\n`);
      } else {
        for (const r of rules) {
          process.stdout.write(`[${r.severity.padEnd(8)}] ${r.id} (${r.category}) - ${r.title}\n`);
        }
        process.stdout.write(`\nTotal rules: ${rules.length}\n`);
      }
      return 0;
    }

    // =========================================================================
    // 10 Canonical v3.0 Pillar Subcommands + Thin Aliases
    // =========================================================================
    case 'probe': {
      const targets = positionals.length > 0 ? positionals : typeof flags.target === 'string' ? [flags.target] : [];
      if (targets.length === 0 && !flags['ords-mcp']) {
        throw new Error('probe requires at least one <host:port> or --ords-mcp <url> target.');
      }
      const report = await runLiveWireProbe(targets.length > 0 ? targets : [flags['ords-mcp']], {
        tlsPqc: flags['tls-pqc'] !== 'false',
        mtu: Boolean(flags.mtu),
        tns: Boolean(flags.tns),
        xdbSafe: Boolean(flags['xdb-safe']),
        service: typeof flags.service === 'string' ? flags.service : undefined,
        ordsMcp: typeof flags['ords-mcp'] === 'string' ? flags['ords-mcp'] : undefined,
        maxTargets: flags['max-targets'] ? Number(flags['max-targets']) : 16,
        timeoutMs: flags['timeout-ms'] ? Number(flags['timeout-ms']) : 4000,
        rateMs: flags['rate-ms'] ? Number(flags['rate-ms']) : 150,
      });
      emitOutput(formatStandardOutput(report, format), outPath);
      return exceedsFailThreshold(report, failOn) ? 2 : 0;
    }

    case 'airbag': {
      const legacyVersion =
        typeof flags['legacy-version'] === 'string'
          ? flags['legacy-version']
          : oracleVersion && ['11g', '12c', '18c', '21c'].includes(oracleVersion)
            ? oracleVersion
            : '11g';
      const allowedCidrs =
        typeof flags.cidr === 'string'
          ? flags.cidr.split(',').map((s) => s.trim()).filter(Boolean)
          : undefined;
      const result = compileLegacyAirbag({
        legacyVersion,
        mode: typeof flags.mode === 'string' ? flags.mode : 'cman',
        targetHost: typeof flags['target-host'] === 'string' ? flags['target-host'] : '127.0.0.1',
        targetPort: flags['target-port'] ? Number(flags['target-port']) : undefined,
        listenPort: flags['listen-port'] ? Number(flags['listen-port']) : 2484,
        pqcMode: pqcMode === 'pure-ml-kem' ? 'pure-ml-kem' : 'hybrid',
        allowedCidrs,
        walletDir: typeof flags['wallet-dir'] === 'string' ? flags['wallet-dir'] : undefined,
        outDir: outPath || undefined,
      });
      if (flags.json || !outPath) {
        process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
      } else {
        process.stdout.write(`LEGACY-AIRBAG v3 (${legacyVersion}) written to ${path.resolve(outPath)}\n`);
      }
      return 0;
    }

    case 'wallet-audit':
    case 'trust-scan': {
      const targetPath = positionals[0] || '.';
      const isWalletOnly = subcommand === 'wallet-audit' || String(targetPath).toLowerCase().endsWith('.p12');
      let result;
      if (isWalletOnly) {
        result = inspectPkcs12Wallet(targetPath, { envelope: true });
        if (typeof flags['emit-migration'] === 'string') {
          compileFips1403WalletMigration(result.artifacts?.wallet || result, {
            version: oracleVersion || '19c',
            topology: topology || 'onprem-linux',
            outDir: flags['emit-migration'],
          });
        }
      } else {
        result = scanTrustStores(targetPath, {
          keystorePassEnv: typeof flags['keystore-pass-env'] === 'string' ? flags['keystore-pass-env'] : undefined,
          allowDefaultCacertsPassword: Boolean(flags['allow-default-cacerts-password']),
          pinFile: typeof flags['pin-file'] === 'string' ? flags['pin-file'] : undefined,
          orapkiDisplayFile: typeof flags['orapki-display'] === 'string' ? flags['orapki-display'] : undefined,
        });
      }
      emitOutput(formatStandardOutput(result, format), outPath);
      return exceedsFailThreshold(result, failOn) ? 2 : 0;
    }

    case 'receipt': {
      const action = positionals[0];
      return handleReceiptAction(action, positionals.slice(1), flags);
    }
    case 'sign-receipt':
      return handleReceiptAction('sign', positionals, flags);
    case 'verify-receipt':
      return handleReceiptAction('verify', positionals, flags);
    case 'disclose':
      return handleReceiptAction('disclose', positionals, flags);
    case 'verify-disclosure':
      return handleReceiptAction('verify-disclosure', positionals, flags);

    case 'cbac-audit':
    case 'attack-path': {
      const targetPath = positionals[0] || '.';
      const opts = {
        version: oracleVersion,
        topology,
        maxK: flags['max-k'] ? Number(flags['max-k']) : 5,
        allowCutUsed: Boolean(flags['allow-cut-used']),
      };
      const result =
        subcommand === 'cbac-audit'
          ? analyzeCbacAndInheritHijacks(targetPath, opts)
          : runAttackPathAnalysis(targetPath, opts);

      if (typeof flags['emit-sql'] === 'string') {
        const sql =
          result.artifacts?.remediationSql ||
          result.artifacts?.safeRevokeInheritSql ||
          '-- No remediation SQL emitted.\n';
        emitOutput(sql, flags['emit-sql']);
      }
      const rendered =
        format === 'mermaid' || format === 'dot'
          ? exportAttackGraphFormat(result, format)
          : formatStandardOutput(result, format);
      emitOutput(rendered, outPath);
      return exceedsFailThreshold(result, failOn) ? 2 : 0;
    }

    case 'sqlfw-forge':
    case 'mle-audit':
    case 'policy-sat':
    case 'ai-shield': {
      const targetPath = positionals[0] || '.';
      const moduleMode =
        subcommand === 'sqlfw-forge'
          ? 'sqlfw'
          : subcommand === 'mle-audit'
            ? 'mle'
            : subcommand === 'policy-sat'
              ? 'sidechan'
              : typeof flags.module === 'string'
                ? flags.module
                : 'all';
      const result = runAiAgentShieldAudit(targetPath, {
        version: oracleVersion,
        topology,
        module: moduleMode,
        includeVectorCanaries: Boolean(flags['include-vector-canaries']),
        canarySeed: typeof flags['canary-seed'] === 'string' ? flags['canary-seed'] : undefined,
        experimentalPolicySat: Boolean(flags['experimental-policy-sat']),
        maxTables: flags['max-tables'] ? Number(flags['max-tables']) : 500,
        appUser: typeof flags['app-user'] === 'string' ? flags['app-user'] : undefined,
        allowJs: Boolean(flags['allow-js']),
      });
      if (typeof flags['emit-sql'] === 'string' && result.artifacts?.remediationSql) {
        emitOutput(result.artifacts.remediationSql, flags['emit-sql']);
      }
      emitOutput(formatStandardOutput(result, format), outPath);
      return exceedsFailThreshold(result, failOn) ? 2 : 0;
    }

    case 'tde-lineage':
    case 'fence':
    case 'parity': {
      const targetPath = positionals[0] || '.';
      let result;
      if (subcommand === 'tde-lineage' || flags['target-fips140-3']) {
        result = analyzeTdeGroverLineage(targetPath, {
          version: oracleVersion,
          topology,
          targetFips140_3: true,
          allowWalletView: Boolean(flags['allow-wallet-view']),
        });
      } else if (subcommand === 'fence' || typeof flags.policy === 'string') {
        result = evaluateSovereignMeshFence(targetPath, flags.policy || null, {
          simulateN1Failover: Boolean(flags['simulate-n1-failover']),
        });
      } else {
        result = runCrossTopologyParity(targetPath, {
          wireReport: typeof flags['wire-report'] === 'string' ? flags['wire-report'] : null,
          allowWalletView: Boolean(flags['allow-wallet-view']),
          containmentMode: Boolean(flags['containment-mode']),
        });
      }
      emitOutput(formatStandardOutput(result, format), outPath);
      return exceedsFailThreshold(result, failOn) ? 2 : 0;
    }

    case 'migrate-rds-custom': {
      const sourcePath = positionals[0] || {};
      const result = compileRdsCustomMigration(sourcePath, {
        target: typeof flags.target === 'string' ? flags.target : 'oracle-db-at-aws-exadb',
        edition: typeof flags.edition === 'string' ? flags.edition : 'ee',
        vcpus: flags.vcpus ? Number(flags.vcpus) : undefined,
        instanceType: typeof flags['instance-type'] === 'string' ? flags['instance-type'] : undefined,
        threadsPerCore: flags['threads-per-core'] ? Number(flags['threads-per-core']) : undefined,
        multiAz: Boolean(flags['multi-az']),
        multiRegionDr: Boolean(flags['multi-region-dr']),
        dbName: typeof flags['db-name'] === 'string' ? flags['db-name'] : undefined,
        awsRegion: typeof flags['aws-region'] === 'string' ? flags['aws-region'] : undefined,
        outputDir: outPath,
      });
      if (flags.json || !outPath) {
        process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
      } else {
        process.stdout.write(
          `RDS Custom 2027 migration blueprint (${result.summary.target}, ${result.summary.artifactCount} files) written to ${path.resolve(outPath)}\n`
        );
      }
      return exceedsFailThreshold(result, failOn) ? 2 : 0;
    }

    case 'ransom-audit': {
      const vaultPath = positionals[0] || {};
      const result = auditRansomBreakerV3(vaultPath, {
        topology: topology || 'zdlra-cyber-vault',
        doraProof: Boolean(flags['dora-proof']),
        dbName: typeof flags['db-name'] === 'string' ? flags['db-name'] : undefined,
        outputDir: typeof flags['emit-pack'] === 'string' ? flags['emit-pack'] : null,
      });
      emitOutput(formatStandardOutput(result, format), outPath);
      return exceedsFailThreshold(result, failOn) ? 2 : 0;
    }

    case 'pqc-interop':
    case 'simulate': {
      if (subcommand === 'pqc-interop') {
        const appsPath = typeof flags.apps === 'string' ? flags.apps : positionals[0] || '.';
        const inv = scanRepoOracleDrivers(appsPath);
        const result = await evaluatePqcInteropMatrix(inv, {
          target: typeof flags.target === 'string' ? flags.target : undefined,
          pqcMode: pqcMode === 'pure-ml-kem' ? 'pure-ml-kem' : 'hybrid',
          certMode: typeof flags['cert-mode'] === 'string' ? flags['cert-mode'] : 'ml-dsa-87',
        });
        emitOutput(formatStandardOutput(result, format), outPath);
        return exceedsFailThreshold(result, failOn) ? 2 : 0;
      }
      const snapPath = positionals[0] || {};
      const result = simulateHardeningBlastRadius(snapPath, {
        version: oracleVersion,
        topology,
        appsDir: typeof flags.apps === 'string' ? flags.apps : null,
        ashWindow: typeof flags['ash-window'] === 'string' ? flags['ash-window'] : null,
        usedPrivs: typeof flags['used-privs'] === 'string' ? flags['used-privs'] : null,
        emitCanaryWavesDir: typeof flags['emit-canary-waves'] === 'string' ? flags['emit-canary-waves'] : null,
      });
      emitOutput(formatStandardOutput(result, format), outPath);
      return exceedsFailThreshold(result, failOn) ? 2 : 0;
    }

    default:
      process.stderr.write(`Error: Unknown subcommand "${subcommand}". Run with --help for usage.\n`);
      return 1;
  }
}

main()
  .then((code) => process.exit(code))
  .catch((err) => {
    process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exit(1);
  });
