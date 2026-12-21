#!/usr/bin/env node
/**
 * @fileoverview Executable CLI for @syzygy-pqc/oracle-hardening v2.0.0.
 * Zero external dependencies — pure Node.js (>=18) ESM built-ins only.
 *
 * Subcommands:
 *   audit [path]      Full 69-rule deterministic Oracle security & PQC audit
 *   generate          Compile TOPO-GUARD version- & topology-exact hardening pack
 *   pqc-check [path]  Focused PQC-HNDL-RADAR detector (ML-KEM / TLS 1.3 / NNE / TDE)
 *   cbom [path]       Generate CycloneDX 1.6 DB-CBOM with cryptoProperties
 *   emergency         Generate topology-safe RANSOM-BREAKER containment & WORM RMAN PITR playbook
 *   collect-sql       Generate 100% read-only SQL*Plus / SQLcl JSON snapshot collector
 *
 * Exit codes:
 *   0  Success (or audit findings below --fail-on threshold)
 *   1  Invalid arguments or runtime error
 *   2  Audit or PQC-HNDL-RADAR findings exceeded --fail-on severity threshold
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
} from '../src/index.mjs';

const HELP_TEXT = `${PACKAGE_NAME} v${PACKAGE_VERSION}
Zero-dependency Post-Quantum & Multi-Cloud Oracle Database (11g–26ai) Security CLI
${PACKAGE_AUTHOR} | Apache-2.0 License

USAGE:
  syzygy-oracle-hardening <subcommand> [path] [options]

SUBCOMMANDS:
  audit [path]      Run full 69-rule Oracle hardening audit (default path: .)
  generate          Compile TOPO-GUARD hardening pack (SQL + IaC/ORA + SHA-512/SHA3-512 manifest)
  pqc-check [path]  Run focused PQC-HNDL-RADAR scan (drift, TLS 1.2, NNE DH, ML-KEM, TDE, 10G)
  cbom [path]       Emit CycloneDX 1.6 Cryptographic Bill of Materials (DB-CBOM)
  emergency         Generate RANSOM-BREAKER emergency containment & WORM RMAN PITR playbook
  collect-sql       Emit 100% read-only SQL*Plus / SQLcl JSON snapshot collector
  list-rules        List all 69 deterministic audit rules

OPTIONS:
  --version, --oracle-version <ver>   Oracle version: ${Object.keys(ORACLE_VERSIONS).join(', ')} (or auto)
  --topology <topo>                   Topology: ${Object.keys(DEPLOYMENT_TOPOLOGIES).join(', ')}
  --pqc-mode <mode>                   PQC mode: hybrid | pure-ml-kem | classical-audit (default: hybrid)
  --format <fmt>                      Output format: text | json | markdown | sarif | cbom
  --out <path>                        Write output file (or directory for generate/emergency)
  --fail-on <sev>                     Exit code 2 if finding >= critical | high | medium | low | none
  --db-name <name>                    Target database name for generated scripts (default: ORCL)
  --listener <name>                   Listener name for listener.ora (default: LISTENER)
  --wallet-root <dir>                 WALLET_ROOT path for generated configs
  --json                              Print JSON output to stdout
  -V, --cli-version                   Print CLI version
  -h, --help                          Show this help message

EXAMPLES:
  syzygy-oracle-hardening audit ./oracle-configs --version 19c --format sarif --out report.sarif --fail-on critical
  syzygy-oracle-hardening pqc-check ./network/admin --version 26ai --fail-on high
  syzygy-oracle-hardening generate --version 26ai --topology aws-rds-oracle --out ./hardening-pack
  syzygy-oracle-hardening cbom ./oracle-configs --out oracle-cbom-1.6.json
  syzygy-oracle-hardening emergency --version 19c --topology oci-autonomous --out ./ir-playbook
  syzygy-oracle-hardening collect-sql --version 23ai --topology exadata-exascale --out collector.sql
`;

/**
 * Parse argv into subcommand, positional arguments, and key-value flags.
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
        const key = token.slice(2, eq);
        const val = token.slice(eq + 1);
        flags[key] = val;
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

/**
 * Write text output to a file or stdout.
 */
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

/**
 * Format an audit result according to --format.
 */
function formatAuditOutput(result, format) {
  const fmt = String(format || 'text').toLowerCase();
  if (fmt === 'json') return `${JSON.stringify(result, null, 2)}\n`;
  if (fmt === 'markdown' || fmt === 'md') return formatMarkdownReport(result);
  if (fmt === 'sarif' || fmt === 'sarif-2.1.0') {
    return `${JSON.stringify(formatSarif210(result), null, 2)}\n`;
  }
  if (fmt === 'cbom' || fmt === 'cyclonedx') {
    return `${JSON.stringify(formatCycloneDx16Cbom(result), null, 2)}\n`;
  }
  if (fmt === 'text') return formatTextReport(result);
  throw new Error(
    `Unsupported --format "${format}". Expected: text, json, markdown, sarif, or cbom.`
  );
}

function main() {
  const rawArgs = process.argv.slice(2);

  // Top-level --version / -V / version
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

  switch (subcommand) {
    case 'audit': {
      const targetPath = positionals[0] || '.';
      const format = flags.json ? 'json' : flags.format || 'text';
      const result = auditDirectory(targetPath, {
        version: oracleVersion || 'auto',
        topology: topology || 'auto',
        pqcMode,
      });
      const rendered = formatAuditOutput(result, format);
      const written = emitOutput(rendered, outPath);
      if (written) {
        process.stdout.write(
          `Audit complete: ${result.summary.findingsCount} findings (Hardening=${result.summary.hardeningScore}/100, PQC=${result.summary.pqcReadinessScore}/100). Wrote ${written}\n`
        );
      }
      return exceedsFailThreshold(result, failOn) ? 2 : 0;
    }

    case 'pqc-check': {
      const targetPath = positionals[0] || '.';
      const format = flags.json ? 'json' : flags.format || 'text';
      const result = auditDirectory(targetPath, {
        version: oracleVersion || 'auto',
        topology: topology || 'auto',
        pqcMode,
        categories: ['PQC-HNDL-RADAR'],
      });
      const rendered = formatAuditOutput(result, format);
      const written = emitOutput(rendered, outPath);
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
      const cbom = formatCycloneDx16Cbom(result);
      const rendered = `${JSON.stringify(cbom, null, 2)}\n`;
      const written = emitOutput(rendered, outPath);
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
          `RANSOM-BREAKER emergency containment playbook generated for Oracle ${playbook.version} on ${playbook.topology} (${Object.keys(playbook.files).length} files) -> ${playbook.writtenPath}\n`
        );
      }
      return 0;
    }

    case 'collect-sql': {
      const collector = generateReadOnlyCollectorSql({
        version: oracleVersion || '19c',
        topology: topology || 'onprem-linux',
        outputFile: outPath,
      });
      if (outPath) {
        process.stdout.write(
          `100% read-only Oracle ${collector.version} (${collector.topology}) JSON collector written to ${path.resolve(outPath)}\n`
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

    default:
      process.stderr.write(`Error: Unknown subcommand "${subcommand}". Run with --help for usage.\n`);
      return 1;
  }
}

try {
  const code = main();
  process.exit(code);
} catch (err) {
  process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
}
