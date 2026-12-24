/**
 * @fileoverview QUANTUM-MTU-INTEROP Polyglot Oracle Client Driver PQC Compatibility
 * Scanner & Cutover Blast-Radius Matrix (v3.0.0).
 *
 * Cross-references detected polyglot Oracle database drivers across CI/CD repositories
 * (`ojdbc*`, `oracledb` Node, `python-oracledb`/`cx_Oracle`, `godror`/`go-ora`,
 * `Oracle.ManagedDataAccess[.Core]`) against verified Dec 2026 Oracle TLS 1.3 ML-KEM
 * & ML-DSA client-driver support constraints and optional live wire/MTU probe output.
 *
 * Zero external dependencies — pure Node.js (>=18) ESM built-ins only.
 * Copyright 2026 Syzygy Holdings B.V. (Standalone EU Entity) & Syzygy Defense, Inc. (Standalone US Entity).
 * Licensed under the Apache License, Version 2.0.
 */

import fs from 'node:fs';
import path from 'node:path';
import * as matrix from './matrix.mjs';
import { probeMtuBlackhole, probeTlsPqcHrr, parseProbeTarget } from './wireProber.mjs';

const IGNORED_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  'build',
  'target',
  'vendor',
  '.venv',
  'venv',
  '.terraform',
  '.cache',
]);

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

function compareSemver(a, b) {
  const pa = String(a || '0')
    .replace(/^[^\d]*/, '')
    .split(/[.+-]/)
    .map((n) => parseInt(n, 10) || 0);
  const pb = String(b || '0')
    .replace(/^[^\d]*/, '')
    .split(/[.+-]/)
    .map((n) => parseInt(n, 10) || 0);
  const len = Math.max(pa.length, pb.length, 3);
  for (let i = 0; i < len; i += 1) {
    const va = pa[i] ?? 0;
    const vb = pb[i] ?? 0;
    if (va < vb) return -1;
    if (va > vb) return 1;
  }
  return 0;
}

/**
 * Scan an in-memory map of repository manifest files (`{ relPath: content }`) for
 * polyglot Oracle drivers & runtime versions.
 *
 * @param {Record<string, string>} fileMap
 */
export function scanDriverFileMap(fileMap) {
  const drivers = [];

  for (const [relPath, raw] of Object.entries(fileMap || {})) {
    const text = String(raw ?? '');
    const base = path.posix.basename(relPath.replace(/\\/g, '/')).toLowerCase();

    // 1. Java Maven (pom.xml) & Gradle (build.gradle / build.gradle.kts)
    if (base === 'pom.xml' || base === 'build.gradle' || base === 'build.gradle.kts') {
      const ojdbcMatch = /\b(ojdbc(?:8|10|11|17|23))[\s\S]{0,160}?(\d{2}\.\d+(?:\.\d+)?(?:\.\d+)?)/i.exec(text);
      if (ojdbcMatch || /\bojdbc(?:8|10|11|17|23)\b/i.test(text)) {
        const javaVerMatch =
          /<(?:java\.version|maven\.compiler\.release|maven\.compiler\.source)>(\d+(?:\.\d+)?)<\/|(?:sourceCompatibility|JavaLanguageVersion\.of)\s*[=(]\s*['"]?(\d+)/i.exec(
            text
          );
        const runtimeVersion = javaVerMatch ? javaVerMatch[1] || javaVerMatch[2] : null;
        drivers.push({
          ecosystem: 'java',
          driver: (ojdbcMatch ? ojdbcMatch[1] : 'ojdbc').toLowerCase(),
          driverVersion: ojdbcMatch ? ojdbcMatch[2] : 'unknown',
          runtime: 'JDK',
          runtimeVersion: runtimeVersion || 'unspecified',
          file: relPath,
        });
      }
    }

    // 2. Node.js (package.json)
    if (base === 'package.json') {
      try {
        const pkg = JSON.parse(text);
        const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
        if (deps.oracledb) {
          drivers.push({
            ecosystem: 'nodejs',
            driver: 'oracledb',
            driverVersion: String(deps.oracledb),
            runtime: 'Node.js',
            runtimeVersion: String(pkg.engines?.node || 'unspecified'),
            file: relPath,
          });
        }
      } catch {
        // Ignore malformed package.json
      }
    }

    // 3. Python (requirements.txt / pyproject.toml)
    if (base === 'requirements.txt' || base === 'pyproject.toml') {
      const pyOra = /\b(oracledb|cx[_-]Oracle)\s*(?:==|>=|~=|<=)?\s*([\d.]+)?/i.exec(text);
      if (pyOra) {
        const pyVer = /requires-python\s*=\s*["'][^"']*?(\d+\.\d+(?:\.\d+)?)|python[_-]?version\s*[:=]\s*["']?(\d+\.\d+(?:\.\d+)?)/i.exec(
          text
        );
        drivers.push({
          ecosystem: 'python',
          driver: pyOra[1].toLowerCase().replace('-', '_'),
          driverVersion: pyOra[2] || 'unspecified',
          runtime: 'Python',
          runtimeVersion: pyVer ? pyVer[1] || pyVer[2] : 'unspecified',
          file: relPath,
        });
      }
    }

    // 4. Go (go.mod)
    if (base === 'go.mod') {
      const goOra = /\b(github\.com\/godror\/godror|github\.com\/sijms\/go-ora(?:\/v2)?)\s+(v?[\d.]+)/i.exec(text);
      if (goOra) {
        const goVer = /^\s*go\s+(\d+\.\d+(?:\.\d+)?)/m.exec(text);
        drivers.push({
          ecosystem: 'go',
          driver: goOra[1].includes('godror') ? 'godror' : 'go-ora',
          driverVersion: goOra[2],
          runtime: 'Go',
          runtimeVersion: goVer ? goVer[1] : 'unspecified',
          file: relPath,
        });
      }
    }

    // 5. .NET (*.csproj)
    if (base.endsWith('.csproj')) {
      const odpMatch =
        /Include=["'](Oracle\.ManagedDataAccess(?:\.Core)?)["'][^>]*Version=["']([^"']+)["']/i.exec(text) ||
        /\b(Oracle\.ManagedDataAccess(?:\.Core)?)\b/i.exec(text);
      if (odpMatch) {
        const tfm = /<TargetFramework>([^<]+)<\/TargetFramework>/i.exec(text);
        drivers.push({
          ecosystem: 'dotnet',
          driver: odpMatch[1],
          driverVersion: odpMatch[2] || 'unspecified',
          runtime: '.NET',
          runtimeVersion: tfm ? tfm[1].trim() : 'unspecified',
          file: relPath,
        });
      }
    }
  }

  return {
    filesScanned: Object.keys(fileMap || {}).length,
    driverCount: drivers.length,
    drivers,
  };
}

/**
 * Recursively scan a local repository directory for polyglot Oracle client drivers.
 * Imported by `parityFence.mjs` (`simulate`) and CLI `pqc-interop`.
 *
 * @param {string} repoPath
 */
export function scanRepoOracleDrivers(repoPath) {
  const resolved = path.resolve(repoPath);
  const fileMap = {};

  const walk = (dir, depth = 0) => {
    if (depth > 8) return;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (IGNORED_DIRS.has(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full, depth + 1);
      } else if (entry.isFile()) {
        const lower = entry.name.toLowerCase();
        if (
          lower === 'pom.xml' ||
          lower === 'build.gradle' ||
          lower === 'build.gradle.kts' ||
          lower === 'package.json' ||
          lower === 'requirements.txt' ||
          lower === 'pyproject.toml' ||
          lower === 'go.mod' ||
          lower.endsWith('.csproj') ||
          lower === 'tnsnames.ora' ||
          lower === 'sqlnet.ora'
        ) {
          const stat = fs.statSync(full);
          if (stat.size <= 1024 * 1024) {
            const rel = path.relative(resolved, full).replace(/\\/g, '/');
            fileMap[rel] = fs.readFileSync(full, 'utf8');
          }
        }
      }
    }
  };

  if (fs.statSync(resolved).isFile()) {
    fileMap[path.basename(resolved)] = fs.readFileSync(resolved, 'utf8');
  } else {
    walk(resolved);
  }

  return { repoPath: resolved, ...scanDriverFileMap(fileMap) };
}

function evaluateSingleDriver(entry, policy) {
  const { pqcMode, certMode, targetOs } = policy;
  const requirePureMlKem = pqcMode === 'pure-ml-kem';
  const requireMlDsa = certMode === 'ml-dsa-87' || certMode === 'ml-dsa';
  const reasons = [];
  let status = 'PASS';
  let upgradePin = 'Current driver/runtime satisfies declared PQC cutover policy.';

  const escalate = (next, msg, pin) => {
    if (next === 'BREAK' || (next === 'WARN_CONFIG' && status === 'PASS')) {
      status = next;
    }
    reasons.push(msg);
    if (pin) upgradePin = pin;
  };

  if (entry.ecosystem === 'dotnet') {
    const isCore = entry.driver === 'Oracle.ManagedDataAccess.Core';
    if (!isCore) {
      if (requireMlDsa) {
        escalate(
          'BREAK',
          'Managed ODP.NET (.NET Framework) does NOT support ML-DSA certificates per Oracle Dec 2026 PQC matrix.',
          'Migrate to Oracle.ManagedDataAccess.Core on .NET 10+ Linux or terminate ML-DSA at a CMAN 26ai LEGACY-AIRBAG proxy.'
        );
      }
      escalate(
        'WARN_CONFIG',
        'Managed ODP.NET requires .NET Framework 4.8.1+ on patched Windows Server 2025 (KB5120998 for pure ML-KEM).',
        'Verify .NET 4.8.1 + Windows Server 2025 Schannel PQC updates or place behind CMAN 26ai bridge.'
      );
    } else {
      const netVerMatch = /net(\d+)\.(\d+)/i.exec(entry.runtimeVersion);
      const netMajor = netVerMatch ? Number(netVerMatch[1]) : 0;
      if (netMajor > 0 && netMajor < 10) {
        escalate(
          'BREAK',
          `ODP.NET Core targets ${entry.runtimeVersion}; Oracle ML-KEM support requires .NET 10+ with OpenSSL 3.5+ (Linux) or Windows Server 2025.`,
          'Upgrade TargetFramework to net10.0+ and Oracle.ManagedDataAccess.Core >= 23.26.4.'
        );
      }
      if (requireMlDsa && targetOs !== 'linux') {
        escalate(
          'BREAK',
          'ODP.NET Core supports ML-DSA certificates on Linux ONLY (breaks on Windows/macOS).',
          'Deploy on Linux with OpenSSL 3.5+ or retain RSA-3072/ECDSA-P384 leaf certificates with ML-KEM-1024 key exchange.'
        );
      }
    }
  } else if (entry.ecosystem === 'go') {
    if (requireMlDsa) {
      escalate(
        'BREAK',
        `Go Oracle driver (${entry.driver}) does NOT support ML-DSA TLS certificates per Oracle Dec 2026 PQC matrix.`,
        'Use hybrid ML-KEM-1024 key exchange with ECDSA-P384/RSA-3072 certs, or route Go services through CMAN 26ai LEGACY-AIRBAG.'
      );
    }
    if (entry.runtimeVersion !== 'unspecified') {
      if (requirePureMlKem && compareSemver(entry.runtimeVersion, '1.27.0') < 0) {
        escalate(
          'BREAK',
          `Go ${entry.runtimeVersion} lacks pure ML-KEM-1024 (requires Go >= 1.27).`,
          'Upgrade Go toolchain to >= 1.27 or use hybrid SecP384r1MLKEM1024 on Go >= 1.26.'
        );
      } else if (compareSemver(entry.runtimeVersion, '1.26.0') < 0) {
        escalate(
          'BREAK',
          `Go ${entry.runtimeVersion} predates default SecP384r1MLKEM1024 support (Go >= 1.26 required for CNSA 2.0 hybrid).`,
          'Upgrade Go toolchain to >= 1.26 (or >= 1.27 for pure ML-KEM).'
        );
      }
    } else {
      escalate('WARN_CONFIG', 'Go version unspecified; verify Go >= 1.26 for SecP384r1MLKEM1024.', 'Pin go 1.26+ in go.mod.');
    }
  } else if (entry.ecosystem === 'nodejs') {
    const verMatch = /(\d+)(?:\.(\d+))?(?:\.(\d+))?/.exec(entry.runtimeVersion);
    if (verMatch) {
      const nodeVer = `${verMatch[1]}.${verMatch[2] || 0}.${verMatch[3] || 0}`;
      if (compareSemver(nodeVer, '22.20.0') < 0) {
        escalate(
          'BREAK',
          `Node.js ${entry.runtimeVersion} lacks OpenSSL 3.5 ML-KEM TLS key exchange (Node >= 22.20.0 required; >= 24.7.0 for full node:crypto PQC).`,
          'Upgrade Node.js runtime to >= 22.20.0 (or >= 24.7.0 LTS) and oracledb >= 6.8.'
        );
      } else if (requireMlDsa && compareSemver(nodeVer, '24.7.0') < 0) {
        escalate(
          'WARN_CONFIG',
          `Node.js ${entry.runtimeVersion} supports ML-KEM TLS, but full ML-DSA API/cert validation is recommended on Node >= 24.7.0.`,
          'Upgrade Node.js to >= 24.7.0 for full ML-DSA + ML-KEM support.'
        );
      }
    } else {
      escalate(
        'WARN_CONFIG',
        'package.json omits engines.node; verify runtime >= 22.20.0 for ML-KEM TLS.',
        'Pin "engines": { "node": ">=22.20.0" } in package.json.'
      );
    }
  } else if (entry.ecosystem === 'python') {
    if (entry.driver === 'cx_oracle') {
      escalate(
        'BREAK',
        'Legacy cx_Oracle driver is EOL and lacks Oracle 26ai thin-mode TLS 1.3 ML-KEM support.',
        'Migrate from cx_Oracle to python-oracledb >= 3.x on Python 3.13.16+ / 3.14.8+ (or Linux OpenSSL 3.5+).'
      );
    } else if (entry.runtimeVersion !== 'unspecified') {
      if (
        targetOs !== 'linux' &&
        compareSemver(entry.runtimeVersion, '3.13.16') < 0
      ) {
        escalate(
          'BREAK',
          `Python ${entry.runtimeVersion} on non-Linux lacks ML-KEM (requires Python 3.13.16+, 3.14.8+, or Linux OpenSSL 3.5+).`,
          'Upgrade Python to >= 3.13.16 / >= 3.14.8 or deploy on Linux linked against OpenSSL 3.5+.'
        );
      } else if (compareSemver(entry.runtimeVersion, '3.10.0') < 0) {
        escalate(
          'BREAK',
          `Python ${entry.runtimeVersion} < 3.10 lacks modern TLS 1.3 / OpenSSL 3.5 ML-KEM support.`,
          'Upgrade Python to >= 3.13.16 with python-oracledb >= 3.x.'
        );
      }
    } else {
      escalate(
        'WARN_CONFIG',
        'Python runtime version unspecified; verify Python >= 3.13.16 (or >= 3.10 on Linux with OpenSSL 3.5+).',
        'Pin requires-python >= 3.13.16.'
      );
    }
  } else if (entry.ecosystem === 'java') {
    if (requirePureMlKem) {
      escalate(
        'BREAK',
        'Java JSSE (JDK 25/27) does NOT support pure non-hybrid MLKEM1024; requires hybrid SecP384r1MLKEM1024.',
        'Use TLS_KEY_EXCHANGE_GROUPS=(hybrid,ml-kem) instead of pure (ml-kem) for Java JDBC Thin clients.'
      );
    }
    const jdkMajor = parseInt(String(entry.runtimeVersion), 10) || 0;
    if (jdkMajor > 0 && jdkMajor < 25) {
      escalate(
        'BREAK',
        `JDK ${entry.runtimeVersion} predates SecP384r1MLKEM1024 & ML-DSA JSSE support (requires JDK 25.0.5+ or JDK 27+).`,
        'Upgrade JVM to JDK 25.0.5+ / JDK 27+ and ojdbc17/ojdbc23 >= 23.26.4.'
      );
    } else {
      escalate(
        'WARN_CONFIG',
        'Java JSSE disables SecP384r1MLKEM1024 by default even on JDK 25.0.5+/27; explicit jdk.tls.namedGroups configuration is required.',
        'Set -Djdk.tls.namedGroups=SecP384r1MLKEM1024,X25519MLKEM768 and upgrade JDBC Thin to >= 23.26.4.'
      );
    }
  }

  return {
    ...entry,
    status,
    reasons,
    upgradePin,
  };
}

/**
 * Synchronous polyglot Oracle client-driver PQC cutover evaluator (zero network I/O).
 * Accepts optional pre-computed `opts.liveTlsProbe` and `opts.liveMtuProbe`.
 * Used by synchronous callers such as `parityFence.mjs` (`simulateHardeningBlastRadius`).
 *
 * @param {object} driverInventory - Output of `scanRepoOracleDrivers` or `scanDriverFileMap`
 * @param {object} [opts]
 */
export function evaluatePqcInteropMatrixSync(driverInventory, opts = {}) {
  const policy = {
    pqcMode: opts.pqcMode === 'pure-ml-kem' ? 'pure-ml-kem' : 'hybrid',
    certMode: opts.certMode || 'classical',
    targetOs: opts.targetOs || 'mixed',
  };

  const liveTlsProbe = opts.liveTlsProbe || null;
  const liveMtuProbe = opts.liveMtuProbe || null;
  const findings = [];
  const warnings = [];

  if (Array.isArray(liveTlsProbe?.findings)) findings.push(...liveTlsProbe.findings);
  if (Array.isArray(liveMtuProbe?.findings)) findings.push(...liveMtuProbe.findings);

  const matrixRows = (driverInventory?.drivers || []).map((d) => evaluateSingleDriver(d, policy));
  for (const row of matrixRows) {
    if (row.status === 'BREAK') {
      findings.push({
        ruleId: 'BLAST-DRIVER-BREAK',
        severity: 'HIGH',
        title: `PQC Cutover Breakage Predicted: ${row.driver} (${row.runtime} ${row.runtimeVersion})`,
        category: 'WIRE-TRUST-PROBER',
        file: row.file,
        line: 1,
        evidence: row.reasons.join(' | '),
        cves: [],
        frameworks: ['NSA-CNSA-2.0', 'EU-DORA'],
        remediation: row.upgradePin,
      });
    } else if (row.status === 'WARN_CONFIG') {
      findings.push({
        ruleId: 'BLAST-DRIVER-CONFIG',
        severity: 'MEDIUM',
        title: `PQC Client Configuration Prerequisite: ${row.driver} (${row.runtime} ${row.runtimeVersion})`,
        category: 'WIRE-TRUST-PROBER',
        file: row.file,
        line: 1,
        evidence: row.reasons.join(' | '),
        cves: [],
        frameworks: ['NSA-CNSA-2.0'],
        remediation: row.upgradePin,
      });
    }
  }

  const breakCount = matrixRows.filter((r) => r.status === 'BREAK').length;
  const warnCount = matrixRows.filter((r) => r.status === 'WARN_CONFIG').length;
  const passCount = matrixRows.filter((r) => r.status === 'PASS').length;
  const mtuBlocked = Boolean(liveMtuProbe && liveMtuProbe.verdict !== 'PASS');
  const cutoverSafe = breakCount === 0 && !mtuBlocked;

  const bySeverity = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  for (const f of findings) bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;

  return makeEnvelope(
    'pqc-interop',
    {
      repoPath: driverInventory?.repoPath || 'inline-manifest-map',
      liveTarget: opts.target || null,
      policy,
    },
    {
      driversAnalyzed: matrixRows.length,
      passCount,
      warnCount,
      breakCount,
      mtuBlocked,
      cutoverSafe,
      findingsCount: findings.length,
      bySeverity,
    },
    findings,
    {
      matrix: matrixRows,
      liveTlsProbe,
      liveMtuProbe,
    },
    warnings
  );
}

/**
 * Evaluate polyglot Oracle client-driver PQC cutover readiness against declared policy
 * and optional live wire + 2-segment MSS blackhole probe results.
 *
 * @param {object} driverInventory - Output of `scanRepoOracleDrivers` or `scanDriverFileMap`
 * @param {object} [opts]
 */
export async function evaluatePqcInteropMatrix(driverInventory, opts = {}) {
  let liveTlsProbe = opts.liveTlsProbe || null;
  let liveMtuProbe = opts.liveMtuProbe || null;

  if (opts.target && !liveTlsProbe) {
    const parsed = parseProbeTarget(opts.target);
    liveTlsProbe = await probeTlsPqcHrr(parsed.host, parsed.port, { timeoutMs: opts.timeoutMs });
    liveMtuProbe = await probeMtuBlackhole(parsed.host, parsed.port, { timeoutMs: opts.timeoutMs });
  }

  return evaluatePqcInteropMatrixSync(driverInventory, {
    ...opts,
    liveTlsProbe,
    liveMtuProbe,
  });
}
