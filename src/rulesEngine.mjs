/**
 * @fileoverview Deterministic 179-rule Oracle Database security & Post-Quantum audit engine (v3.0.0).
 * Covers 12 domains across all 7 versions (11g–26ai) and 20 deployment topologies:
 *   8 v2.0 domains + WIRE-TRUST-PROBER, ATTACK-PATH-CBAC, AI-AGENT-SANDBOX, PARITY-SOVEREIGN-RESILIENCE.
 *
 * RULE 1 NON-DESTRUCTIVE SAFETY: Zero destructive DDL/DML (no DROP TABLE, TRUNCATE, or broad DELETE).
 * Zero external dependencies — pure Node.js built-ins only.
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
  SEVERITY_RANK,
  RULE_CATEGORIES,
  getOracleVersion,
  getDeploymentTopology,
  compareRuVersion,
} from './matrix.mjs';
import { WIRE_RULES } from './wireProber.mjs';
import { AIRBAG_TRUST_RULES } from './airbagTrust.mjs';
import { PATHFINDER_RULES } from './pathfinderGraph.mjs';
import { AI_AGENT_SHIELD_RULES } from './aiAgentShield.mjs';
import { PARITY_FENCE_RULES } from './parityFence.mjs';

const SCANNABLE_EXTENSIONS = new Set([
  '.ora',
  '.sql',
  '.json',
  '.yaml',
  '.yml',
  '.tf',
  '.tfvars',
  '.xml',
  '.properties',
  '.conf',
  '.cfg',
  '.sh',
  '.ps1',
  '.rman',
  '.dgmgrl',
  '.prm',
  '.ini',
  '.txt',
  '.env',
]);

const IGNORED_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  'build',
  '.cache',
  'coverage',
  '.terraform',
]);

const MAX_SCAN_FILE_BYTES = 2 * 1024 * 1024;

/**
 * Mask SQL/RMAN/DGMGRL comments (`--`, block comments) AND single-quoted SQL string literals
 * while preserving exact newline offsets so 1-indexed line reporting stays exact and SQL string
 * literals like `SELECT 'GRANT DBA TO PUBLIC' FROM DUAL` do not trigger false positives.
 * @param {string} content
 */
function stripSqlCommentsAndLiteralsPreserveLines(content) {
  let out = '';
  let i = 0;
  const n = content.length;
  while (i < n) {
    const ch = content[i];
    const next = i + 1 < n ? content[i + 1] : '';
    // Line comment: -- ...
    if (ch === '-' && next === '-') {
      out += '  ';
      i += 2;
      while (i < n && content[i] !== '\n') {
        out += ' ';
        i += 1;
      }
      continue;
    }
    // Block comment: /* ... */
    if (ch === '/' && next === '*') {
      out += '  ';
      i += 2;
      while (i < n) {
        if (content[i] === '*' && i + 1 < n && content[i + 1] === '/') {
          out += '  ';
          i += 2;
          break;
        }
        out += content[i] === '\n' ? '\n' : ' ';
        i += 1;
      }
      continue;
    }
    // Single-quoted SQL string literal: '...' (with '' escape)
    if (ch === "'") {
      out += "'";
      i += 1;
      while (i < n) {
        const c = content[i];
        if (c === "'" && i + 1 < n && content[i + 1] === "'") {
          out += '  ';
          i += 2;
          continue;
        }
        if (c === "'") {
          out += "'";
          i += 1;
          break;
        }
        out += c === '\n' ? '\n' : ' ';
        i += 1;
      }
      continue;
    }
    out += ch;
    i += 1;
  }
  return out;
}

/**
 * Strip hash comments (`# ...`) outside single/double quotes while preserving newlines.
 * @param {string} content
 */
function stripHashCommentsPreserveLines(content) {
  let out = '';
  let i = 0;
  let quote = '';
  const n = content.length;
  while (i < n) {
    const ch = content[i];
    if (ch === '\n') {
      quote = '';
      out += '\n';
      i += 1;
      continue;
    }
    if (!quote && (ch === '"' || ch === "'")) {
      quote = ch;
      out += ch;
      i += 1;
      continue;
    }
    if (quote && ch === quote && content[i - 1] !== '\\') {
      quote = '';
      out += ch;
      i += 1;
      continue;
    }
    if (!quote && ch === '#') {
      while (i < n && content[i] !== '\n') {
        out += ' ';
        i += 1;
      }
      continue;
    }
    out += ch;
    i += 1;
  }
  return out;
}

/**
 * Strip line/block comments (and SQL string literals) while preserving exact newline positions
 * so 1-indexed line lookup remains exact.
 * @param {string} content
 * @param {string} filename
 */
function stripCommentsPreserveLines(content, filename) {
  const lower = filename.toLowerCase();
  const base = path.posix.basename(lower.replace(/\\/g, '/'));
  if (lower.endsWith('.json')) {
    return content;
  }
  if (lower.endsWith('.xml')) {
    return content.replace(/<!--[\s\S]*?-->/g, (m) => m.replace(/[^\n]/g, ' '));
  }
  const isSql =
    lower.endsWith('.sql') || lower.endsWith('.rman') || lower.endsWith('.dgmgrl');
  if (isSql) {
    return stripSqlCommentsAndLiteralsPreserveLines(content);
  }
  const hasNoExtension = !base.includes('.');
  const isHash =
    hasNoExtension ||
    lower.endsWith('.ora') ||
    lower.endsWith('.txt') ||
    lower.endsWith('.pfile') ||
    lower.endsWith('.spfile') ||
    lower.endsWith('.conf') ||
    lower.endsWith('.cfg') ||
    lower.endsWith('.sh') ||
    lower.endsWith('.ps1') ||
    lower.endsWith('.yaml') ||
    lower.endsWith('.yml') ||
    lower.endsWith('.tf') ||
    lower.endsWith('.tfvars') ||
    lower.endsWith('.properties') ||
    lower.endsWith('.ini') ||
    lower.endsWith('.env');

  let out = content;
  if (isHash) {
    out = stripHashCommentsPreserveLines(out);
    if (lower.endsWith('.tf') || lower.endsWith('.tfvars')) {
      out = out.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ' '));
      out = out.replace(/(^|\s)\/\/[^\n]*/g, (m, p1) => p1 + ' '.repeat(m.length - p1.length));
    }
  }
  return out;
}

/**
 * Compute 1-indexed line number from a character offset.
 * @param {string} text
 * @param {number} index
 */
function lineNumberAt(text, index) {
  if (index <= 0) return 1;
  let line = 1;
  const limit = Math.min(index, text.length);
  for (let i = 0; i < limit; i += 1) {
    if (text.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

/**
 * Extract trimmed snippet around the matched line.
 * @param {string} rawText
 * @param {number} lineNum
 */
function extractLineSnippet(rawText, lineNum) {
  const lines = rawText.split(/\r?\n/);
  const snippet = (lines[lineNum - 1] || '').trim();
  return snippet.length > 180 ? `${snippet.slice(0, 177)}...` : snippet;
}

/**
 * Find first regex match across a list of normalized file entries.
 * @param {Array<object>} entries
 * @param {RegExp} regex
 * @param {(entry: object) => boolean} [predicate]
 */
function findFirstMatch(entries, regex, predicate = null) {
  for (const entry of entries) {
    if (predicate && !predicate(entry)) continue;
    regex.lastIndex = 0;
    const match = regex.exec(entry.clean);
    if (match) {
      const line = lineNumberAt(entry.clean, match.index);
      return {
        file: entry.path,
        line,
        matchText: match[0],
        evidence: extractLineSnippet(entry.raw, line) || match[0],
        entry,
      };
    }
  }
  return null;
}

/**
 * Classify files and parse any valid JSON snapshots into a rich evaluation context.
 * @param {Record<string, string>} fileMap
 * @param {object} options
 */
function buildContext(fileMap, options = {}) {
  const entries = Object.entries(fileMap || {}).map(([filePath, rawValue]) => {
    const raw = String(rawValue ?? '');
    const normalizedPath = filePath.replace(/\\/g, '/');
    const base = path.posix.basename(normalizedPath).toLowerCase();
    const clean = stripCommentsPreserveLines(raw, normalizedPath);
    let json = null;
    if (base.endsWith('.json') || raw.trimStart().startsWith('{')) {
      try {
        json = JSON.parse(raw);
      } catch {
        json = null;
      }
    }
    return {
      path: normalizedPath,
      base,
      raw,
      clean,
      json,
      isSqlnet:
        base.includes('sqlnet') ||
        /\bSQLNET\./i.test(clean) ||
        /\bTLS_KEY_EXCHANGE_GROUPS\b/i.test(clean) ||
        /\bTCP\.VALIDNODE_CHECKING\b/i.test(clean),
      isListener:
        base.includes('listener') ||
        /\bLISTENER\s*=/i.test(clean) ||
        /\bSID_LIST_/i.test(clean) ||
        /\bVALID_NODE_CHECKING_REGISTRATION/i.test(clean) ||
        /\bADMIN_RESTRICTIONS_/i.test(clean),
      isTnsnames: base.includes('tnsnames') || /\(CONNECT_DATA\s*=/i.test(clean),
      isInitOra:
        base.startsWith('init') ||
        base.includes('spfile') ||
        base.includes('pfile') ||
        base.endsWith('.sql') ||
        Boolean(json?.parameters),
      isOrds:
        base.includes('ords') ||
        base.includes('pool.xml') ||
        base.includes('settings.xml') ||
        /plsql\.gateway\.mode|security\.jwt\.profile|externalSessionTrustedOrigins/i.test(clean),
      isRds:
        /aws_db_instance|aws_db_option_group|rdsadmin|rds\.amazonaws\.com|NATIVE_NETWORK_ENCRYPTION/i.test(
          clean
        ),
      isOciAdb:
        /oci_database_autonomous_database|is_mtls_connection_required|DBMS_CLOUD_ADMIN|autonomousdatabase/i.test(
          clean
        ),
      isDbAtAws: /oracle-db-at-aws|odb_network|aws_odb_|oracle_db_at_aws/i.test(clean),
      isDbAtAzure:
        /oracle-db-at-azure|Microsoft\.OracleDatabase|azure_arc|managedHsm|privateLinkScope/i.test(
          clean
        ),
      isDbAtGcp:
        /oracle-db-at-gcp|google_oracle_database|odbNetwork|cloud_ekm|cryptoKeyVersions/i.test(
          clean
        ),
      isExadata:
        base.includes('exadata') ||
        base.includes('cellcli') ||
        base.includes('dbmcli') ||
        /\b(cellcli|dbmcli|exacli|exadata|exascale|dcli|quarantine)\b/i.test(clean),
      isRac:
        base.includes('rac') ||
        /\b(scan_listener|cluster_interconnects|srvctl|crsctl|remote_listener)\b/i.test(clean),
      isDataGuard:
        base.includes('dataguard') ||
        base.includes('dgmgrl') ||
        /\b(LOG_ARCHIVE_DEST_2|DG_BROKER_START|STANDBY_FILE_MANAGEMENT|dgmgrl)\b/i.test(clean),
      isK8s:
        (base.endsWith('.yaml') || base.endsWith('.yml')) &&
        /\b(apiVersion:|kind:\s*(SingleInstanceDatabase|AutonomousDatabase|ShardingDatabase|Secret|Pod|Deployment|StatefulSet|NetworkPolicy))\b/i.test(
          clean
        ),
      isRman:
        base.endsWith('.rman') ||
        base.includes('rman') ||
        /\b(CONFIGURE\s+ENCRYPTION|BACKUP\s+DATABASE|OBJECT_LOCK|ObjectLockMode|retentionMode)\b/i.test(
          clean
        ),
      isHostSecurity:
        base.includes('sshd') ||
        base.includes('pac') ||
        base.includes('arm64') ||
        base.includes('kernel') ||
        base.includes('host') ||
        /\b(PermitRootLogin|branch-protection|BLRAA|FPAC|pac-ret|openssl|FPP|rhpctl)\b/i.test(clean),
      isCman:
        base.includes('cman') ||
        /\b(CMAN_|RULE_LIST|IP_RATE_INTERVAL|REGISTRATION_INVITED_NODES)\b/i.test(clean),
      isRaftSharding:
        base.includes('gds') ||
        base.includes('gsm') ||
        /\b(gdsctl|raft_replication|shardspace|shard_director|gsm\.ora)\b/i.test(clean),
      isTrueCache:
        base.includes('true_cache') ||
        base.includes('truecache') ||
        /\b(V\$TRUE_CACHE|TRUE_CACHE_CONFIG|DATABASE_ROLE\s*=\s*'TRUE CACHE')\b/i.test(clean),
      isGoldenGate:
        base.endsWith('.prm') ||
        base.includes('goldengate') ||
        base.includes('ogg') ||
        /\b(ENCRYPTTRAIL|NOENCRYPTTRAIL|services\/v2\/(?:deployments|extracts|distpaths)|DBMS_XSTREAM_AUTH)\b/i.test(clean),
      isExaDbCcOpCtl:
        base.includes('opctl') ||
        base.includes('exadb-cc') ||
        /\b(oci_operator_access_control_operator_control|Exadata\s+Cloud@Customer|exadb-cc-opctl)\b/i.test(clean),
      isZdlra:
        base.includes('zdlra') ||
        /\b(RA_PROTECTION_POLICY|DBMS_RA|RECOVERY_WINDOW_COMPLIANCE|KEEP_COMPLIANCE|zdlra-cyber-vault)\b/i.test(clean),
      isIcebergLakehouse:
        base.includes('iceberg') ||
        /\b(DBMS_DCAT|"protocol_type"\s*:\s*"iceberg"|iceberg-vector-lakehouse)\b/i.test(clean),
      isBaseDbOcvsEc2:
        /\b(oci_database_db_system|oci_ocvp_sddc|custom-oracle-(?:ee|se2)|aws_licensemanager_license_configuration|oci-basedb-ocvs-ec2)\b/i.test(clean),
      isAiSql:
        /\b(DBMS_SQL_FIREWALL|DBMS_CLOUD_AI|DBMS_VECTOR|LOAD_ONNX_MODEL|VECTOR_MEMORY_SIZE|\bVECTOR\s*\(|DBMS_RLS|DBMS_NETWORK_ACL_ADMIN|DBA_DATA_GRANTS|DBA_MLE_MODULES)\b/i.test(
          clean
        ) || Boolean(json?.aiVector || json?.sqlFirewall || json?.deepSecAndAgents),
    };
  });

  // Auto-detect version & topology when not explicitly supplied or 'auto'
  const allClean = entries.map((e) => e.clean).join('\n');
  let detectedVersion = options.version && options.version !== 'auto' ? options.version : null;
  if (!detectedVersion) {
    for (const e of entries) {
      if (e.json?.database?.version) {
        const v = String(e.json.database.version).toLowerCase();
        for (const k of Object.keys(ORACLE_VERSIONS)) {
          if (v.includes(k) || v.startsWith(String(ORACLE_VERSIONS[k].numericMajor) + '.')) {
            detectedVersion = k;
            break;
          }
        }
      }
      if (detectedVersion) break;
    }
  }
  if (!detectedVersion) {
    if (/\b26ai\b|\b26\.0\b|AES-256-XTS/i.test(allClean)) detectedVersion = '26ai';
    else if (/\b23ai\b|\b23\.\d+|DBMS_SQL_FIREWALL|DBMS_VECTOR|DBMS_CLOUD_AI/i.test(allClean))
      detectedVersion = '23ai';
    else if (/\b21c\b|\b21\.\d+|CREATE\s+BLOCKCHAIN\s+TABLE/i.test(allClean))
      detectedVersion = '21c';
    else if (/\b19c\b|\b19\.\d+/i.test(allClean)) detectedVersion = '19c';
    else if (/\b18c\b|\b18\.\d+/i.test(allClean)) detectedVersion = '18c';
    else if (/\b12c\b|\b12\.\d+/i.test(allClean)) detectedVersion = '12c';
    else if (/\b11g\b|\b11\.2/i.test(allClean)) detectedVersion = '11g';
    else detectedVersion = '19c';
  }

  let detectedTopology = options.topology && options.topology !== 'auto' ? options.topology : null;
  if (!detectedTopology) {
    if (entries.some((e) => e.isExaDbCcOpCtl)) detectedTopology = 'exadb-cc-opctl';
    else if (entries.some((e) => e.isZdlra)) detectedTopology = 'zdlra-cyber-vault';
    else if (entries.some((e) => e.isGoldenGate)) detectedTopology = 'goldengate-xstream';
    else if (entries.some((e) => e.isRaftSharding)) detectedTopology = 'globally-distributed-raft';
    else if (entries.some((e) => e.isTrueCache)) detectedTopology = 'true-cache';
    else if (entries.some((e) => e.isCman) && !entries.some((e) => e.isSqlnet || e.isListener))
      detectedTopology = 'cman-dmz-proxy';
    else if (entries.some((e) => e.isIcebergLakehouse)) detectedTopology = 'iceberg-vector-lakehouse';
    else if (entries.some((e) => e.isBaseDbOcvsEc2)) detectedTopology = 'oci-basedb-ocvs-ec2';
    else if (entries.some((e) => e.isDbAtAzure)) detectedTopology = 'oracle-db-at-azure';
    else if (entries.some((e) => e.isDbAtGcp)) detectedTopology = 'oracle-db-at-gcp';
    else if (entries.some((e) => e.isDbAtAws)) detectedTopology = 'oracle-db-at-aws';
    else if (entries.some((e) => e.isRds)) detectedTopology = 'aws-rds-oracle';
    else if (entries.some((e) => e.isOciAdb)) detectedTopology = 'oci-autonomous';
    else if (entries.some((e) => e.isK8s)) detectedTopology = 'kubernetes-oraoperator';
    else if (entries.some((e) => e.isExadata)) detectedTopology = 'exadata-exascale';
    else if (entries.some((e) => e.isDataGuard)) detectedTopology = 'dataguard-adg';
    else if (entries.some((e) => e.isRac)) detectedTopology = 'rac-cluster';
    else if (/scif|fips\s*140-3\s*level\s*4|air-?gap/i.test(allClean))
      detectedTopology = 'hybrid-scif-hsm';
    else if (/New-NetFirewallRule|Windows|OracleOraDB/i.test(allClean))
      detectedTopology = 'onprem-windows';
    else detectedTopology = 'onprem-linux';
  }

  const versionSpec = getOracleVersion(detectedVersion);
  const topologySpec = getDeploymentTopology(detectedTopology);
  const pqcMode = options.pqcMode || 'hybrid';

  // Parse sqlnet.ora & listener.ora TLS settings for cross-file parity checks
  const parseOraDirective = (text, keyRegex) => {
    const m = keyRegex.exec(text);
    return m ? m[1].trim() : null;
  };

  const sqlnetEntries = entries.filter((e) => e.isSqlnet && !e.isListener);
  const listenerEntries = entries.filter((e) => e.isListener);
  const sqlnetRaw = sqlnetEntries.map((e) => e.clean).join('\n');
  const listenerRaw = listenerEntries.map((e) => e.clean).join('\n');

  const sqlnetTlsVersion = parseOraDirective(sqlnetRaw, /^\s*TLS_VERSION\s*=\s*([^\r\n]+)/im);
  const listenerTlsVersion = parseOraDirective(listenerRaw, /^\s*TLS_VERSION\s*=\s*([^\r\n]+)/im);
  const sqlnetKex = parseOraDirective(
    sqlnetRaw,
    /^\s*TLS_KEY_EXCHANGE_GROUPS\s*=\s*([^\r\n]+)/im
  );
  const listenerKex = parseOraDirective(
    listenerRaw,
    /^\s*TLS_KEY_EXCHANGE_GROUPS\s*=\s*([^\r\n]+)/im
  );

  const hasPqcKexAnywhere =
    /TLS_KEY_EXCHANGE_GROUPS\s*=\s*[^\r\n]*(ml-?kem|hybrid|x25519mlkem|secp384r1mlkem)/i.test(
      allClean
    ) ||
    entries.some((e) =>
      /ml-?kem|hybrid/i.test(String(e.json?.network?.tlsKeyExchangeGroups || ''))
    );

  // Extract discovered cryptographic algorithms for DB-CBOM
  const detectedAlgorithms = extractCryptoInventory(entries, versionSpec, topologySpec);

  return {
    entries,
    allClean,
    version: versionSpec.id,
    versionSpec,
    topology: topologySpec.id,
    topologySpec,
    pqcMode,
    sqlnetEntries,
    listenerEntries,
    sqlnetRaw,
    listenerRaw,
    sqlnetTlsVersion,
    listenerTlsVersion,
    sqlnetKex,
    listenerKex,
    hasPqcKexAnywhere,
    detectedAlgorithms,
    primaryFile: entries[0]?.path || 'inline-config',
  };
}

/**
 * Extract cryptographic algorithms, protocols, and key assets from scanned Oracle artifacts
 * for CycloneDX 1.6 DB-CBOM reporting.
 */
function extractCryptoInventory(entries, versionSpec, topologySpec) {
  const assets = [];
  const seen = new Set();
  const addAsset = (item) => {
    const key = `${item.assetType}:${item.name}:${item.file}`;
    if (seen.has(key)) return;
    seen.add(key);
    assets.push(item);
  };

  for (const e of entries) {
    const text = e.clean;

    // TLS 1.3 ML-KEM / Hybrid KEM
    if (/TLS_KEY_EXCHANGE_GROUPS\s*=\s*[^\r\n]*(ml-?kem-?1024|SecP384r1MLKEM1024)/i.test(text)) {
      addAsset({
        name: 'ML-KEM-1024',
        assetType: 'algorithm',
        primitive: 'kem',
        parameterSetIdentifier: '1024',
        mode: 'hybrid-or-pure',
        oid: '2.16.840.1.101.3.4.4.3',
        classicalSecurityLevel: 256,
        nistQuantumSecurityLevel: 5,
        quantumSafe: true,
        cryptoFunctions: ['encapsulate', 'decapsulate', 'keygen'],
        file: e.path,
      });
    } else if (/TLS_KEY_EXCHANGE_GROUPS\s*=\s*[^\r\n]*(ml-?kem|hybrid|X25519MLKEM768)/i.test(text)) {
      addAsset({
        name: 'X25519MLKEM768',
        assetType: 'algorithm',
        primitive: 'kem',
        parameterSetIdentifier: '768',
        mode: 'hybrid',
        oid: '2.16.840.1.101.3.4.4.2',
        classicalSecurityLevel: 192,
        nistQuantumSecurityLevel: 3,
        quantumSafe: true,
        cryptoFunctions: ['encapsulate', 'decapsulate', 'keygen'],
        file: e.path,
      });
    }

    // TLS 1.3 vs TLS 1.2 protocols
    if (/TLS_VERSION\s*=\s*1\.3\b/i.test(text) && !/1\.2/.test(text)) {
      addAsset({
        name: 'TLSv1.3',
        assetType: 'protocol',
        protocolType: 'tls',
        protocolVersion: '1.3',
        cipherSuites: /TLS_AES_256_GCM_SHA384/i.test(text)
          ? ['TLS_AES_256_GCM_SHA384']
          : ['TLS_AES_128_GCM_SHA256'],
        quantumSafe: /TLS_KEY_EXCHANGE_GROUPS\s*=\s*[^\r\n]*(ml-?kem|hybrid)/i.test(text),
        file: e.path,
      });
    }
    if (/(TLS_VERSION|SSL_VERSION)\s*=\s*[^\r\n]*(1\.2|1\.1|1\.0|TLSv1\.2)/i.test(text)) {
      addAsset({
        name: 'TLSv1.2-Classical-ECDHE',
        assetType: 'protocol',
        protocolType: 'tls',
        protocolVersion: '1.2',
        cipherSuites: ['TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384'],
        quantumSafe: false,
        file: e.path,
      });
    }

    // Oracle NNE Classical DH
    if (/SQLNET\.ENCRYPTION_(SERVER|CLIENT)\s*=\s*(REQUIRED|REQUESTED|ACCEPTED)/i.test(text)) {
      addAsset({
        name: 'Oracle-NNE-Diffie-Hellman',
        assetType: 'algorithm',
        primitive: 'key-agree',
        parameterSetIdentifier: '2048',
        mode: 'dh-classical',
        oid: '1.2.840.113549.1.3.1',
        classicalSecurityLevel: 112,
        nistQuantumSecurityLevel: 0,
        quantumSafe: false,
        cryptoFunctions: ['keyderive'],
        file: e.path,
      });
    }

    // TDE Ciphers
    if (/AES-256-XTS/i.test(text)) {
      addAsset({
        name: 'AES-256-XTS',
        assetType: 'algorithm',
        primitive: 'block-cipher',
        parameterSetIdentifier: '256',
        mode: 'xts',
        oid: '2.16.840.1.101.3.4.1.42',
        classicalSecurityLevel: 256,
        nistQuantumSecurityLevel: 5,
        quantumSafe: true,
        cryptoFunctions: ['encrypt', 'decrypt'],
        file: e.path,
      });
    }
    if (/\bAES256\b|TLS_AES_256_GCM_SHA384/i.test(text)) {
      addAsset({
        name: 'AES-256-GCM',
        assetType: 'algorithm',
        primitive: 'ae',
        parameterSetIdentifier: '256',
        mode: 'gcm',
        oid: '2.16.840.1.101.3.4.1.46',
        classicalSecurityLevel: 256,
        nistQuantumSecurityLevel: 5,
        quantumSafe: true,
        cryptoFunctions: ['encrypt', 'decrypt', 'tag'],
        file: e.path,
      });
    }
    if (/\b(AES128|AES196|3DES168)\b/i.test(text)) {
      const m = /\b(AES128|AES196|3DES168)\b/i.exec(text);
      const alg = m[1].toUpperCase();
      addAsset({
        name: alg,
        assetType: 'algorithm',
        primitive: 'block-cipher',
        parameterSetIdentifier: alg.includes('196') ? '192' : '128',
        mode: 'cbc',
        oid: alg === '3DES168' ? '1.2.840.113549.3.7' : '2.16.840.1.101.3.4.1.2',
        classicalSecurityLevel: alg === '3DES168' ? 112 : 128,
        nistQuantumSecurityLevel: 0,
        quantumSafe: false,
        cryptoFunctions: ['encrypt', 'decrypt'],
        file: e.path,
      });
    }

    // Signatures / Certificates
    if (/\b(ML-DSA-87|MLDSA87|FIPS\s*204)\b/i.test(text)) {
      addAsset({
        name: 'ML-DSA-87',
        assetType: 'algorithm',
        primitive: 'signature',
        parameterSetIdentifier: '87',
        mode: 'pure',
        oid: '2.16.840.1.101.3.4.3.19',
        classicalSecurityLevel: 256,
        nistQuantumSecurityLevel: 5,
        quantumSafe: true,
        cryptoFunctions: ['sign', 'verify'],
        file: e.path,
      });
    }
    if (/\b(RSA-?2048|RSA_WITH_|sha256WithRSAEncryption)\b/i.test(text)) {
      addAsset({
        name: 'RSA-2048',
        assetType: 'algorithm',
        primitive: 'pke',
        parameterSetIdentifier: '2048',
        mode: 'pkcs1v15',
        oid: '1.2.840.113549.1.1.11',
        classicalSecurityLevel: 112,
        nistQuantumSecurityLevel: 0,
        quantumSafe: false,
        cryptoFunctions: ['sign', 'verify', 'encrypt'],
        file: e.path,
      });
    }

    // Hashes & Password Verifiers
    if (/\bSHA2_512\b|\bSHA-?512\b|\bSHA3-?512\b/i.test(text)) {
      addAsset({
        name: 'SHA-512',
        assetType: 'algorithm',
        primitive: 'hash',
        parameterSetIdentifier: '512',
        oid: '2.16.840.1.101.3.4.2.3',
        classicalSecurityLevel: 256,
        nistQuantumSecurityLevel: 5,
        quantumSafe: true,
        cryptoFunctions: ['digest'],
        file: e.path,
      });
    }
    if (/PASSWORD_VERSIONS[^\n]*10G|"10G"|ALLOWED_LOGON_VERSION_SERVER\s*=\s*(8|9|10)\b/i.test(text)) {
      addAsset({
        name: 'Oracle-10G-DES-Verifier',
        assetType: 'algorithm',
        primitive: 'hash',
        parameterSetIdentifier: '56',
        oid: '1.3.14.3.2.7',
        classicalSecurityLevel: 56,
        nistQuantumSecurityLevel: 0,
        quantumSafe: false,
        cryptoFunctions: ['digest'],
        file: e.path,
      });
    }
  }

  // Always include baseline KMS / keystore material descriptor for the target topology
  addAsset({
    name: `Oracle-${versionSpec.id}-KMS-${topologySpec.id}`,
    assetType: 'related-crypto-material',
    materialType: 'secret-key',
    kmsProvider: topologySpec.kmsProvider,
    quantumSafe: versionSpec.supportsTls13Pqc,
    file: entries[0]?.path || 'topology-baseline',
  });

  return assets;
}

/**
 * Helper to create a structured rule definition.
 */
function defineRule(def) {
  return Object.freeze({
    cves: [],
    frameworks: ['CIS-ORACLE-19C-2.0.0'],
    pqcImpact: 'NONE',
    ...def,
  });
}

/**
 * Canonical 69 deterministic rules across 8 categories.
 */
export const AUDIT_RULES = Object.freeze([
  // =========================================================================
  // CATEGORY 1: PQC-HNDL-RADAR (10 rules)
  // =========================================================================
  defineRule({
    id: 'ORCL-PQC-001',
    title: 'Listener vs Client sqlnet.ora PQC Parity Drift',
    category: 'PQC-HNDL-RADAR',
    severity: 'CRITICAL',
    frameworks: ['NSA-CNSA-2.0', 'EU-DORA', 'EU-NIS2', 'CIS-ORACLE-19C-2.0.0', 'CIS-ORACLE-26AI-1.0.0'],
    pqcImpact: 'SILENT_CLASSICAL_FALLBACK',
    description:
      'listener.ora and sqlnet.ora disagree on TLS_VERSION or TLS_KEY_EXCHANGE_GROUPS, causing Oracle Net to silently negotiate quantum-vulnerable classical ECDHE.',
    remediation:
      'Synchronize TLS_VERSION=1.3 and identical Oracle category tokens TLS_KEY_EXCHANGE_GROUPS=(hybrid,ml-kem) (or (ml-kem)) in both listener.ora and sqlnet.ora, then reload listener.',
    evaluate(ctx) {
      if (ctx.sqlnetEntries.length === 0 || ctx.listenerEntries.length === 0) return null;
      const vSql = (ctx.sqlnetTlsVersion || '').replace(/[\s()]/g, '').toLowerCase();
      const vLis = (ctx.listenerTlsVersion || '').replace(/[\s()]/g, '').toLowerCase();
      const kSql = (ctx.sqlnetKex || '').replace(/[\s()]/g, '').toLowerCase();
      const kLis = (ctx.listenerKex || '').replace(/[\s()]/g, '').toLowerCase();

      const versionDrift = vSql !== vLis && (vSql || vLis);
      const kexDrift = kSql !== kLis && (kSql || kLis);
      if (versionDrift || kexDrift) {
        const target = ctx.listenerEntries[0];
        return {
          file: target.path,
          line: 1,
          evidence: `sqlnet.ora(TLS_VERSION=${ctx.sqlnetTlsVersion || 'unset'}, KEX=${ctx.sqlnetKex || 'unset'}) != listener.ora(TLS_VERSION=${ctx.listenerTlsVersion || 'unset'}, KEX=${ctx.listenerKex || 'unset'})`,
        };
      }
      return null;
    },
  }),

  defineRule({
    id: 'ORCL-PQC-002',
    title: 'TLS 1.2 Classical ECDHE Silent Downgrade Exposure',
    category: 'PQC-HNDL-RADAR',
    severity: 'CRITICAL',
    frameworks: ['NSA-CNSA-2.0', 'EU-DORA', 'PCI-DSS-4.0', 'GDPR-ART-32'],
    pqcImpact: 'HNDL_SHOR_VULNERABLE',
    description:
      'Configuration allows TLS 1.2 or earlier, permitting silent downgrade to Shor-vulnerable classical ECDHE/RSA key exchange vulnerable to Harvest-Now-Decrypt-Later (HNDL) collection.',
    remediation:
      'Pin TLS_VERSION=1.3 exclusively in both sqlnet.ora and listener.ora (requires Oracle RU >= 19.33+Dec2026CSPU or 23.26.4+Dec2026CSPU) and remove 1.2 fallback values.',
    evaluate(ctx) {
      return findFirstMatch(
        ctx.entries,
        /\b(?:TLS_VERSION|SSL_VERSION)\s*=\s*[^\r\n]*(?:1\.2|1\.1|1\.0|TLSv1\.2|SSLv3)/i
      );
    },
  }),

  defineRule({
    id: 'ORCL-PQC-003',
    title: 'False NNE Diffie-Hellman Quantum Safety Illusion',
    category: 'PQC-HNDL-RADAR',
    severity: 'HIGH',
    frameworks: ['NSA-CNSA-2.0', 'EU-DORA', 'EU-NIS2', 'DISA-STIG-ORACLE'],
    pqcImpact: 'HNDL_DH_SHOR_VULNERABLE',
    description:
      'Oracle Native Network Encryption (SQLNET.ENCRYPTION_SERVER / NATIVE_NETWORK_ENCRYPTION) is active without TLS 1.3 ML-KEM hybrid protection. NNE uses classical Diffie-Hellman key exchange, which is broken by Shor’s algorithm.',
    remediation:
      'Migrate transport encryption to TCPS TLS 1.3 with TLS_KEY_EXCHANGE_GROUPS=(hybrid,ml-kem) (or terminate ML-KEM-1024 TLS at a CMAN 26ai / PQC proxy when on managed RDS).',
    evaluate(ctx) {
      if (ctx.hasPqcKexAnywhere) return null;
      return findFirstMatch(
        ctx.entries,
        /\b(?:SQLNET\.ENCRYPTION_(?:SERVER|CLIENT)\s*=\s*(?:REQUIRED|REQUESTED|ACCEPTED)|NATIVE_NETWORK_ENCRYPTION)\b/i
      );
    },
  }),

  defineRule({
    id: 'ORCL-PQC-004',
    title: 'Deprecated SSL_* or DB-Server WALLET_LOCATION Directives in 19.33+/26ai',
    category: 'PQC-HNDL-RADAR',
    severity: 'HIGH',
    frameworks: ['NSA-CNSA-2.0', 'CIS-ORACLE-19C-2.0.0', 'CIS-ORACLE-26AI-1.0.0', 'DISA-STIG-ORACLE'],
    pqcImpact: 'PQC_DIRECTIVE_INCOMPATIBLE',
    description:
      'Legacy SSL_VERSION, SSL_CIPHER_SUITES, SSL_CLIENT_AUTHENTICATION, or DB-server WALLET_LOCATION directives are deprecated in Oracle 19.33+/23ai/26ai (note: a single WALLET_LOCATION remains valid on CMAN 26ai Traffic Director).',
    remediation:
      'Replace DB-server WALLET_LOCATION with database-managed WALLET_ROOT and replace SSL_* directives with TLS_VERSION, TLS_CIPHER_SUITES, TLS_KEY_EXCHANGE_GROUPS=(hybrid,ml-kem), and TLS_CLIENT_AUTHENTICATION.',
    evaluate(ctx) {
      if (!ctx.versionSpec.supportsWalletRoot) return null;
      const sslHit = findFirstMatch(
        ctx.entries,
        /\b(?:SSL_VERSION|SSL_CIPHER_SUITES|SSL_CLIENT_AUTHENTICATION|SSL_SERVER_DN_MATCH)\s*=/i
      );
      if (sslHit) return sslHit;
      // Exempt cman.ora from WALLET_LOCATION deprecation (valid single entry on CMAN 26ai)
      return findFirstMatch(
        ctx.entries,
        /\bWALLET_LOCATION\s*=/i,
        (e) => !e.isCman && !e.base.includes('cman')
      );
    },
  }),

  defineRule({
    id: 'ORCL-PQC-005',
    title: 'Missing or Non-Canonical TLS_KEY_EXCHANGE_GROUPS=(hybrid,ml-kem) (FIPS 203)',
    category: 'PQC-HNDL-RADAR',
    severity: 'CRITICAL',
    frameworks: ['NSA-CNSA-2.0', 'EU-DORA', 'EU-NIS2', 'GDPR-ART-32', 'CIS-ORACLE-26AI-1.0.0'],
    pqcImpact: 'HNDL_NO_ML_KEM',
    description:
      'Oracle Net TLS configuration omits official Oracle 19.33+/26ai category tokens TLS_KEY_EXCHANGE_GROUPS=(hybrid,ml-kem) or (ml-kem), retains classical ec/weak tokens, or uses invalid OpenSSL curve names.',
    remediation:
      'Set TLS_KEY_EXCHANGE_GROUPS=(hybrid,ml-kem) or (ml-kem) in both sqlnet.ora and listener.ora (strip ec and weak tokens).',
    evaluate(ctx) {
      const tlsFiles = ctx.entries.filter(
        (e) =>
          e.isSqlnet ||
          e.isListener ||
          /\bTLS_VERSION\b|\bPROTOCOL\s*=\s*TCPS\b/i.test(e.clean)
      );
      if (tlsFiles.length === 0) return null;
      for (const e of tlsFiles) {
        const hasGroup = /^\s*TLS_KEY_EXCHANGE_GROUPS\s*=\s*([^\r\n]+)/im.exec(e.clean);
        if (!hasGroup) {
          return {
            file: e.path,
            line: 1,
            evidence: `${e.base} configures Oracle Net / TLS without TLS_KEY_EXCHANGE_GROUPS=(hybrid,ml-kem)`,
          };
        }
        const val = hasGroup[1].trim();
        const tokens = val
          .replace(/[()]/g, '')
          .split(/[\s,:]+/)
          .map((t) => t.trim().toLowerCase())
          .filter(Boolean);
        const hasValidOraclePqcToken = tokens.some((t) => t === 'hybrid' || t === 'ml-kem');
        const hasWeakOrLegacyToken = tokens.some((t) => t === 'ec' || t === 'weak');
        const hasRawOpenSslCurveTypo = tokens.some((t) => /x25519mlkem|secp384r1mlkem|^mlkem\d+$/i.test(t));
        if (!hasValidOraclePqcToken || hasWeakOrLegacyToken || hasRawOpenSslCurveTypo) {
          const line = lineNumberAt(e.clean, hasGroup.index);
          return {
            file: e.path,
            line,
            evidence: extractLineSnippet(e.raw, line),
          };
        }
      }
      return null;
    },
  }),

  defineRule({
    id: 'ORCL-PQC-006',
    title: 'Missing CNSA 2.0 Cipher Suite TLS_AES_256_GCM_SHA384',
    category: 'PQC-HNDL-RADAR',
    severity: 'HIGH',
    frameworks: ['NSA-CNSA-2.0', 'DISA-STIG-ORACLE', 'PCI-DSS-4.0'],
    pqcImpact: 'GROVER_128BIT_SYMMETRIC',
    description:
      'TLS cipher suite configuration omits 256-bit CNSA 2.0 cipher TLS_AES_256_GCM_SHA384 or allows 128-bit/legacy CBC/RSA cipher suites.',
    remediation:
      'Set TLS_CIPHER_SUITES=(TLS_AES_256_GCM_SHA384) in sqlnet.ora and listener.ora to maintain >= 128-bit post-quantum Grover security.',
    evaluate(ctx) {
      const weak = findFirstMatch(
        ctx.entries,
        /\b(?:TLS_CIPHER_SUITES|SSL_CIPHER_SUITES)\s*=\s*[^\r\n]*(?:TLS_AES_128_GCM_SHA256|AES128|3DES|RC4|CBC_SHA|SSL_RSA_WITH)/i
      );
      if (weak) return weak;
      for (const e of ctx.entries) {
        const m = /^\s*TLS_CIPHER_SUITES\s*=\s*([^\r\n]+)/im.exec(e.clean);
        if (m && !/TLS_AES_256_GCM_SHA384/i.test(m[1])) {
          const line = lineNumberAt(e.clean, m.index);
          return { file: e.path, line, evidence: extractLineSnippet(e.raw, line) };
        }
      }
      return null;
    },
  }),

  defineRule({
    id: 'ORCL-PQC-007',
    title: 'Legacy AES128 / AES196 / 3DES168 / GOST / SEED TDE Tablespace Encryption',
    category: 'PQC-HNDL-RADAR',
    severity: 'HIGH',
    frameworks: ['NSA-CNSA-2.0', 'DISA-STIG-ORACLE', 'PCI-DSS-4.0', 'HIPAA', 'GDPR-ART-32', 'CIS-ORACLE-26AI-1.0.0'],
    pqcImpact: 'GROVER_WEAK_TDE_AT_REST',
    description:
      'Transparent Data Encryption (TDE) uses AES128, AES196, 3DES168, GOST, or SEED instead of Grover-resistant AES256 (Oracle 26ai automatically uses XTS cipher mode for AES256 when COMPATIBLE >= 23.0.0).',
    remediation:
      "Perform online TDE tablespace rekey: ALTER TABLESPACE <ts> ENCRYPTION ONLINE USING 'AES256' REKEY; (verifying CIPHERMODE='XTS' on >=23ai/26ai via V$DATABASE_KEY_INFO).",
    evaluate(ctx) {
      const m = findFirstMatch(
        ctx.entries,
        /(?:ENCRYPT(?:ION)?(?:\s+ONLINE)?\s+USING\s+['"]?(?:AES128|AES196|3DES168|GOST|SEED)['"]?|ENCRYPTIONALG["']?\s*[:=]\s*["']?(?:AES128|AES196|3DES168|GOST|SEED)|"algorithm"\s*:\s*"(?:AES128|AES196|3DES168|GOST|SEED)")/i
      );
      if (m) return m;
      if ((ctx.versionSpec?.numericMajor || 19) >= 23) {
        const cfb = findFirstMatch(ctx.entries, /"cipherMode"\s*:\s*"CFB"/i);
        if (cfb) return cfb;
      }
      return null;
    },
  }),

  defineRule({
    id: 'ORCL-PQC-008',
    title: 'Legacy 10G Password Verifiers Present (DES-Based Hash)',
    category: 'PQC-HNDL-RADAR',
    severity: 'CRITICAL',
    frameworks: ['CIS-ORACLE-19C-2.0.0', 'CIS-ORACLE-26AI-1.0.0', 'DISA-STIG-ORACLE', 'PCI-DSS-4.0', 'SOX'],
    pqcImpact: 'BROKEN_LEGACY_VERIFIER',
    description:
      'Database accounts retain legacy 10G DES-based case-insensitive password verifiers or allow 10G logon protocols.',
    remediation:
      'Set SQLNET.ALLOWED_LOGON_VERSION_SERVER=12a, rotate affected user passwords to regenerate 12C PBKDF2-HMAC-SHA512 verifiers, and confirm DBA_USERS.PASSWORD_VERSIONS excludes 10G.',
    evaluate(ctx) {
      const m = findFirstMatch(
        ctx.entries,
        /(?:PASSWORD_VERSIONS[^\r\n]*\b10G\b|"passwordVersions"\s*:\s*"[^"]*10G|SQLNET\.ALLOWED_LOGON_VERSION_SERVER\s*=\s*(?:8|9|10)\b)/i
      );
      if (m) return m;
      for (const e of ctx.entries) {
        if (e.json?.security?.legacy10gVerifiersCount > 0) {
          return {
            file: e.path,
            line: 1,
            evidence: `legacy10gVerifiersCount=${e.json.security.legacy10gVerifiersCount}`,
          };
        }
      }
      return null;
    },
  }),

  defineRule({
    id: 'ORCL-PQC-009',
    title: 'Classical RSA/ECDSA Wallet Certificates Without ML-DSA-87 Readiness',
    category: 'PQC-HNDL-RADAR',
    severity: 'MEDIUM',
    frameworks: ['NSA-CNSA-2.0', 'EU-DORA', 'EU-NIS2'],
    pqcImpact: 'SHOR_VULNERABLE_CERT_AUTH',
    description:
      'Wallet or X.509 certificate configuration relies solely on RSA-2048 or ECDSA-P256 without FIPS 204 ML-DSA-87 certificate provisioning on a PQC-capable Oracle version.',
    remediation:
      'Provision FIPS 204 ML-DSA-87 (or hybrid X.509) wallet certificates via orapki / OKV on Oracle 19.33+Dec2026CSPU or 23.26.4+Dec2026CSPU.',
    evaluate(ctx) {
      if (!ctx.versionSpec.supportsMlDsaCerts) return null;
      if (/\b(?:ML-DSA-87|MLDSA87|FIPS\s*204)\b/i.test(ctx.allClean)) return null;
      return findFirstMatch(
        ctx.entries,
        /\b(?:RSA-?2048|sha256WithRSAEncryption|ECDSA-?P256|key_algorithm["'\s:=]+RSA)\b/i
      );
    },
  }),

  defineRule({
    id: 'ORCL-PQC-010',
    title: 'Oracle Release Update Below Dec 2026 CSPU Safe Baseline (19.33 / 21.24 / 23.26.4 + Dec2026CSPU)',
    category: 'PQC-HNDL-RADAR',
    severity: 'CRITICAL',
    cves: ['CVE-2026-127506', 'CVE-2026-127507', 'CVE-2026-75803', 'CVE-2026-71100', 'CVE-2025-9230'],
    frameworks: ['NSA-CNSA-2.0', 'EU-DORA', 'EU-NIS2', 'EU-CRA-2027', 'CIS-ORACLE-26AI-1.0.0'],
    pqcImpact: 'MISSING_NATIVE_PQC_RU',
    description:
      'Reported Oracle Release Update predates 19.33 / 21.24 / 23.26.4 or lacks the Dec 15 2026 CSPU overlay (MOS KB942841), leaving the database exposed to CVE-2026-127506 (CVSS 9.9 Oracle Text), CVE-2026-127507 (CVSS 9.8 Oracle24Shell on <=19.32/<=21.24/<=23.26.3), and CVE-2026-75803 (CVSS 9.1 OpenSSL).',
    remediation:
      'Apply Oracle RU 19.33+Dec2026CSPU, 21.24+Dec2026CSPU, or 23.26.4+Dec2026CSPU (MOS KB942841) and confirm next-gen OpenSSL 3.5+ crypto_provider is active.',
    evaluate(ctx) {
      for (const e of ctx.entries) {
        const db = e.json?.database;
        const ruFromJson = db?.releaseUpdate || db?.ru || db?.ruVersion;
        const cspuFlagJson = db?.dec2026CspuApplied ?? e.json?.dec2026CspuApplied;
        if (ruFromJson) {
          const ru = String(ruFromJson);
          const hasCspuToken = /dec2026cspu|kb942841|cspu.?2026.?12/i.test(ru) || cspuFlagJson === true;
          if (ru.startsWith('19.') && compareRuVersion(ru, '19.33') < 0) {
            return { file: e.path, line: 1, evidence: `Oracle 19c RU ${ru} < required 19.33+Dec2026CSPU` };
          }
          if (ru.startsWith('21.') && compareRuVersion(ru, '21.24') < 0) {
            return { file: e.path, line: 1, evidence: `Oracle 21c RU ${ru} < required 21.24+Dec2026CSPU` };
          }
          if (ru.startsWith('23.') && compareRuVersion(ru, '23.26.4') < 0) {
            return { file: e.path, line: 1, evidence: `Oracle 23ai/26ai RU ${ru} < required 23.26.4+Dec2026CSPU` };
          }
          if ((ru.startsWith('19.33') || ru.startsWith('21.24') || ru.startsWith('23.26.4')) && !hasCspuToken) {
            return {
              file: e.path,
              line: 1,
              evidence: `Bare RU ${ru} lacks Dec 15 2026 CSPU overlay (MOS KB942841 — exposed to CVE-2026-127506 CVSS 9.9)`,
            };
          }
        }
        const m = /\b(?:release_update|oracle_ru|patch_level)["'\s:=]+(19\.\d+|21\.\d+|23\.\d+(?:\.\d+)?)/i.exec(
          e.clean
        );
        if (m) {
          const ru = m[1];
          const minRu = ru.startsWith('19.') ? '19.33' : ru.startsWith('21.') ? '21.24' : '23.26.4';
          const hasCspuText = /dec2026cspu|kb942841|cspu_2026_12|dec2026CspuApplied["'\s:=]+true/i.test(e.clean);
          if (compareRuVersion(ru, minRu) < 0) {
            const line = lineNumberAt(e.clean, m.index);
            return { file: e.path, line, evidence: `Detected RU ${ru} < minimum safe baseline ${minRu}+Dec2026CSPU` };
          }
          if (compareRuVersion(ru, minRu) === 0 && !hasCspuText) {
            const line = lineNumberAt(e.clean, m.index);
            return { file: e.path, line, evidence: `Bare RU ${ru} missing Dec 15 2026 CSPU overlay (CVE-2026-127506 CVSS 9.9)` };
          }
        }
      }
      return null;
    },
  }),

  // =========================================================================
  // CATEGORY 2: NETWORK-TNS (9 rules)
  // =========================================================================
  defineRule({
    id: 'ORCL-NET-001',
    title: 'CVE-2012-1675 TNS Listener Poisoning Unmitigated (Missing VNCR / COST)',
    category: 'NETWORK-TNS',
    severity: 'CRITICAL',
    cves: ['CVE-2012-1675'],
    frameworks: ['CIS-ORACLE-19C-2.0.0', 'DISA-STIG-ORACLE', 'PCI-DSS-4.0'],
    description:
      'listener.ora lacks VALID_NODE_CHECKING_REGISTRATION_<LISTENER>=SUBNET|LOCAL (12c–26ai) or COST SECURE_REGISTER_<LISTENER>=(IPC) (11g), leaving the TNS listener vulnerable to remote rogue registration.',
    remediation:
      'Add VALID_NODE_CHECKING_REGISTRATION_LISTENER=SUBNET (12c+) or SECURE_REGISTER_LISTENER=(IPC) (11g COST) to listener.ora.',
    evaluate(ctx) {
      if (ctx.listenerEntries.length === 0) return null;
      for (const e of ctx.listenerEntries) {
        const hasVncr =
          /VALID_NODE_CHECKING_REGISTRATION_\w+\s*=\s*(?:SUBNET|LOCAL|ON|1|2)\b/i.test(e.clean);
        const hasCost = /SECURE_REGISTER_\w+\s*=\s*\(?\s*(?:IPC|TCPS)/i.test(e.clean);
        const explicitlyOff =
          /VALID_NODE_CHECKING_REGISTRATION_\w+\s*=\s*(?:OFF|0)\b/i.exec(e.clean);
        if (explicitlyOff) {
          const line = lineNumberAt(e.clean, explicitlyOff.index);
          return { file: e.path, line, evidence: extractLineSnippet(e.raw, line) };
        }
        if (ctx.version === '11g' ? !hasCost : !hasVncr && !hasCost) {
          return {
            file: e.path,
            line: 1,
            evidence: `${e.base} missing VNCR (VALID_NODE_CHECKING_REGISTRATION) / COST protection`,
          };
        }
      }
      return null;
    },
  }),

  defineRule({
    id: 'ORCL-NET-002',
    title: 'Plaintext Oracle Net Port 1521 (TCP) Exposed',
    category: 'NETWORK-TNS',
    severity: 'CRITICAL',
    cves: ['CVE-2026-71100'],
    frameworks: ['CIS-ORACLE-19C-2.0.0', 'NSA-CNSA-2.0', 'PCI-DSS-4.0', 'GDPR-ART-32'],
    pqcImpact: 'PLAINTEXT_INTERCEPTION',
    description:
      'Unencrypted PROTOCOL=TCP on port 1521 is exposed in listener, TNS, or cloud firewall configuration instead of TCPS on port 2484.',
    remediation:
      'Remove TCP port 1521 endpoints, bind exclusively to PROTOCOL=TCPS on PORT=2484 with TLS 1.3 ML-KEM, and block TCP 1521 in host/VPC firewalls.',
    evaluate(ctx) {
      return findFirstMatch(
        ctx.entries,
        /(?:PROTOCOL\s*=\s*TCP\s*\)\s*\([^)]*PORT\s*=\s*1521|PORT\s*=\s*1521\s*\)\s*\([^)]*PROTOCOL\s*=\s*TCP|(?:from_port|to_port|port)\s*[:=]\s*1521\b)/i
      );
    },
  }),

  defineRule({
    id: 'ORCL-NET-003',
    title: 'Missing ADMIN_RESTRICTIONS_<LISTENER>=ON',
    category: 'NETWORK-TNS',
    severity: 'HIGH',
    frameworks: ['CIS-ORACLE-19C-2.0.0', 'DISA-STIG-ORACLE'],
    description:
      'TNS listener allows runtime administrative SET modifications via lsnrctl because ADMIN_RESTRICTIONS_<LISTENER>=ON is missing or set to OFF.',
    remediation: 'Set ADMIN_RESTRICTIONS_LISTENER=ON in listener.ora and restart the listener.',
    evaluate(ctx) {
      if (ctx.listenerEntries.length === 0) return null;
      for (const e of ctx.listenerEntries) {
        const off = /ADMIN_RESTRICTIONS_\w+\s*=\s*OFF\b/i.exec(e.clean);
        if (off) {
          const line = lineNumberAt(e.clean, off.index);
          return { file: e.path, line, evidence: extractLineSnippet(e.raw, line) };
        }
        if (!/ADMIN_RESTRICTIONS_\w+\s*=\s*ON\b/i.test(e.clean)) {
          return {
            file: e.path,
            line: 1,
            evidence: `${e.base} omits ADMIN_RESTRICTIONS_<LISTENER>=ON`,
          };
        }
      }
      return null;
    },
  }),

  defineRule({
    id: 'ORCL-NET-004',
    title: 'Missing TCP.VALIDNODE_CHECKING=YES & TCP.INVITED_NODES',
    category: 'NETWORK-TNS',
    severity: 'HIGH',
    cves: ['CVE-2026-71100'],
    frameworks: ['CIS-ORACLE-19C-2.0.0', 'DISA-STIG-ORACLE', 'EU-NIS2'],
    description:
      'sqlnet.ora does not restrict inbound client IPs using TCP.VALIDNODE_CHECKING=YES and an explicit TCP.INVITED_NODES allow-list.',
    remediation:
      'Configure TCP.VALIDNODE_CHECKING=YES and TCP.INVITED_NODES=(<approved_app_ips>) in sqlnet.ora.',
    evaluate(ctx) {
      if (ctx.sqlnetEntries.length === 0) return null;
      for (const e of ctx.sqlnetEntries) {
        const disabled = /TCP\.VALIDNODE_CHECKING\s*=\s*NO\b/i.exec(e.clean);
        if (disabled) {
          const line = lineNumberAt(e.clean, disabled.index);
          return { file: e.path, line, evidence: extractLineSnippet(e.raw, line) };
        }
        const hasCheck = /TCP\.VALIDNODE_CHECKING\s*=\s*YES\b/i.test(e.clean);
        const hasInvited = /TCP\.INVITED_NODES\s*=\s*\([^)]+\)/i.test(e.clean);
        if (!hasCheck || !hasInvited) {
          const missing = !hasCheck && !hasInvited
            ? 'TCP.VALIDNODE_CHECKING=YES and TCP.INVITED_NODES allow-list'
            : !hasCheck
              ? 'TCP.VALIDNODE_CHECKING=YES'
              : 'TCP.INVITED_NODES allow-list';
          return {
            file: e.path,
            line: 1,
            evidence: `${e.base} missing ${missing}`,
          };
        }
      }
      return null;
    },
  }),

  defineRule({
    id: 'ORCL-NET-005',
    title: 'Weak SQLNET.ALLOWED_LOGON_VERSION_SERVER (< 12a)',
    category: 'NETWORK-TNS',
    severity: 'HIGH',
    frameworks: ['CIS-ORACLE-19C-2.0.0', 'DISA-STIG-ORACLE', 'PCI-DSS-4.0'],
    description:
      'SQLNET.ALLOWED_LOGON_VERSION_SERVER is below 12a (on Oracle 12c–26ai), permitting legacy SHA-1 / DES authentication handshakes.',
    remediation:
      'Set SQLNET.ALLOWED_LOGON_VERSION_SERVER=12a and SQLNET.ALLOWED_LOGON_VERSION_CLIENT=12a in sqlnet.ora.',
    evaluate(ctx) {
      if (ctx.version === '11g') return null;
      const weak = findFirstMatch(
        ctx.entries,
        /SQLNET\.ALLOWED_LOGON_VERSION_SERVER\s*=\s*(?:8|9|10|11|12(?!a))\b/i
      );
      if (weak) return weak;
      if (ctx.sqlnetEntries.length > 0) {
        for (const e of ctx.sqlnetEntries) {
          if (!/SQLNET\.ALLOWED_LOGON_VERSION_SERVER\s*=\s*12a\b/i.test(e.clean)) {
            return {
              file: e.path,
              line: 1,
              evidence: `${e.base} omits SQLNET.ALLOWED_LOGON_VERSION_SERVER=12a`,
            };
          }
        }
      }
      return null;
    },
  }),

  defineRule({
    id: 'ORCL-NET-006',
    title: 'CVE-2026-71100 RDBMS / Oracle Net Non-mTLS Access Control Exposure',
    category: 'NETWORK-TNS',
    severity: 'MEDIUM',
    cves: ['CVE-2026-71100'],
    frameworks: ['EU-NIS2', 'EU-DORA', 'DISA-STIG-ORACLE', 'CIS-ORACLE-19C-2.0.0'],
    description:
      'Oracle Database Server RDBMS over Oracle Net on affected versions (19c/21c/23ai/26ai <=23.26.3) lacks mutual TLS (TLS_CLIENT_AUTHENTICATION=TRUE) or allows unauthenticated TNS probing (CVE-2026-71100, CVSS 5.3 MEDIUM).',
    remediation:
      'Apply RU >= 19.33 / 21.24 / 23.26.4 (+ Dec 2026 CSPU), enforce TLS_CLIENT_AUTHENTICATION=TRUE on TCPS :2484, disable TCP :1521, and enable TCP.VALIDNODE_CHECKING=YES.',
    evaluate(ctx) {
      const m = findFirstMatch(
        ctx.entries,
        /\b(?:TLS_CLIENT_AUTHENTICATION|SSL_CLIENT_AUTHENTICATION)\s*=\s*FALSE\b/i
      );
      if (m) return m;
      if (['19c', '21c', '23ai', '26ai'].includes(ctx.version) && ctx.listenerEntries.length > 0) {
        for (const e of ctx.listenerEntries) {
          if (
            /PROTOCOL\s*=\s*TCP\b/i.test(e.clean) &&
            !/TLS_CLIENT_AUTHENTICATION\s*=\s*TRUE\b/i.test(ctx.allClean)
          ) {
            return {
              file: e.path,
              line: 1,
              evidence: `Oracle ${ctx.version} listener exposes non-mTLS Oracle Net endpoint (CVE-2026-71100 CVSS 5.3 exposure)`,
            };
          }
        }
      }
      return null;
    },
  }),

  defineRule({
    id: 'ORCL-NET-007',
    title: 'EXTPROC / PLSExtProc Exposed on Primary Listener',
    category: 'NETWORK-TNS',
    severity: 'MEDIUM',
    frameworks: ['CIS-ORACLE-19C-2.0.0', 'DISA-STIG-ORACLE'],
    description:
      'External procedure (PLSExtProc / extproc) entry is registered on the primary listener, increasing OS command execution attack surface.',
    remediation:
      'Remove PLSExtProc from the primary listener.ora or isolate external procedures onto a dedicated IPC-only OS-restricted listener.',
    evaluate(ctx) {
      return findFirstMatch(ctx.entries, /\b(?:PLSExtProc|PROGRAM\s*=\s*extproc)\b/i);
    },
  }),

  defineRule({
    id: 'ORCL-NET-008',
    title: 'Missing or Excessive INBOUND_CONNECT_TIMEOUT',
    category: 'NETWORK-TNS',
    severity: 'MEDIUM',
    frameworks: ['CIS-ORACLE-19C-2.0.0'],
    description:
      'INBOUND_CONNECT_TIMEOUT is missing, zero, or > 60 seconds, exposing the listener to slow-handshake connection exhaustion.',
    remediation:
      'Set SQLNET.INBOUND_CONNECT_TIMEOUT=60 in sqlnet.ora and INBOUND_CONNECT_TIMEOUT_LISTENER=60 in listener.ora.',
    evaluate(ctx) {
      const bad = findFirstMatch(
        ctx.entries,
        /\b(?:SQLNET\.INBOUND_CONNECT_TIMEOUT|INBOUND_CONNECT_TIMEOUT_\w+)\s*=\s*(?:0|[7-9]\d|\d{3,})\b/i
      );
      if (bad) return bad;
      return null;
    },
  }),

  defineRule({
    id: 'ORCL-NET-009',
    title: 'Server Release Banner Disclosure Enabled (SEC_RETURN_SERVER_RELEASE_BANNER)',
    category: 'NETWORK-TNS',
    severity: 'MEDIUM',
    cves: ['CVE-2026-71100'],
    frameworks: ['CIS-ORACLE-19C-2.0.0', 'DISA-STIG-ORACLE'],
    description:
      'SEC_RETURN_SERVER_RELEASE_BANNER=TRUE discloses exact Oracle patch versions to unauthenticated network scanners.',
    remediation: 'Set SEC_RETURN_SERVER_RELEASE_BANNER=FALSE in spfile/init.ora.',
    evaluate(ctx) {
      return findFirstMatch(ctx.entries, /\bSEC_RETURN_SERVER_RELEASE_BANNER\s*=\s*TRUE\b/i);
    },
  }),

  // =========================================================================
  // CATEGORY 3: AUTH-PRIVILEGES (10 rules)
  // =========================================================================
  defineRule({
    id: 'ORCL-AUTH-001',
    title: 'CIS 19c v2.0.0 Password Profile Thresholds Violated',
    category: 'AUTH-PRIVILEGES',
    severity: 'HIGH',
    frameworks: ['CIS-ORACLE-19C-2.0.0', 'DISA-STIG-ORACLE', 'PCI-DSS-4.0', 'HIPAA', 'SOX'],
    description:
      'Database user profile allows UNLIMITED or excessive FAILED_LOGIN_ATTEMPTS (>5), PASSWORD_LIFE_TIME (>90/UNLIMITED), PASSWORD_VERIFY_FUNCTION=NULL, or PASSWORD_REUSE_MAX=UNLIMITED.',
    remediation:
      'Enforce CIS profile limits: FAILED_LOGIN_ATTEMPTS 5, PASSWORD_LOCK_TIME 1, PASSWORD_LIFE_TIME 90, PASSWORD_REUSE_TIME 365, PASSWORD_REUSE_MAX 20, PASSWORD_VERIFY_FUNCTION ORA12C_STRONG_VERIFY_FUNCTION.',
    evaluate(ctx) {
      return findFirstMatch(
        ctx.entries,
        /\b(?:FAILED_LOGIN_ATTEMPTS\s+(?:UNLIMITED|[6-9]\d*|\d{2,})|PASSWORD_LIFE_TIME\s+(?:UNLIMITED|180|365)|PASSWORD_VERIFY_FUNCTION\s+NULL)\b/i
      );
    },
  }),

  defineRule({
    id: 'ORCL-AUTH-002',
    title: 'Dangerous Execute Privileges Granted to PUBLIC (UTL_FILE / UTL_HTTP / UTL_TCP / DBMS_JAVA)',
    category: 'AUTH-PRIVILEGES',
    severity: 'CRITICAL',
    frameworks: ['CIS-ORACLE-19C-2.0.0', 'DISA-STIG-ORACLE', 'SOX', 'PCI-DSS-4.0'],
    description:
      'PUBLIC holds EXECUTE privilege on high-risk OS, network, or Java packages (UTL_FILE, UTL_HTTP, UTL_TCP, UTL_SMTP, DBMS_JAVA, DBMS_JAVA_TEST, DBMS_LOB, DBMS_RANDOM).',
    remediation:
      'Revoke EXECUTE on UTL_FILE, UTL_HTTP, UTL_TCP, UTL_SMTP, and DBMS_JAVA* from PUBLIC (use rdsadmin.rdsadmin_util.revoke_sys_object on AWS RDS) and grant strictly to vetted schemas.',
    evaluate(ctx) {
      const m = findFirstMatch(
        ctx.entries,
        /GRANT\s+EXECUTE\s+ON\s+(?:SYS\.)?(?:UTL_FILE|UTL_HTTP|UTL_TCP|UTL_SMTP|DBMS_JAVA|DBMS_JAVA_TEST|DBMS_LOB|DBMS_RANDOM)\s+TO\s+PUBLIC\b/i
      );
      if (m) return m;
      for (const e of ctx.entries) {
        const pubPrivs = e.json?.security?.publicDangerousGrants;
        if (Array.isArray(pubPrivs) && pubPrivs.length > 0) {
          return {
            file: e.path,
            line: 1,
            evidence: `PUBLIC execute grants detected: ${pubPrivs.join(', ')}`,
          };
        }
      }
      return null;
    },
  }),

  defineRule({
    id: 'ORCL-AUTH-003',
    title: 'Dormant or Sample Default Oracle Accounts Left OPEN',
    category: 'AUTH-PRIVILEGES',
    severity: 'HIGH',
    frameworks: ['CIS-ORACLE-19C-2.0.0', 'DISA-STIG-ORACLE', 'SOX'],
    description:
      'Default or sample Oracle accounts (SCOTT, HR, OE, SH, IX, PM, BI, ANONYMOUS, XDB, CTXSYS, MDSYS, DBSNMP) are in OPEN status.',
    remediation:
      'Lock and expire unused default accounts: ALTER USER <account> ACCOUNT LOCK PASSWORD EXPIRE.',
    evaluate(ctx) {
      const m = findFirstMatch(
        ctx.entries,
        /(?:ALTER\s+USER\s+(?:SCOTT|HR|OE|SH|IX|PM|BI|ANONYMOUS|XDB|CTXSYS|MDSYS)\s+[^\r\n]*ACCOUNT\s+UNLOCK|"(?:SCOTT|HR|OE|SH|ANONYMOUS|DBSNMP)"\s*:\s*"OPEN")/i
      );
      if (m) return m;
      for (const e of ctx.entries) {
        const openDefaults = e.json?.security?.openDefaultAccounts;
        if (Array.isArray(openDefaults) && openDefaults.length > 0) {
          return {
            file: e.path,
            line: 1,
            evidence: `Open default accounts: ${openDefaults.join(', ')}`,
          };
        }
      }
      return null;
    },
  }),

  defineRule({
    id: 'ORCL-AUTH-004',
    title: 'REMOTE_OS_AUTHENT Enabled (Remote OS Trust Spoofing)',
    category: 'AUTH-PRIVILEGES',
    severity: 'CRITICAL',
    frameworks: ['CIS-ORACLE-19C-2.0.0', 'DISA-STIG-ORACLE', 'PCI-DSS-4.0'],
    description:
      'REMOTE_OS_AUTHENT=TRUE trusts unauthenticated remote client operating system usernames.',
    remediation: 'Set REMOTE_OS_AUTHENT=FALSE immediately and restart the database instance.',
    evaluate(ctx) {
      return findFirstMatch(ctx.entries, /\bREMOTE_OS_AUTHENT\s*=\s*TRUE\b/i);
    },
  }),

  defineRule({
    id: 'ORCL-AUTH-005',
    title: 'O7_DICTIONARY_ACCESSIBILITY Enabled',
    category: 'AUTH-PRIVILEGES',
    severity: 'CRITICAL',
    frameworks: ['CIS-ORACLE-19C-2.0.0', 'DISA-STIG-ORACLE', 'SOX'],
    description:
      'O7_DICTIONARY_ACCESSIBILITY=TRUE allows users with SELECT ANY TABLE to read SYS data dictionary tables including password hashes.',
    remediation: 'Set O7_DICTIONARY_ACCESSIBILITY=FALSE.',
    evaluate(ctx) {
      return findFirstMatch(ctx.entries, /\bO7_DICTIONARY_ACCESSIBILITY\s*=\s*TRUE\b/i);
    },
  }),

  defineRule({
    id: 'ORCL-AUTH-006',
    title: 'SEC_CASE_SENSITIVE_LOGON Disabled',
    category: 'AUTH-PRIVILEGES',
    severity: 'HIGH',
    frameworks: ['CIS-ORACLE-19C-2.0.0', 'DISA-STIG-ORACLE', 'PCI-DSS-4.0'],
    description:
      'SEC_CASE_SENSITIVE_LOGON=FALSE weakens password entropy by ignoring character case during authentication.',
    remediation: 'Set SEC_CASE_SENSITIVE_LOGON=TRUE.',
    evaluate(ctx) {
      return findFirstMatch(ctx.entries, /\bSEC_CASE_SENSITIVE_LOGON\s*=\s*FALSE\b/i);
    },
  }),

  defineRule({
    id: 'ORCL-AUTH-007',
    title: 'SEC_MAX_FAILED_LOGIN_ATTEMPTS Exceeds CIS Limit (> 3)',
    category: 'AUTH-PRIVILEGES',
    severity: 'HIGH',
    frameworks: ['CIS-ORACLE-19C-2.0.0', 'DISA-STIG-ORACLE'],
    description:
      'SEC_MAX_FAILED_LOGIN_ATTEMPTS is set higher than 3, allowing excessive brute-force guesses per connection.',
    remediation: 'Set SEC_MAX_FAILED_LOGIN_ATTEMPTS=3.',
    evaluate(ctx) {
      return findFirstMatch(
        ctx.entries,
        /\bSEC_MAX_FAILED_LOGIN_ATTEMPTS\s*=\s*(?:[4-9]|\d{2,})\b/i
      );
    },
  }),

  defineRule({
    id: 'ORCL-AUTH-008',
    title: 'Application Schema Owner Missing NO AUTHENTICATION (Schema-Only Account)',
    category: 'AUTH-PRIVILEGES',
    severity: 'MEDIUM',
    frameworks: ['CIS-ORACLE-19C-2.0.0', 'DISA-STIG-ORACLE'],
    description:
      'Schema-owning application account on Oracle 18c+ is created with a direct password instead of NO AUTHENTICATION (schema-only isolation).',
    remediation:
      'Convert data-owning schemas to schema-only accounts: ALTER USER <schema_owner> NO AUTHENTICATION.',
    evaluate(ctx) {
      if (!ctx.versionSpec.supportsSchemaOnlyAccounts) return null;
      return findFirstMatch(
        ctx.entries,
        /CREATE\s+USER\s+\w*(?:APP|OWNER|SCHEMA|DATA)\w*\s+IDENTIFIED\s+BY\s+(?!NO\s+AUTHENTICATION)/i
      );
    },
  }),

  defineRule({
    id: 'ORCL-AUTH-009',
    title: 'Excessive DBA / SYSDBA / ANY System Privileges Granted to Non-Admin Accounts',
    category: 'AUTH-PRIVILEGES',
    severity: 'CRITICAL',
    frameworks: ['CIS-ORACLE-19C-2.0.0', 'DISA-STIG-ORACLE', 'SOX', 'GDPR-ART-32'],
    description:
      'Over-broad DBA, SYSDBA, or ANY system privileges (ALTER SYSTEM, GRANT ANY PRIVILEGE, SELECT ANY TABLE) granted to application roles or PUBLIC.',
    remediation:
      'Revoke DBA and ANY system privileges from application users; on 23ai/26ai use least-privilege Schema Privileges (GRANT SELECT ANY TABLE ON SCHEMA <schema>).',
    evaluate(ctx) {
      return findFirstMatch(
        ctx.entries,
        /GRANT\s+(?:DBA|SYSDBA|ALTER\s+SYSTEM|GRANT\s+ANY\s+PRIVILEGE|SELECT\s+ANY\s+DICTIONARY)\s+TO\s+(?:PUBLIC|\w*APP\w*|\w*SVC\w*|\w*API\w*)/i
      );
    },
  }),

  defineRule({
    id: 'ORCL-AUTH-010',
    title: 'Legacy UTL_FILE_DIR Set or REMOTE_LOGIN_PASSWORDFILE=SHARED',
    category: 'AUTH-PRIVILEGES',
    severity: 'HIGH',
    frameworks: ['CIS-ORACLE-19C-2.0.0', 'DISA-STIG-ORACLE'],
    description:
      'Deprecated UTL_FILE_DIR parameter exposes arbitrary OS paths or REMOTE_LOGIN_PASSWORDFILE=SHARED permits cross-instance SYSDBA password sharing.',
    remediation:
      'Remove UTL_FILE_DIR in favor of scoped Oracle DIRECTORY objects and set REMOTE_LOGIN_PASSWORDFILE=EXCLUSIVE (or NONE).',
    evaluate(ctx) {
      return findFirstMatch(
        ctx.entries,
        /\b(?:UTL_FILE_DIR\s*=\s*[^\s\r\n]+|REMOTE_LOGIN_PASSWORDFILE\s*=\s*SHARED)\b/i
      );
    },
  }),

  // =========================================================================
  // CATEGORY 4: AUDITING-WORM (7 rules)
  // =========================================================================
  defineRule({
    id: 'ORCL-AUD-001',
    title: 'AUDIT_SYS_OPERATIONS Disabled',
    category: 'AUDITING-WORM',
    severity: 'CRITICAL',
    frameworks: ['CIS-ORACLE-19C-2.0.0', 'DISA-STIG-ORACLE', 'SOX', 'PCI-DSS-4.0', 'HIPAA'],
    description:
      'AUDIT_SYS_OPERATIONS=FALSE leaves privileged SYSDBA / SYSOPER activity completely unlogged.',
    remediation:
      'Set AUDIT_SYS_OPERATIONS=TRUE and forward OS audit trails to tamper-evident remote syslog/SIEM.',
    evaluate(ctx) {
      return findFirstMatch(ctx.entries, /\bAUDIT_SYS_OPERATIONS\s*=\s*FALSE\b/i);
    },
  }),

  defineRule({
    id: 'ORCL-AUD-002',
    title: 'Pure Unified Auditing Not Enabled on Oracle 12c–26ai',
    category: 'AUDITING-WORM',
    severity: 'HIGH',
    frameworks: ['CIS-ORACLE-19C-2.0.0', 'DISA-STIG-ORACLE', 'SOX', 'EU-DORA'],
    description:
      'Database on Oracle 12c+ runs in Mixed or Traditional auditing mode (UNIFIED_AUDITING=FALSE) instead of Pure Unified Auditing.',
    remediation:
      'Relink Oracle binary with uniaud_on (or confirm Pure Unified Auditing in 23ai/26ai) and enable ORA_CIS_RECOMMENDATIONS and ORA_SECURECONFIG policies.',
    evaluate(ctx) {
      if (!ctx.versionSpec.supportsUnifiedAudit) return null;
      const m = findFirstMatch(
        ctx.entries,
        /(?:UNIFIED_AUDITING["'\s:=]+FALSE|"unifiedAuditing"\s*:\s*false)/i
      );
      if (m) return m;
      return null;
    },
  }),

  defineRule({
    id: 'ORCL-AUD-003',
    title: 'Traditional Audit Disabled (AUDIT_TRAIL=NONE)',
    category: 'AUDITING-WORM',
    severity: 'HIGH',
    frameworks: ['CIS-ORACLE-19C-2.0.0', 'DISA-STIG-ORACLE', 'SOX', 'HIPAA'],
    description:
      'AUDIT_TRAIL=NONE disables database audit logging (critical on Oracle 11g traditional audit or mixed-mode instances).',
    remediation:
      'Set AUDIT_TRAIL=OS (or DB,EXTENDED / XML,EXTENDED) on 11g, or enable Pure Unified Auditing on 12c+.',
    evaluate(ctx) {
      return findFirstMatch(ctx.entries, /\bAUDIT_TRAIL\s*=\s*(?:NONE|FALSE)\b/i);
    },
  }),

  defineRule({
    id: 'ORCL-AUD-004',
    title: 'Critical CIS Unified Audit Policies Disabled',
    category: 'AUDITING-WORM',
    severity: 'MEDIUM',
    frameworks: ['CIS-ORACLE-19C-2.0.0', 'SOX', 'PCI-DSS-4.0'],
    description:
      'Mandatory CIS Unified Audit policies (ORA_CIS_RECOMMENDATIONS, ORA_SECURECONFIG, ORA_LOGON_FAILURES) are explicitly disabled via NOAUDIT POLICY.',
    remediation:
      'Enable mandatory unified policies: AUDIT POLICY ORA_CIS_RECOMMENDATIONS; AUDIT POLICY ORA_SECURECONFIG; AUDIT POLICY ORA_LOGON_FAILURES;',
    evaluate(ctx) {
      return findFirstMatch(
        ctx.entries,
        /\bNOAUDIT\s+POLICY\s+(?:ORA_CIS_RECOMMENDATIONS|ORA_SECURECONFIG|ORA_LOGON_FAILURES|ORA_ACCOUNT_MGMT)\b/i
      );
    },
  }),

  defineRule({
    id: 'ORCL-AUD-005',
    title: '21c+ Blockchain / Immutable Audit Table Missing SHA2_512 Hashing',
    category: 'AUDITING-WORM',
    severity: 'HIGH',
    frameworks: ['NSA-CNSA-2.0', 'EU-DORA', 'SOX'],
    pqcImpact: 'WEAK_AUDIT_CHAIN_HASH',
    description:
      'Blockchain table on Oracle 21c–26ai omits SHA2_512 cryptographic row chaining or allows short retention intervals.',
    remediation:
      'Specify NO DROP UNTIL 365 DAYS IDLE NO DELETE LOCKED HASHING USING "SHA2_512" VERSION "v1" on all compliance Blockchain Tables.',
    evaluate(ctx) {
      if (!ctx.versionSpec.supportsBlockchainTables) return null;
      for (const e of ctx.entries) {
        const m = /CREATE\s+BLOCKCHAIN\s+TABLE\s+[\s\S]{0,400};/i.exec(e.clean);
        if (m && !/SHA2_512/i.test(m[0])) {
          const line = lineNumberAt(e.clean, m.index);
          return { file: e.path, line, evidence: extractLineSnippet(e.raw, line) };
        }
      }
      return null;
    },
  }),

  defineRule({
    id: 'ORCL-AUD-006',
    title: 'Missing External Syslog Forwarding (AUDIT_SYSLOG_LEVEL)',
    category: 'AUDITING-WORM',
    severity: 'HIGH',
    frameworks: ['EU-DORA', 'PCI-DSS-4.0', 'DISA-STIG-ORACLE'],
    description:
      'AUDIT_SYSLOG_LEVEL is unset or explicitly disabled, allowing a privileged attacker to tamper with local audit logs.',
    remediation:
      'Set AUDIT_SYSLOG_LEVEL=\'LOCAL1.WARNING\' and ship syslog over TLS 1.3 to an external WORM SIEM.',
    evaluate(ctx) {
      return findFirstMatch(
        ctx.entries,
        /(?:AUDIT_SYSLOG_LEVEL\s*=\s*(?:''|""|NONE|NULL)|"auditSyslogEnabled"\s*:\s*false)/i
      );
    },
  }),

  defineRule({
    id: 'ORCL-AUD-007',
    title: 'Weak Database Link Governance (GLOBAL_NAMES=FALSE or PUBLIC DB Link)',
    category: 'AUDITING-WORM',
    severity: 'MEDIUM',
    frameworks: ['CIS-ORACLE-19C-2.0.0', 'SOX'],
    description:
      'GLOBAL_NAMES=FALSE or CREATE PUBLIC DATABASE LINK enables lateral movement across Oracle estates.',
    remediation:
      'Set GLOBAL_NAMES=TRUE, replace PUBLIC database links with private least-privilege links over TCPS, and audit CREATE DATABASE LINK.',
    evaluate(ctx) {
      return findFirstMatch(
        ctx.entries,
        /(?:\bGLOBAL_NAMES\s*=\s*FALSE\b|CREATE\s+PUBLIC\s+DATABASE\s+LINK\b)/i
      );
    },
  }),

  // =========================================================================
  // CATEGORY 5: AI-VECTOR-SHIELD & ORDS (9 rules)
  // =========================================================================
  defineRule({
    id: 'ORCL-AI-001',
    title: 'Oracle 23ai/26ai DBMS_SQL_FIREWALL Disabled',
    category: 'AI-VECTOR-SHIELD',
    severity: 'CRITICAL',
    frameworks: ['DISA-STIG-ORACLE', 'EU-DORA', 'EU-NIS2', 'GDPR-ART-32'],
    description:
      'Built-in Oracle 23ai/26ai SQL Firewall (DBMS_SQL_FIREWALL) is disabled, leaving SQL injection and prompt-to-SQL exfiltration vectors unblocked inside the database kernel.',
    remediation:
      'Enable SQL Firewall: EXEC DBMS_SQL_FIREWALL.ENABLE; capture baseline workload and enforce allow-lists with BLOCK => TRUE.',
    evaluate(ctx) {
      if (!ctx.versionSpec.supportsSqlFirewall) return null;
      const m = findFirstMatch(
        ctx.entries,
        /(?:DBMS_SQL_FIREWALL\.DISABLE|"sqlFirewallStatus"\s*:\s*"DISABLED"|SQL_FIREWALL_STATUS\s*=\s*DISABLED)/i
      );
      if (m) return m;
      for (const e of ctx.entries) {
        if (e.json?.sqlFirewall && String(e.json.sqlFirewall.status).toUpperCase() !== 'ENABLED') {
          return {
            file: e.path,
            line: 1,
            evidence: `sqlFirewall.status=${e.json.sqlFirewall.status}`,
          };
        }
      }
      return null;
    },
  }),

  defineRule({
    id: 'ORCL-AI-002',
    title: 'DBMS_SQL_FIREWALL Not Enforcing Allow-List Block Mode',
    category: 'AI-VECTOR-SHIELD',
    severity: 'HIGH',
    frameworks: ['DISA-STIG-ORACLE', 'EU-DORA', 'PCI-DSS-4.0'],
    description:
      'SQL Firewall allow-list enforcement is running in log-only mode (BLOCK => FALSE) instead of blocking unauthorized SQL statements (ENFORCE_ALL, BLOCK => TRUE).',
    remediation:
      'Enforce blocking allow-lists: EXEC DBMS_SQL_FIREWALL.ENABLE_ALLOW_LIST(username => \'<APP_USER>\', enforce => DBMS_SQL_FIREWALL.ENFORCE_ALL, block => TRUE);',
    evaluate(ctx) {
      if (!ctx.versionSpec.supportsSqlFirewall) return null;
      const m = findFirstMatch(
        ctx.entries,
        /ENABLE_ALLOW_LIST\s*\([\s\S]{0,200}block\s*=>\s*FALSE/i
      );
      if (m) return m;
      for (const e of ctx.entries) {
        if (e.json?.sqlFirewall?.enabled && e.json.sqlFirewall.blockMode === false) {
          return { file: e.path, line: 1, evidence: 'sqlFirewall.blockMode=false (log-only)' };
        }
      }
      return null;
    },
  }),

  defineRule({
    id: 'ORCL-AI-003',
    title: 'DBMS_CLOUD_AI Select AI Profile Missing Least-Privilege object_list',
    category: 'AI-VECTOR-SHIELD',
    severity: 'CRITICAL',
    frameworks: ['GDPR-ART-32', 'EU-DORA', 'HIPAA', 'SOX'],
    description:
      'Oracle Select AI (DBMS_CLOUD_AI.CREATE_PROFILE) omits an explicit least-privilege object_list or exposes sensitive HR/PII/SYS tables to LLM NL2SQL generation.',
    remediation:
      'Define an explicit minimal "object_list" in DBMS_CLOUD_AI.CREATE_PROFILE pointing only to vetted read-only views, never raw PII/DBA tables.',
    evaluate(ctx) {
      for (const e of ctx.entries) {
        const m = /DBMS_CLOUD_AI\.CREATE_PROFILE\s*\([\s\S]{0,600}\);/i.exec(e.clean);
        if (m) {
          const block = m[0];
          const hasObjList = /object_list/i.test(block);
          const exposesSensitive = /\b(?:DBA_|ALL_USERS|SYS\.|SALARY|SSN|CREDIT_CARD|PII_)\b/i.test(
            block
          );
          if (!hasObjList || exposesSensitive) {
            const line = lineNumberAt(e.clean, m.index);
            return {
              file: e.path,
              line,
              evidence: !hasObjList
                ? 'DBMS_CLOUD_AI.CREATE_PROFILE omits least-privilege object_list'
                : 'DBMS_CLOUD_AI.CREATE_PROFILE exposes sensitive system/PII objects to LLM',
            };
          }
        }
      }
      return null;
    },
  }),

  defineRule({
    id: 'ORCL-AI-004',
    title: 'DBMS_VECTOR.LOAD_ONNX_MODEL Missing SHA-512 Integrity Pinning',
    category: 'AI-VECTOR-SHIELD',
    severity: 'CRITICAL',
    frameworks: ['NSA-CNSA-2.0', 'EU-NIS2', 'EU-DORA'],
    description:
      'ONNX embedding model loaded via DBMS_VECTOR.LOAD_ONNX_MODEL without prior SHA-512 cryptographic digest verification (poisoned embedding / supply-chain risk).',
    remediation:
      'Verify ONNX model binary digest against a signed SHA-512 manifest (DBMS_CRYPTO.HASH_SH512) before calling DBMS_VECTOR.LOAD_ONNX_MODEL.',
    evaluate(ctx) {
      for (const e of ctx.entries) {
        const m = /DBMS_VECTOR\.LOAD_ONNX_MODEL\b/i.exec(e.clean);
        if (m && !/(?:HASH_SH512|SHA-?512|SHA2_512|verify_onnx_sha512)/i.test(e.clean)) {
          const line = lineNumberAt(e.clean, m.index);
          return { file: e.path, line, evidence: extractLineSnippet(e.raw, line) };
        }
      }
      return null;
    },
  }),

  defineRule({
    id: 'ORCL-AI-005',
    title: 'VECTOR_MEMORY_SIZE Uncapped or Zero Bound Risk',
    category: 'AI-VECTOR-SHIELD',
    severity: 'HIGH',
    frameworks: ['EU-DORA', 'CIS-ORACLE-19C-2.0.0'],
    description:
      'AI Vector Search workload uses HNSW/IVF vector indexes without an explicit bounded VECTOR_MEMORY_SIZE parameter or sets an unbounded SGA allocation.',
    remediation:
      'Explicitly cap VECTOR_MEMORY_SIZE (e.g., ALTER SYSTEM SET VECTOR_MEMORY_SIZE=2G SCOPE=SPFILE) sized to tenant SLOs to prevent vector graph OOM DoS.',
    evaluate(ctx) {
      const m = findFirstMatch(
        ctx.entries,
        /(?:VECTOR_MEMORY_SIZE\s*=\s*(?:0|UNLIMITED)|"vectorMemorySizeUncapped"\s*:\s*true)/i
      );
      if (m) return m;
      return null;
    },
  }),

  defineRule({
    id: 'ORCL-AI-006',
    title: 'Missing VPD (DBMS_RLS) Tenant Isolation on VECTOR Embedding Tables',
    category: 'AI-VECTOR-SHIELD',
    severity: 'CRITICAL',
    frameworks: ['GDPR-ART-32', 'HIPAA', 'EU-DORA', 'DISA-STIG-ORACLE'],
    description:
      'Table storing AI VECTOR embeddings lacks Virtual Private Database (DBMS_RLS.ADD_POLICY) row-level tenant isolation, risking cross-tenant RAG semantic leakage.',
    remediation:
      'Attach a mandatory tenant-scoping VPD predicate via DBMS_RLS.ADD_POLICY on every table with VECTOR columns.',
    evaluate(ctx) {
      for (const e of ctx.entries) {
        const m = /CREATE\s+TABLE\s+[\s\S]{0,400}\bVECTOR\s*\(/i.exec(e.clean);
        if (m && !/DBMS_RLS\.ADD_POLICY/i.test(ctx.allClean)) {
          const line = lineNumberAt(e.clean, m.index);
          return {
            file: e.path,
            line,
            evidence: `${extractLineSnippet(e.raw, line)} (no DBMS_RLS.ADD_POLICY found)`,
          };
        }
      }
      return null;
    },
  }),

  defineRule({
    id: 'ORCL-AI-007',
    title: 'CVE-2026-114857 ORDS PL/SQL Gateway Enabled (CVSS 8.8 Takeover Vector)',
    category: 'AI-VECTOR-SHIELD',
    severity: 'CRITICAL',
    cves: ['CVE-2026-114857'],
    frameworks: ['EU-NIS2', 'EU-DORA', 'PCI-DSS-4.0', 'DISA-STIG-ORACLE'],
    description:
      'Oracle REST Data Services (ORDS) has plsql.gateway.mode set to proxied or direct instead of disabled, exposing the instance to CVE-2026-114857 PL/SQL Gateway takeover.',
    remediation:
      'Set <entry key="plsql.gateway.mode">disabled</entry> in ORDS pool.xml/settings.xml, apply Nov 2026+ ORDS patches, and remove legacy OWA/MOD_PLSQL mappings.',
    evaluate(ctx) {
      return findFirstMatch(
        ctx.entries,
        /(?:plsql\.gateway\.mode["'>\s:=]+(?:proxied|direct|enabled)|"plsqlGatewayMode"\s*:\s*"(?:proxied|direct|enabled)")/i
      );
    },
  }),

  defineRule({
    id: 'ORCL-AI-008',
    title: 'ORDS Missing OAuth2 / JWT Enforcement or Wildcard CORS Origin',
    category: 'AI-VECTOR-SHIELD',
    severity: 'HIGH',
    cves: ['CVE-2026-114857'],
    frameworks: ['PCI-DSS-4.0', 'EU-DORA', 'GDPR-ART-32'],
    description:
      'ORDS configuration disables JWT/OAuth2 verification or permits wildcard externalSessionTrustedOrigins=*.',
    remediation:
      'Enable security.jwt.profile.enabled=true with OAuth2/JWKS validation and replace wildcard CORS origins with explicit HTTPS FQDNs.',
    evaluate(ctx) {
      return findFirstMatch(
        ctx.entries,
        /(?:security\.externalSessionTrustedOrigins["'>\s:=]+\*|security\.jwt\.profile\.enabled["'>\s:=]+false|security\.verifySSL["'>\s:=]+false)/i
      );
    },
  }),

  defineRule({
    id: 'ORCL-AI-009',
    title: 'Unrestricted Wildcard External Network ACL for AI / HTTP Egress',
    category: 'AI-VECTOR-SHIELD',
    severity: 'HIGH',
    frameworks: ['CIS-ORACLE-19C-2.0.0', 'DISA-STIG-ORACLE', 'EU-NIS2'],
    description:
      'DBMS_NETWORK_ACL_ADMIN grants wildcard host => \'*\' egress, allowing SSRF and arbitrary LLM data exfiltration from inside Oracle.',
    remediation:
      'Scope DBMS_NETWORK_ACL_ADMIN.APPEND_HOST_ACE strictly to pinned HTTPS FQDNs on port 443 with TLS 1.3 wallet verification.',
    evaluate(ctx) {
      return findFirstMatch(
        ctx.entries,
        /DBMS_NETWORK_ACL_ADMIN\.[\s\S]{0,200}host\s*=>\s*'\*'/i
      );
    },
  }),

  // =========================================================================
  // CATEGORY 6: CLOUD-MULTICLOUD (9 rules)
  // =========================================================================
  defineRule({
    id: 'ORCL-CLD-001',
    title: 'AWS RDS Oracle Missing SSL/TLS or NNE Option Group Enforcement',
    category: 'CLOUD-MULTICLOUD',
    severity: 'CRITICAL',
    frameworks: ['PCI-DSS-4.0', 'HIPAA', 'EU-DORA', 'NSA-CNSA-2.0'],
    description:
      'AWS RDS Oracle infrastructure definition lacks the SSL Option Group and/or NATIVE_NETWORK_ENCRYPTION with SQLNET.ENCRYPTION_SERVER=REQUIRED.',
    remediation:
      'Attach an aws_db_option_group enabling SSL (port 2484) and NATIVE_NETWORK_ENCRYPTION with SQLNET.ENCRYPTION_SERVER=REQUIRED and AES256.',
    evaluate(ctx) {
      const rdsFiles = ctx.entries.filter((e) => e.isRds);
      if (rdsFiles.length === 0) return null;
      const joined = rdsFiles.map((e) => e.clean).join('\n');
      if (/aws_db_instance/i.test(joined) && !/option_name\s*=\s*"SSL"|SSL_OPTION/i.test(joined)) {
        const m = findFirstMatch(rdsFiles, /aws_db_instance/i);
        return {
          file: m.file,
          line: m.line,
          evidence: 'aws_db_instance Oracle resource lacks SSL Option Group configuration',
        };
      }
      return null;
    },
  }),

  defineRule({
    id: 'ORCL-CLD-002',
    title: 'AWS RDS Oracle Publicly Accessible or Security Group Exposes :1521 to 0.0.0.0/0',
    category: 'CLOUD-MULTICLOUD',
    severity: 'CRITICAL',
    cves: ['CVE-2026-71100'],
    frameworks: ['CIS-ORACLE-19C-2.0.0', 'PCI-DSS-4.0', 'GDPR-ART-32', 'EU-NIS2'],
    description:
      'AWS RDS Oracle instance sets publicly_accessible=true or allows 0.0.0.0/0 ingress to Oracle listener ports.',
    remediation:
      'Set publicly_accessible = false, block TCP :1521 in the VPC Security Group, and restrict TCPS :2484 strictly to application subnet security groups.',
    evaluate(ctx) {
      return findFirstMatch(
        ctx.entries,
        /(?:publicly_accessible\s*=\s*true|"PubliclyAccessible"\s*:\s*true|cidr_blocks\s*=\s*\[\s*"0\.0\.0\.0\/0"\s*\])/i,
        (e) => e.isRds || e.isDbAtAws
      );
    },
  }),

  defineRule({
    id: 'ORCL-CLD-003',
    title: 'AWS RDS Oracle Illegal SYSDBA / Missing rdsadmin_util or Storage Encryption',
    category: 'CLOUD-MULTICLOUD',
    severity: 'HIGH',
    frameworks: ['EU-DORA', 'HIPAA', 'PCI-DSS-4.0'],
    description:
      'AWS RDS Oracle deployment disables KMS storage encryption (storage_encrypted=false) or attempts unsupported SYSDBA / OS sqlnet.ora commands instead of rdsadmin.rdsadmin_util.',
    remediation:
      'Enable storage_encrypted = true with a customer-managed AWS KMS key and use rdsadmin.rdsadmin_util exclusively (never AS SYSDBA) on AWS RDS.',
    evaluate(ctx) {
      const m = findFirstMatch(
        ctx.entries,
        /(?:storage_encrypted\s*=\s*false|"StorageEncrypted"\s*:\s*false)/i,
        (e) => e.isRds
      );
      if (m) return m;
      if (ctx.topology === 'aws-rds-oracle') {
        return findFirstMatch(ctx.entries, /\bAS\s+SYSDBA\b/i);
      }
      return null;
    },
  }),

  defineRule({
    id: 'ORCL-CLD-004',
    title: 'OCI Autonomous Database Missing mTLS or Private Endpoint + Strict ACL',
    category: 'CLOUD-MULTICLOUD',
    severity: 'CRITICAL',
    cves: ['CVE-2026-71100'],
    frameworks: ['CIS-OCI-3.1.0', 'EU-DORA', 'GDPR-ART-32'],
    description:
      'OCI Autonomous Database disables mandatory mTLS (is_mtls_connection_required=false) or exposes a wildcard 0.0.0.0/0 ACL without a Private Endpoint.',
    remediation:
      'Enforce is_mtls_connection_required=true, deploy on a VCN Private Endpoint (subnet_id + nsg_ids), and remove any 0.0.0.0/0 entries from whitelisted_ips.',
    evaluate(ctx) {
      return findFirstMatch(
        ctx.entries,
        /(?:is_mtls_connection_required["'\s:=]+false|whitelisted_ips["'\s:=]+\[[^\]]*0\.0\.0\.0\/0)/i
      );
    },
  }),

  defineRule({
    id: 'ORCL-CLD-005',
    title: 'OCI Autonomous Database Missing Customer-Managed OCI Vault CMEK',
    category: 'CLOUD-MULTICLOUD',
    severity: 'HIGH',
    frameworks: ['CIS-OCI-3.1.0', 'GDPR-ART-32', 'EU-DORA', 'HIPAA'],
    description:
      'OCI Autonomous Database relies on Oracle-managed encryption keys instead of a customer-managed OCI Vault HSM key (kms_key_id).',
    remediation:
      'Configure kms_key_id and vault_id referencing an HSM-backed AES-256 key in OCI Vault.',
    evaluate(ctx) {
      const adbFiles = ctx.entries.filter((e) => e.isOciAdb);
      if (adbFiles.length === 0) return null;
      const joined = adbFiles.map((e) => e.clean).join('\n');
      if (!/(?:kms_key_id|kmsKeyId|vault_id|vaultId)/i.test(joined)) {
        return {
          file: adbFiles[0].path,
          line: 1,
          evidence: 'OCI Autonomous Database config omits OCI Vault CMEK (kms_key_id / vault_id)',
        };
      }
      return null;
    },
  }),

  defineRule({
    id: 'ORCL-CLD-006',
    title: 'Oracle Database@AWS Missing Multi-Region KMS IAM or ODB Network Isolation',
    category: 'CLOUD-MULTICLOUD',
    severity: 'HIGH',
    frameworks: ['EU-DORA', 'PCI-DSS-4.0', 'NSA-CNSA-2.0'],
    description:
      'Oracle Database@AWS configuration omits AWS KMS Multi-Region IAM key governance or dedicated ODB Network isolation.',
    remediation:
      'Provision a Multi-Region AWS KMS key (`multi_region = true`) with least-privilege IAM policy and isolate VM clusters inside a private ODB Network.',
    evaluate(ctx) {
      const files = ctx.entries.filter((e) => e.isDbAtAws);
      if (files.length === 0) return null;
      const joined = files.map((e) => e.clean).join('\n');
      if (!/multi_region\s*=\s*true|MultiRegion/i.test(joined) || !/odb_network|odbNetwork/i.test(joined)) {
        return {
          file: files[0].path,
          line: 1,
          evidence: 'Oracle Database@AWS config missing Multi-Region KMS IAM or ODB Network definition',
        };
      }
      return null;
    },
  }),

  defineRule({
    id: 'ORCL-CLD-007',
    title: 'Oracle Database@Azure Public Endpoint Enabled or Missing Arc / Managed HSM',
    category: 'CLOUD-MULTICLOUD',
    severity: 'CRITICAL',
    frameworks: ['EU-DORA', 'EU-NIS2', 'GDPR-ART-32', 'CIS-OCI-3.1.0'],
    description:
      'Oracle Database@Azure deployment exposes publicNetworkAccess=Enabled or omits per-VM Azure Arc, Azure Private Link Scope, or Azure Key Vault Managed HSM.',
    remediation:
      'Set publicNetworkAccess=Disabled, onboard each Exadata/BaseDB VM to Azure Arc with Private Link Scope, and back TDE with Azure Key Vault Managed HSM.',
    evaluate(ctx) {
      const files = ctx.entries.filter((e) => e.isDbAtAzure);
      if (files.length === 0) return null;
      const pub = findFirstMatch(
        files,
        /(?:publicNetworkAccess["'\s:=]+Enabled|public_network_access_enabled\s*=\s*true)/i
      );
      if (pub) return pub;
      const joined = files.map((e) => e.clean).join('\n');
      if (
        !/azure_arc|azureArc|HybridCompute/i.test(joined) ||
        !/managedHsm|managed_hsm/i.test(joined) ||
        !/privateLinkScope|private_link_scope/i.test(joined)
      ) {
        return {
          file: files[0].path,
          line: 1,
          evidence:
            'Oracle Database@Azure config missing per-VM Azure Arc, Private Link Scope, or Managed HSM',
        };
      }
      return null;
    },
  }),

  defineRule({
    id: 'ORCL-CLD-008',
    title: 'Oracle Database@GCP Missing ODB Network or Cloud EKM / CMEK',
    category: 'CLOUD-MULTICLOUD',
    severity: 'HIGH',
    frameworks: ['EU-DORA', 'GDPR-ART-32', 'NSA-CNSA-2.0'],
    description:
      'Oracle Database@Google Cloud configuration lacks dedicated ODB Network peering or Cloud EKM / CMEK key management.',
    remediation:
      'Deploy inside a dedicated GCP ODB Network with VPC Service Controls and bind TDE to Google Cloud KMS / Cloud EKM.',
    evaluate(ctx) {
      const files = ctx.entries.filter((e) => e.isDbAtGcp);
      if (files.length === 0) return null;
      const joined = files.map((e) => e.clean).join('\n');
      if (!/(?:cloud_ekm|external_protection_level_options|kms_key_name|cmek)/i.test(joined)) {
        return {
          file: files[0].path,
          line: 1,
          evidence: 'Oracle Database@GCP config missing Cloud EKM / CMEK encryption key reference',
        };
      }
      return null;
    },
  }),

  defineRule({
    id: 'ORCL-CLD-009',
    title: 'Cloud Backup Bucket Public Access or Missing Encryption',
    category: 'CLOUD-MULTICLOUD',
    severity: 'HIGH',
    frameworks: ['CIS-OCI-3.1.0', 'EU-DORA', 'GDPR-ART-32', 'HIPAA'],
    description:
      'Cloud backup bucket (OCI Object Storage, S3, Azure Blob, GCS) allows public read/list access or disables encryption.',
    remediation:
      'Set access_type=NoPublicAccess / block_public_acls=true and enforce customer-managed AES-256 encryption on all RMAN/Data Pump backup buckets.',
    evaluate(ctx) {
      return findFirstMatch(
        ctx.entries,
        /(?:access_type\s*=\s*"ObjectRead"|acl\s*=\s*"public-read"|allow_blob_public_access\s*=\s*true|"publicAccess"\s*:\s*true)/i
      );
    },
  }),

  // =========================================================================
  // CATEGORY 7: ENGINEERED-K8S (9 rules)
  // =========================================================================
  defineRule({
    id: 'ORCL-ENG-001',
    title: 'Exadata Direct Root SSH Login Enabled',
    category: 'ENGINEERED-K8S',
    severity: 'CRITICAL',
    frameworks: ['DISA-STIG-ORACLE', 'CIS-ORACLE-19C-2.0.0', 'EU-NIS2'],
    description:
      'Exadata compute or storage cell sshd_config allows PermitRootLogin yes instead of enforcing key-only bastion access with root SSH disabled.',
    remediation:
      'Set PermitRootLogin no on all Exadata compute nodes and storage cells, and manage via PAM/MFA bastion + dcli non-root sudo.',
    evaluate(ctx) {
      return findFirstMatch(ctx.entries, /^\s*PermitRootLogin\s+(?:yes|without-password)\b/im);
    },
  }),

  defineRule({
    id: 'ORCL-ENG-002',
    title: 'Exadata CellCLI / DBMCLI Unencrypted Syslog or Missing ExaCLI TLS',
    category: 'ENGINEERED-K8S',
    severity: 'HIGH',
    frameworks: ['DISA-STIG-ORACLE', 'EU-DORA', 'PCI-DSS-4.0'],
    description:
      'Exadata management plane configures plaintext UDP syslog or disables ExaCLI TLS certificate validation.',
    remediation:
      'Configure CellCLI/DBMCLI syslogconf over TLS (RFC 5425) and enforce ExaCLI with CA-signed TLS certificates.',
    evaluate(ctx) {
      return findFirstMatch(
        ctx.entries,
        /(?:syslogconf[^\r\n]*@(?![@])|exacli[^\r\n]*--no-tls|tlsEnabled["'\s:=]+false)/i,
        (e) => e.isExadata
      );
    },
  }),

  defineRule({
    id: 'ORCL-ENG-003',
    title: 'Exadata Cell Quarantine or ASM Scoped Security Disabled',
    category: 'ENGINEERED-K8S',
    severity: 'HIGH',
    frameworks: ['DISA-STIG-ORACLE', 'EU-DORA'],
    description:
      'Exadata storage cells lack ASM diskgroup scoped security (access_control.enabled=FALSE) or disable Cell Quarantine protections.',
    remediation:
      'Enable ASM diskgroup access_control.enabled=TRUE, bind Oracle Database clients with cellkey.ora, and maintain Exadata Cell Quarantine.',
    evaluate(ctx) {
      return findFirstMatch(
        ctx.entries,
        /(?:access_control\.enabled\s*=\s*['"]?FALSE|quarantine\s*=\s*disabled)/i
      );
    },
  }),

  defineRule({
    id: 'ORCL-ENG-004',
    title: 'RAC SCAN / Cluster Interconnect Missing Dedicated Private VLAN',
    category: 'ENGINEERED-K8S',
    severity: 'HIGH',
    frameworks: ['CIS-ORACLE-19C-2.0.0', 'DISA-STIG-ORACLE'],
    description:
      'Oracle RAC cluster interconnect shares a routable/public subnet or SCAN listener exposes plaintext TCP.',
    remediation:
      'Isolate CLUSTER_INTERCONNECTS onto a dedicated non-routable private VLAN (or RoCEv2 RDMA) and bind SCAN listeners to TCPS :2484.',
    evaluate(ctx) {
      return findFirstMatch(
        ctx.entries,
        /(?:interconnect_vlan\s*[:=]\s*(?:public|shared)|"interconnectIsolated"\s*:\s*false)/i
      );
    },
  }),

  defineRule({
    id: 'ORCL-ENG-005',
    title: 'Data Guard / ADG Redo Transport Unencrypted or TDE Rekey Desync',
    category: 'ENGINEERED-K8S',
    severity: 'CRITICAL',
    frameworks: ['NSA-CNSA-2.0', 'EU-DORA', 'PCI-DSS-4.0', 'HIPAA'],
    pqcImpact: 'UNENCRYPTED_REDO_TRANSPORT',
    description:
      'Data Guard LOG_ARCHIVE_DEST_2 transfers redo over plaintext TCP (non-TCPS) or omits synchronized OKV/TDE keystore replication across primary and standby.',
    remediation:
      'Route Data Guard redo exclusively via TCPS TLS 1.3 ML-KEM TNS aliases and synchronize TDE master keys via Oracle Key Vault (OKV) prior to online rekey.',
    evaluate(ctx) {
      return findFirstMatch(
        ctx.entries,
        /(?:LOG_ARCHIVE_DEST_\d+\s*=\s*['"][^'"]*(?:TCP_PLAIN|NO_TCPS|PROTOCOL=TCP)|"redoTransportProtocol"\s*:\s*"TCP"|"tdeStandbySync"\s*:\s*false)/i
      );
    },
  }),

  defineRule({
    id: 'ORCL-ENG-006',
    title: 'Kubernetes OraOperator v2.2 Missing spec.security.tcps',
    category: 'ENGINEERED-K8S',
    severity: 'CRITICAL',
    cves: ['CVE-2026-71100'],
    frameworks: ['EU-DORA', 'NSA-CNSA-2.0', 'PCI-DSS-4.0'],
    description:
      'Oracle Database Kubernetes Operator (OraOperator) CRD omits spec.security.tcps or sets tcps.enable: false, leaving cluster Oracle Net traffic unencrypted.',
    remediation:
      'Enable spec.security.tcps with TLS 1.3 wallet mounted from ExternalSecrets/Vault CSI in the OraOperator v2.2+ CRD.',
    evaluate(ctx) {
      const k8sCrds = ctx.entries.filter(
        (e) =>
          e.isK8s &&
          /kind:\s*(?:SingleInstanceDatabase|AutonomousDatabase|ShardingDatabase)\b/i.test(e.clean)
      );
      if (k8sCrds.length === 0) return null;
      for (const e of k8sCrds) {
        if (!/tcps:/i.test(e.clean) || /tcps:[\s\S]{0,120}enable:\s*false/i.test(e.clean)) {
          return {
            file: e.path,
            line: 1,
            evidence: `${e.base} OraOperator CRD missing active spec.security.tcps`,
          };
        }
      }
      return null;
    },
  }),

  defineRule({
    id: 'ORCL-ENG-007',
    title: 'Raw Base64 TDE Wallet or Admin Password Committed in Kubernetes Secret YAML',
    category: 'ENGINEERED-K8S',
    severity: 'CRITICAL',
    frameworks: ['EU-NIS2', 'PCI-DSS-4.0', 'GDPR-ART-32', 'SOX'],
    description:
      'Raw Kubernetes kind: Secret YAML contains base64 or plaintext TDE wallet (ewallet.p12 / cwallet.sso) or Oracle SYS/ADMIN password in Git.',
    remediation:
      'Remove raw Secrets from Git immediately, rotate credentials/TDE keys, and inject secrets exclusively via ExternalSecrets Operator or HashiCorp Vault CSI.',
    evaluate(ctx) {
      for (const e of ctx.entries) {
        if (!e.isK8s) continue;
        if (/kind:\s*Secret\b/i.test(e.clean)) {
          const m = /(?:ewallet\.p12|cwallet\.sso|oracle_pwd|tde_wallet|admin_password)\s*:\s*[^\r\n]+/i.exec(
            e.clean
          );
          if (m) {
            const line = lineNumberAt(e.clean, m.index);
            return { file: e.path, line, evidence: extractLineSnippet(e.raw, line) };
          }
        }
      }
      return null;
    },
  }),

  defineRule({
    id: 'ORCL-ENG-008',
    title: 'Kubernetes Oracle Pod Violates PodSecurity: restricted',
    category: 'ENGINEERED-K8S',
    severity: 'HIGH',
    frameworks: ['DISA-STIG-ORACLE', 'EU-NIS2', 'PCI-DSS-4.0'],
    description:
      'Kubernetes manifest runs privileged or root container, permits privilege escalation, or omits seccompProfile RuntimeDefault and capabilities.drop ALL.',
    remediation:
      'Enforce PodSecurity restricted: runAsNonRoot: true, allowPrivilegeEscalation: false, capabilities.drop: ["ALL"], seccompProfile.type: RuntimeDefault.',
    evaluate(ctx) {
      return findFirstMatch(
        ctx.entries,
        /(?:privileged:\s*true|runAsNonRoot:\s*false|allowPrivilegeEscalation:\s*true|runAsUser:\s*0\b)/i,
        (e) => e.isK8s
      );
    },
  }),

  defineRule({
    id: 'ORCL-ENG-009',
    title: 'Kubernetes Oracle Namespace Missing Default-Deny NetworkPolicy',
    category: 'ENGINEERED-K8S',
    severity: 'HIGH',
    frameworks: ['EU-DORA', 'PCI-DSS-4.0', 'EU-NIS2'],
    description:
      'Kubernetes Oracle Operator deployment bundle omits a default-deny NetworkPolicy restricting ingress strictly to TCPS :2484 from authorized app pods.',
    remediation:
      'Deploy a default-deny ingress/egress NetworkPolicy in the Oracle namespace with explicit allow rules for port 2484 only.',
    evaluate(ctx) {
      const k8sFiles = ctx.entries.filter((e) => e.isK8s);
      if (k8sFiles.length === 0) return null;
      const joined = k8sFiles.map((e) => e.clean).join('\n');
      if (
        /kind:\s*(?:SingleInstanceDatabase|StatefulSet|Deployment)\b/i.test(joined) &&
        !/kind:\s*NetworkPolicy\b/i.test(joined)
      ) {
        return {
          file: k8sFiles[0].path,
          line: 1,
          evidence: 'Kubernetes Oracle manifest bundle lacks kind: NetworkPolicy',
        };
      }
      return null;
    },
  }),

  // =========================================================================
  // CATEGORY 8: EMERGENCY-PAC (6 rules)
  // =========================================================================
  defineRule({
    id: 'ORCL-EMR-001',
    title: 'RANSOM-BREAKER WORM Object Lock Not in COMPLIANCE Mode',
    category: 'EMERGENCY-PAC',
    severity: 'CRITICAL',
    frameworks: ['EU-DORA', 'EU-NIS2', 'HIPAA', 'SOX'],
    description:
      'Immutable backup retention uses GOVERNANCE mode or disables Object Lock, allowing a compromised cloud root/admin credential to purge Oracle RMAN backups.',
    remediation:
      'Enforce S3/OCI/Azure WORM Object Lock in COMPLIANCE (or Locked Retention Rule) mode for >= 30 days on all Oracle RMAN backup vaults.',
    evaluate(ctx) {
      return findFirstMatch(
        ctx.entries,
        /(?:(?:ObjectLockMode|retention_mode|mode)["']?\s*[:=]\s*["']?GOVERNANCE["']?|object_lock_enabled["']?\s*[:=]\s*false|"wormComplianceMode"\s*:\s*false)/i
      );
    },
  }),

  defineRule({
    id: 'ORCL-EMR-002',
    title: 'Local Auto-Login TDE Wallet (cwallet.sso) Without External HSM / Revocation Control',
    category: 'EMERGENCY-PAC',
    severity: 'HIGH',
    frameworks: ['NSA-CNSA-2.0', 'EU-DORA', 'PCI-DSS-4.0', 'DISA-STIG-ORACLE'],
    description:
      'Local filesystem auto-login wallet (cwallet.sso) enables automatic TDE keystore open without external HSM/OKV attestation or tested keystore-close emergency containment.',
    remediation:
      'Migrate TDE master key custody to Oracle Key Vault / PKCS#11 HSM (or cloud Managed HSM/EKM) and verify ADMINISTER KEY MANAGEMENT SET KEYSTORE CLOSE procedures.',
    evaluate(ctx) {
      const m = findFirstMatch(
        ctx.entries,
        /(?:AUTO_LOGIN_LOCAL_WALLET\s*=\s*TRUE|"autoLoginWalletWithoutHsm"\s*:\s*true|TDE_CONFIGURATION\s*=\s*['"]KEYSTORE_CONFIGURATION=FILE['"])/i
      );
      if (m) return m;
      return null;
    },
  }),

  defineRule({
    id: 'ORCL-EMR-003',
    title: 'RMAN Backup Encryption Disabled or Non-AES256 Algorithm',
    category: 'EMERGENCY-PAC',
    severity: 'HIGH',
    frameworks: ['NSA-CNSA-2.0', 'PCI-DSS-4.0', 'HIPAA', 'GDPR-ART-32'],
    pqcImpact: 'UNENCRYPTED_OR_WEAK_BACKUP',
    description:
      'RMAN backup configuration disables encryption or specifies AES128/AES196 instead of AES256.',
    remediation:
      'Configure RMAN: CONFIGURE ENCRYPTION FOR DATABASE ON; CONFIGURE ENCRYPTION ALGORITHM \'AES256\';',
    evaluate(ctx) {
      return findFirstMatch(
        ctx.entries,
        /(?:CONFIGURE\s+ENCRYPTION\s+FOR\s+DATABASE\s+OFF|CONFIGURE\s+ENCRYPTION\s+ALGORITHM\s+['"](?:AES128|AES196)['"])/i
      );
    },
  }),

  defineRule({
    id: 'ORCL-EMR-004',
    title: 'FLASHBACK DATABASE Disabled (Delayed Ransomware Point-in-Time Recovery)',
    category: 'EMERGENCY-PAC',
    severity: 'MEDIUM',
    frameworks: ['EU-DORA', 'EU-NIS2'],
    description:
      'FLASHBACK DATABASE is turned off, preventing rapid guaranteed-restore-point recovery during containment.',
    remediation:
      'Enable ARCHIVELOG and FLASHBACK DATABASE with a sized Fast Recovery Area and periodic Guaranteed Restore Points.',
    evaluate(ctx) {
      return findFirstMatch(
        ctx.entries,
        /(?:ALTER\s+DATABASE\s+FLASHBACK\s+OFF|"flashbackOn"\s*:\s*(?:false|"NO"))/i
      );
    },
  }),

  defineRule({
    id: 'ORCL-EMR-005',
    title: 'ARM64e / Neoverse PAC (BLRAA / FPAC) Hardware Control-Flow Integrity Missing',
    category: 'EMERGENCY-PAC',
    severity: 'HIGH',
    frameworks: ['DISA-STIG-ORACLE', 'EU-NIS2', 'NSA-CNSA-2.0'],
    description:
      'ARM64 database host or native security agent disables Pointer Authentication Codes (PAC / BLRAA / FPAC / -mbranch-protection=pac-ret+bti), increasing ROP/JOP memory corruption risk.',
    remediation:
      'Compile native ARM64 agents with -mbranch-protection=pac-ret+bti and verify hardware PAC/FPAC (BLRAA) support via /proc/cpuinfo (paca/pacg/fpac).',
    evaluate(ctx) {
      return findFirstMatch(
        ctx.entries,
        /(?:branch-protection\s*=\s*none|"arm64PacEnabled"\s*:\s*false|ARM64_PAC_ENABLED\s*=\s*(?:0|false)|FPAC_ENABLED\s*=\s*(?:0|false))/i
      );
    },
  }),

  defineRule({
    id: 'ORCL-EMR-006',
    title: 'CVE-2025-9230 (OpenSSL < 3.5) or Exposed FPP/RHP Management Endpoint Detected',
    category: 'EMERGENCY-PAC',
    severity: 'MEDIUM',
    cves: ['CVE-2025-9230'],
    frameworks: ['EU-NIS2', 'EU-DORA', 'DISA-STIG-ORACLE'],
    description:
      'Detected legacy OpenSSL 1.1.x / 3.0.x–3.4.x bundled version vulnerable to CVE-2025-9230 or publicly exposed Oracle Fleet Patching and Provisioning (FPP) management listener.',
    remediation:
      'Patch Oracle Home / Grid Infrastructure to RU >= 19.33 / 23.26.4 (OpenSSL 3.5+ PQC) and restrict FPP/RHP listeners to isolated mTLS admin VLANs.',
    evaluate(ctx) {
      return findFirstMatch(
        ctx.entries,
        /(?:openssl["'\s:=]+(?:1\.1\.|3\.[0-4]\.)|fpp_public_endpoint\s*[:=]\s*true|"fppExposed"\s*:\s*true)/i
      );
    },
  }),
  // =========================================================================
  // v3.0 PILLAR RULES (+110 RULES => 179 TOTAL DETERMINISTIC RULES)
  // =========================================================================
  ...WIRE_RULES,
  ...AIRBAG_TRUST_RULES,
  ...PATHFINDER_RULES,
  ...AI_AGENT_SHIELD_RULES,
  ...PARITY_FENCE_RULES,
]);

/**
 * List all audit rules with optional category or severity filtering.
 * @param {{ category?: string, severity?: string }} [filter]
 */
export function listRules(filter = {}) {
  return AUDIT_RULES.filter((r) => {
    if (filter.category && r.category !== filter.category) return false;
    if (filter.severity && r.severity !== filter.severity.toUpperCase()) return false;
    return true;
  }).map(({ evaluate: _eval, ...meta }) => meta);
}

/**
 * Compute deterministic hardening and PQC readiness scores (0–100).
 */
function computeScores(findings) {
  const weights = { CRITICAL: 18, HIGH: 10, MEDIUM: 5, LOW: 2, INFO: 0 };
  let totalPenalty = 0;
  let pqcPenalty = 0;

  for (const f of findings) {
    const w = weights[f.severity] ?? 0;
    totalPenalty += w;
    if (f.category === 'PQC-HNDL-RADAR' || (f.pqcImpact && f.pqcImpact !== 'NONE')) {
      pqcPenalty += w;
    }
  }

  const hardeningScore = Math.max(0, 100 - totalPenalty);
  const pqcReadinessScore = Math.max(0, 100 - pqcPenalty);

  let hndlRiskLevel = 'LOW';
  if (pqcReadinessScore < 45) hndlRiskLevel = 'CRITICAL';
  else if (pqcReadinessScore < 70) hndlRiskLevel = 'HIGH';
  else if (pqcReadinessScore < 90) hndlRiskLevel = 'MODERATE';

  return { hardeningScore, pqcReadinessScore, hndlRiskLevel };
}

/**
 * Run the full 179-rule deterministic Oracle hardening audit over an in-memory file map.
 * @param {Record<string, string>} fileMap - Map of relative file path -> UTF-8 content
 * @param {{ version?: string, topology?: string, pqcMode?: string, categories?: string[] }} [options]
 */
export function auditFiles(fileMap, options = {}) {
  const ctx = buildContext(fileMap, options);
  const selectedCategories =
    Array.isArray(options.categories) && options.categories.length > 0
      ? new Set(options.categories)
      : null;

  const rulesToRun = selectedCategories
    ? AUDIT_RULES.filter((r) => selectedCategories.has(r.category))
    : AUDIT_RULES;

  const findings = [];
  const passedRuleIds = [];

  for (const rule of rulesToRun) {
    const hit = rule.evaluate(ctx);
    if (hit) {
      findings.push({
        ruleId: rule.id,
        title: rule.title,
        category: rule.category,
        severity: rule.severity,
        file: hit.file || ctx.primaryFile,
        line: hit.line || 1,
        evidence: hit.evidence || hit.matchText || 'Policy violation detected',
        description: rule.description,
        remediation: rule.remediation,
        cves: [...(rule.cves || [])],
        frameworks: [...(rule.frameworks || [])],
        pqcImpact: rule.pqcImpact || 'NONE',
      });
    } else {
      passedRuleIds.push(rule.id);
    }
  }

  // Sort deterministically: severity descending, then ruleId ascending
  findings.sort((a, b) => {
    const diff = (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0);
    return diff !== 0 ? diff : a.ruleId.localeCompare(b.ruleId);
  });

  const bySeverity = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  const byCategory = Object.fromEntries(RULE_CATEGORIES.map((c) => [c, 0]));
  const cvesSet = new Set();
  const frameworksSet = new Set();

  for (const f of findings) {
    bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;
    byCategory[f.category] = (byCategory[f.category] || 0) + 1;
    for (const cve of f.cves) cvesSet.add(cve);
    for (const fw of f.frameworks) frameworksSet.add(fw);
  }

  const { hardeningScore, pqcReadinessScore, hndlRiskLevel } = computeScores(findings);
  const findingIds = new Set(findings.map((f) => f.ruleId));

  const pqcFindings = findings.filter((f) => f.category === 'PQC-HNDL-RADAR');

  return {
    tool: {
      name: PACKAGE_NAME,
      version: PACKAGE_VERSION,
      author: PACKAGE_AUTHOR,
    },
    timestamp: new Date().toISOString(),
    target: {
      version: ctx.version,
      versionDisplayName: ctx.versionSpec.displayName,
      topology: ctx.topology,
      topologyDisplayName: ctx.topologySpec.displayName,
      pqcMode: ctx.pqcMode,
      filesScanned: ctx.entries.length,
      fileList: ctx.entries.map((e) => e.path),
    },
    summary: {
      totalRulesEvaluated: rulesToRun.length,
      findingsCount: findings.length,
      passedCount: passedRuleIds.length,
      bySeverity,
      byCategory,
      hardeningScore,
      pqcReadinessScore,
      hndlRiskLevel,
      cvesFlagged: [...cvesSet].sort(),
      frameworksImpacted: [...frameworksSet].sort(),
    },
    pqcHndlRadar: {
      listenerSqlnetParityDrift: findingIds.has('ORCL-PQC-001'),
      tls12DowngradeDetected: findingIds.has('ORCL-PQC-002'),
      falseNneQuantumSafetyDetected: findingIds.has('ORCL-PQC-003'),
      deprecatedSslDirectivesDetected: findingIds.has('ORCL-PQC-004'),
      missingMlKemGroupsDetected: findingIds.has('ORCL-PQC-005'),
      missingCnsa20CipherDetected: findingIds.has('ORCL-PQC-006'),
      legacyTdeDetected: findingIds.has('ORCL-PQC-007'),
      legacy10gVerifiersDetected: findingIds.has('ORCL-PQC-008'),
      detectedAlgorithms: ctx.detectedAlgorithms,
      findings: pqcFindings,
    },
    findings,
    passedRuleIds,
  };
}

/**
 * Recursively scan a directory (or single file) and execute the deterministic Oracle audit.
 * @param {string} targetPath
 * @param {{ version?: string, topology?: string, pqcMode?: string, categories?: string[] }} [options]
 */
export function auditDirectory(targetPath, options = {}) {
  const resolved = path.resolve(targetPath || '.');
  if (!fs.existsSync(resolved)) {
    throw new Error(`Target path does not exist: ${resolved}`);
  }

  const fileMap = {};
  const stat = fs.statSync(resolved);

  if (stat.isFile()) {
    if (stat.size <= MAX_SCAN_FILE_BYTES) {
      fileMap[path.basename(resolved)] = fs.readFileSync(resolved, 'utf8');
    }
    return auditFiles(fileMap, options);
  }

  const walk = (dir) => {
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const dirent of entries) {
      if (dirent.isDirectory()) {
        if (IGNORED_DIRS.has(dirent.name)) continue;
        walk(path.join(dir, dirent.name));
      } else if (dirent.isFile()) {
        const ext = path.extname(dirent.name).toLowerCase();
        const isKnownOracleFile =
          SCANNABLE_EXTENSIONS.has(ext) ||
          /^(sqlnet|listener|tnsnames|cman|sshd_config)/i.test(dirent.name);
        if (!isKnownOracleFile) continue;
        const full = path.join(dir, dirent.name);
        const fstat = fs.statSync(full);
        if (fstat.size > MAX_SCAN_FILE_BYTES) continue;
        const rel = path.relative(resolved, full).replace(/\\/g, '/');
        fileMap[rel] = fs.readFileSync(full, 'utf8');
      }
    }
  };

  walk(resolved);
  return auditFiles(fileMap, options);
}

/**
 * Run focused PQC-HNDL-RADAR evaluation over an in-memory file map.
 * Detects listener vs sqlnet drift, TLS 1.2 downgrade, false NNE DH quantum safety,
 * deprecated SSL_* / WALLET_LOCATION directives, missing ML-KEM groups, weak TDE, and 10G verifiers.
 * @param {Record<string, string>} fileMap
 * @param {{ version?: string, topology?: string, pqcMode?: string }} [options]
 */
export function runPqcHndlRadar(fileMap, options = {}) {
  return auditFiles(fileMap, {
    ...options,
    categories: ['PQC-HNDL-RADAR'],
  });
}

/**
 * Determine whether an audit result exceeds a --fail-on severity threshold.
 * @param {object} result
 * @param {string} failOn - 'critical' | 'high' | 'medium' | 'low' | 'none'
 * @returns {boolean}
 */
export function exceedsFailThreshold(result, failOn = 'none') {
  const normalized = String(failOn || 'none').trim().toUpperCase();
  if (normalized === 'NONE' || normalized === 'OFF' || normalized === '') return false;
  const threshold = SEVERITY_RANK[normalized];
  if (threshold === undefined) {
    throw new Error(
      `Invalid --fail-on threshold "${failOn}". Expected: critical, high, medium, low, or none.`
    );
  }
  return (result.findings || []).some((f) => (SEVERITY_RANK[f.severity] ?? 0) >= threshold);
}
