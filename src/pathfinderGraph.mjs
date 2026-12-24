/**
 * @fileoverview ORACLE-PATHFINDER & CBAC-INHERIT-BREAKER Engine (Pillar 4)
 * for SYZ-ORACLE-SHIELD v3.0 / @syzygy-pqc/oracle-hardening@3.0.0.
 *
 * Implements:
 *   1. 5-Tier Directed Weighted Typed Multigraph Builder over Oracle 11g–26ai
 *      privileges, PDB Lockdown Profiles, C##* common users, proxies, MLE/XDB/
 *      Scheduler OS escape surfaces, and AHF root escalation (CVE-2026-101452/101478).
 *   2. Exact Dijkstra + Yen's K-Shortest Simple Paths solver with SARIF 2.1.0 codeFlows.
 *   3. Node-Split Dinic Max-Flow / Min-s-t-Cut Minimum Non-Breaking Cut-Set Synthesizer
 *      preserving load-bearing DBA_USED_PRIVS / DBA_USED_SCHEMA_PRIVS (c = Infinity)
 *      and distinguishing REVOKE_SQL, LOCKDOWN_PROFILE, and PATCH_OR_CONFIG actions.
 *   4. Tarjan SCC + Fixed-Point Abstract Interpretation for AUTHID DEFINER/CURRENT_USER,
 *      INHERIT PRIVILEGES, 23ai/26ai DBA_DOMAINS, and CBAC (DBA_CODE_ROLE_PRIVS) synthesis.
 *   5. 10 Deterministic Audit Rules (PATH-001..006, CBAC-001..004) in category ATTACK-PATH-CBAC.
 *
 * Strictly Rule-1 Non-Destructive (ZERO DROP/TRUNCATE/broad DELETE) and TOPO-GUARD safe
 * (zero AS SYSDBA or CDB-root lockdown DDL leaks on aws-rds-oracle / oci-autonomous).
 * Zero external dependencies — pure Node.js (>=18) ESM built-ins only.
 *
 * Copyright 2026 Syzygy Holdings B.V. (Standalone EU Entity) & Syzygy Defense, Inc. (Standalone US Entity).
 * Licensed under the Apache License, Version 2.0.
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  PACKAGE_NAME,
  PACKAGE_VERSION,
  SEVERITY_RANK,
  getOracleVersion,
  getDeploymentTopology,
  compareRuVersion,
  buildV3Envelope,
} from './matrix.mjs';

const PRIVILEGED_USERS = new Set([
  'SYS',
  'SYSTEM',
  'SYSDBA',
  'SYSOPER',
  'SYSKM',
  'SYSDG',
  'SYSBACKUP',
  'SYSRAC',
  'AUDSYS',
  'DVSYS',
  'LBACSYS',
  'PDB_DBA',
  'ADMIN',
  'RDSADMIN',
  'CTXSYS',
  'XDB',
]);

const PRIVILEGED_ROLES = new Set([
  'DBA',
  'PDB_DBA',
  'CDB_DBA',
  'SYSDBA',
  'IMP_FULL_DATABASE',
  'DATAPUMP_IMP_FULL_DATABASE',
  'EXP_FULL_DATABASE',
  'EXECUTE_CATALOG_ROLE',
  'DELETE_CATALOG_ROLE',
  'SELECT_CATALOG_ROLE',
  'AQ_ADMINISTRATOR_ROLE',
  'SCHEDULER_ADMIN',
  'JAVASYSPRIV',
  'JAVA_ADMIN',
  'EM_EXPRESS_ALL',
  'ORDS_ADMINISTRATOR_ROLE',
  'APEX_ADMINISTRATOR_ROLE',
]);

const CROWN_JEWEL_SYS_PRIVS = new Set([
  'GRANT ANY PRIVILEGE',
  'GRANT ANY ROLE',
  'BECOME USER',
  'ALTER USER',
  'CREATE ANY PROCEDURE',
  'ALTER ANY PROCEDURE',
  'CREATE ANY TRIGGER',
  'ALTER SYSTEM',
  'ALTER DATABASE',
  'EXEMPT ACCESS POLICY',
  'CREATE ANY LIBRARY',
]);

const OS_ESCAPE_SYS_PRIVS = new Set([
  'CREATE EXTERNAL JOB',
  'CREATE ANY DIRECTORY',
  'CREATE ANY CREDENTIAL',
  'CREATE CREDENTIAL',
  'EXECUTE DYNAMIC MLE',
  'CREATE ANY MLE',
]);

const DANGEROUS_PACKAGES = new Set([
  'UTL_FILE',
  'UTL_HTTP',
  'UTL_TCP',
  'UTL_SMTP',
  'DBMS_JAVA',
  'DBMS_JAVA_TEST',
  'DBMS_SCHEDULER',
  'DBMS_MLE',
  'DBMS_CLOUD_ADMIN',
  'DBMS_CREDENTIAL',
  'DBMS_LOB',
  'DBMS_PIPE',
  'DBMS_SYS_SQL',
  'DBMS_BACKUP_RESTORE',
]);

const ENTRY_USER_PATTERN =
  /^(PUBLIC|ANONYMOUS|ORDS_PUBLIC_USER|APEX_PUBLIC_USER|APEX_LISTENER|APEX_REST_PUBLIC_USER|.*_MCP.*|.*MCP_.*|.*AGENT.*|.*API.*|.*APP.*|.*WEB.*|.*POOL.*|.*SVC.*)$/i;

const EPS = 1e-9;

/**
 * Build canonical v3.0 URI JSON envelope (Lock #1).
 */
function buildEnvelope(subcommand, target, summary, findings, artifacts = {}, warnings = []) {
  return buildV3Envelope(subcommand, target, summary, findings, artifacts, warnings);
}

/**
 * Read a case-insensitive field from an Oracle dictionary row object.
 */
function field(row, ...keys) {
  if (!row || typeof row !== 'object') return undefined;
  for (const k of keys) {
    if (row[k] !== undefined && row[k] !== null) return row[k];
    const upper = k.toUpperCase();
    if (row[upper] !== undefined && row[upper] !== null) return row[upper];
    const lower = k.toLowerCase();
    if (row[lower] !== undefined && row[lower] !== null) return row[lower];
  }
  return undefined;
}

function upperStr(val, fallback = '') {
  return val === undefined || val === null ? fallback : String(val).trim().toUpperCase();
}

function isYes(val) {
  if (val === true) return true;
  const s = upperStr(val);
  return s === 'YES' || s === 'Y' || s === 'TRUE' || s === '1' || s === 'ENABLE' || s === 'ENABLED';
}

function lineNumberAt(text, index) {
  if (index <= 0) return 1;
  let line = 1;
  const limit = Math.min(index, text.length);
  for (let i = 0; i < limit; i += 1) {
    if (text.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

function extractSnippet(raw, lineNum) {
  const lines = String(raw || '').split(/\r?\n/);
  const s = (lines[lineNum - 1] || '').trim();
  return s.length > 180 ? `${s.slice(0, 177)}...` : s;
}

function findRegex(entries, regex) {
  for (const e of entries) {
    regex.lastIndex = 0;
    const m = regex.exec(e.clean ?? e.raw ?? '');
    if (m) {
      const line = lineNumberAt(e.clean ?? e.raw ?? '', m.index);
      return {
        file: e.path || 'snapshot',
        line,
        evidence: extractSnippet(e.raw ?? e.clean ?? '', line) || m[0],
        match: m,
      };
    }
  }
  return null;
}

/**
 * Determine if an Oracle RU version lacks the Dec 15 2026 CSPU overlay.
 * Bare 19.33 / 21.24 / 23.26.4 without explicit Dec 2026 CSPU marker remain vulnerable
 * to CVE-2026-127506 (9.9) and CVE-2026-127507 (9.8).
 */
function isMissingDec2026Cspu(versionId, ruString, cspuFlag) {
  if (cspuFlag === true) return false;
  const ru = String(ruString || '').trim();
  if (/dec(?:ember)?[\s_-]*2026[\s_-]*cspu|cspudec2026/i.test(ru)) return false;
  if (['11g', '12c', '18c'].includes(versionId)) return true;
  if (!ru) return false; // Avoid false positives when RU string is absent from static snippets
  if (versionId === '19c') return compareRuVersion(ru, '19.34') < 0;
  if (versionId === '21c') return compareRuVersion(ru, '21.25') < 0;
  if (versionId === '23ai' || versionId === '26ai') return compareRuVersion(ru, '23.26.5') < 0;
  return false;
}

/**
 * Determine if an AHF version falls in vulnerable range (< 26.9, specifically 26.3–26.8
 * for CVE-2026-101452 & CVE-2026-101478).
 */
function isVulnerableAhfVersion(ahfVersion) {
  if (!ahfVersion) return false;
  const cleaned = String(ahfVersion).replace(/^[^0-9]*/, '');
  if (!/^\d+\.\d+/.test(cleaned)) return false;
  return compareRuVersion(cleaned, '26.9') < 0 && compareRuVersion(cleaned, '20.0') >= 0;
}

/**
 * Parse raw SQL/ORA/XML/TXT artifacts into structured pathfinder snapshot entries
 * so CLI works identically on config folders OR collect-sql JSON snapshots.
 */
function extractSnapshotFromText(rawText, filePath = 'inline.sql') {
  const out = {
    users: [],
    rolePrivs: [],
    sysPrivs: [],
    tabPrivs: [],
    schemaPrivs: [],
    proxies: [],
    codeRolePrivs: [],
    procedures: [],
    dependencies: [],
    schedulerJobs: [],
    credentials: [],
    lockdownProfiles: [],
    domains: [],
    triggers: [],
    parameters: {},
    xdb: { httpPort: 0, httpsPort: 0, dispatcherHttp: false },
    ahf: { version: null, runningAsRoot: false },
    database: { version: null, ru: null, dec2026CspuApplied: null, oracleTextInstalled: null },
    privilegeUsage: { usedPrivs: [], unusedPrivs: [], usedSchemaPrivs: [] },
    ordsPools: [],
  };

  const text = String(rawText || '');

  // GRANT <role|syspriv> TO <grantee> [WITH ADMIN OPTION] [CONTAINER=ALL]
  const grantRe =
    /\bGRANT\s+([A-Z0-9_$\s,]+?)\s+TO\s+([A-Z0-9_$#"]+?)(?:\s+WITH\s+(ADMIN|DELEGATE)\s+OPTION)?(?:\s+CONTAINER\s*=\s*(ALL|CURRENT))?\s*;/gi;
  let m;
  while ((m = grantRe.exec(text)) !== null) {
    const items = m[1].split(',').map((s) => s.trim().toUpperCase()).filter(Boolean);
    const grantee = m[2].replace(/"/g, '').toUpperCase();
    const adminOpt = m[3] ? 'YES' : 'NO';
    const common = upperStr(m[4]) === 'ALL' ? 'YES' : 'NO';
    for (const item of items) {
      if (/\bON\s+SCHEMA\b/i.test(item)) continue;
      if (/\bON\b/i.test(item)) continue;
      if (
        CROWN_JEWEL_SYS_PRIVS.has(item) ||
        OS_ESCAPE_SYS_PRIVS.has(item) ||
        item === 'CREATE SESSION' ||
        item.includes(' ')
      ) {
        out.sysPrivs.push({ grantee, privilege: item, admin_option: adminOpt, common, file: filePath });
      } else {
        out.rolePrivs.push({
          grantee,
          granted_role: item,
          admin_option: adminOpt,
          delegate_option: upperStr(m[3]) === 'DELEGATE' ? 'YES' : 'NO',
          common,
          file: filePath,
        });
      }
    }
  }

  // GRANT <priv> ON SCHEMA <schema> TO <grantee>
  const schemaGrantRe =
    /\bGRANT\s+([A-Z0-9_\s]+?)\s+ON\s+SCHEMA\s+([A-Z0-9_$#"]+)\s+TO\s+([A-Z0-9_$#"]+)/gi;
  while ((m = schemaGrantRe.exec(text)) !== null) {
    out.schemaPrivs.push({
      privilege: m[1].trim().toUpperCase(),
      schema: m[2].replace(/"/g, '').toUpperCase(),
      grantee: m[3].replace(/"/g, '').toUpperCase(),
      common: /CONTAINER\s*=\s*ALL/i.test(text.slice(m.index, m.index + 160)) ? 'YES' : 'NO',
      file: filePath,
    });
  }

  // GRANT <EXECUTE|SELECT|...> ON [owner.]object TO <grantee>
  const objGrantRe =
    /\bGRANT\s+(EXECUTE|SELECT|INSERT|UPDATE|DELETE|ALL)\s+ON\s+(?:([A-Z0-9_$#"]+)\.)?([A-Z0-9_$#"]+)\s+TO\s+([A-Z0-9_$#"]+)/gi;
  while ((m = objGrantRe.exec(text)) !== null) {
    out.tabPrivs.push({
      privilege: m[1].toUpperCase(),
      owner: (m[2] || 'SYS').replace(/"/g, '').toUpperCase(),
      table_name: m[3].replace(/"/g, '').toUpperCase(),
      grantee: m[4].replace(/"/g, '').toUpperCase(),
      file: filePath,
    });
  }

  // GRANT INHERIT PRIVILEGES ON USER <user> TO <grantee>
  const inheritRe =
    /\bGRANT\s+INHERIT\s+PRIVILEGES\s+ON\s+USER\s+([A-Z0-9_$#"]+)\s+TO\s+([A-Z0-9_$#"]+)/gi;
  while ((m = inheritRe.exec(text)) !== null) {
    out.tabPrivs.push({
      privilege: 'INHERIT PRIVILEGES',
      owner: m[1].replace(/"/g, '').toUpperCase(),
      table_name: m[1].replace(/"/g, '').toUpperCase(),
      grantee: m[2].replace(/"/g, '').toUpperCase(),
      file: filePath,
    });
  }

  // ALTER USER <client> GRANT CONNECT THROUGH <proxy>
  const proxyRe =
    /\bALTER\s+USER\s+([A-Z0-9_$#"]+)\s+GRANT\s+CONNECT\s+THROUGH\s+([A-Z0-9_$#"]+)/gi;
  while ((m = proxyRe.exec(text)) !== null) {
    out.proxies.push({
      client: m[1].replace(/"/g, '').toUpperCase(),
      proxy: m[2].replace(/"/g, '').toUpperCase(),
      authentication: 'NO',
      authorization_constraint: 'PROXY MAY ACTIVATE ALL CLIENT ROLES',
      file: filePath,
    });
  }

  // CREATE [OR REPLACE] PROCEDURE|FUNCTION|PACKAGE ... AUTHID DEFINER|CURRENT_USER
  const procRe =
    /\bCREATE\s+(?:OR\s+REPLACE\s+)?(?:EDITIONABLE\s+)?(PROCEDURE|FUNCTION|PACKAGE)\s+(?:([A-Z0-9_$#"]+)\.)?([A-Z0-9_$#"]+)([\s\S]{0,220}?)(?:\bIS\b|\bAS\b)/gi;
  while ((m = procRe.exec(text)) !== null) {
    const authMatch = /\bAUTHID\s+(CURRENT_USER|DEFINER)\b/i.exec(m[4]);
    out.procedures.push({
      object_type: m[1].toUpperCase(),
      owner: (m[2] || 'APP_OWNER').replace(/"/g, '').toUpperCase(),
      object_name: m[3].replace(/"/g, '').toUpperCase(),
      authid: authMatch ? authMatch[1].toUpperCase() : 'DEFINER',
      file: filePath,
    });
  }

  // CREATE DOMAIN [owner.]name
  const domainRe = /\bCREATE\s+(?:USECASE\s+)?DOMAIN\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:([A-Z0-9_$#"]+)\.)?([A-Z0-9_$#"]+)/gi;
  while ((m = domainRe.exec(text)) !== null) {
    out.domains.push({
      owner: (m[1] || 'APP_USER').replace(/"/g, '').toUpperCase(),
      name: m[2].replace(/"/g, '').toUpperCase(),
      file: filePath,
    });
  }

  // GRANT <role> TO PACKAGE|PROCEDURE|FUNCTION [owner.]unit (CBAC)
  const cbacRe =
    /\bGRANT\s+([A-Z0-9_$#"]+)\s+TO\s+(PACKAGE|PROCEDURE|FUNCTION)\s+(?:([A-Z0-9_$#"]+)\.)?([A-Z0-9_$#"]+)/gi;
  while ((m = cbacRe.exec(text)) !== null) {
    out.codeRolePrivs.push({
      granted_role: m[1].replace(/"/g, '').toUpperCase(),
      object_type: m[2].toUpperCase(),
      owner: (m[3] || 'APP_OWNER').replace(/"/g, '').toUpperCase(),
      object_name: m[4].replace(/"/g, '').toUpperCase(),
      file: filePath,
    });
  }

  // CREATE USER C##*
  const commonUserRe = /\bCREATE\s+USER\s+(C##[A-Z0-9_$#"]+)/gi;
  while ((m = commonUserRe.exec(text)) !== null) {
    out.users.push({
      username: m[1].replace(/"/g, '').toUpperCase(),
      common: 'YES',
      account_status: 'OPEN',
      file: filePath,
    });
  }

  // ALTER LOCKDOWN PROFILE <name> DISABLE FEATURE = (...)
  const lockdownRe =
    /\bALTER\s+LOCKDOWN\s+PROFILE\s+([A-Z0-9_$#"]+)\s+(DISABLE|ENABLE)\s+FEATURE\s*(?:=\s*)?\(([^)]+)\)/gi;
  while ((m = lockdownRe.exec(text)) !== null) {
    const profileName = m[1].replace(/"/g, '').toUpperCase();
    const status = m[2].toUpperCase();
    const feats = m[3].split(',').map((s) => s.replace(/['"\s]/g, '').toUpperCase()).filter(Boolean);
    for (const f of feats) {
      out.lockdownProfiles.push({
        profile_name: profileName,
        rule_type: 'FEATURE',
        rule: f,
        status,
        file: filePath,
      });
    }
  }

  // DBMS_SCHEDULER external job
  if (/JOB_TYPE\s*=>\s*'(EXECUTABLE|EXTERNAL_SCRIPT)'/i.test(text)) {
    const jMatch = /JOB_TYPE\s*=>\s*'(EXECUTABLE|EXTERNAL_SCRIPT)'/i.exec(text);
    out.schedulerJobs.push({
      owner: 'APP_USER',
      job_name: 'DETECTED_EXT_JOB',
      job_type: jMatch[1].toUpperCase(),
      enabled: 'TRUE',
      file: filePath,
    });
  }

  // Parameters: dispatchers, pdb_lockdown, mle_prog_languages
  const dispM = /\bDISPATCHERS\s*=\s*['"]?([^\r\n;]+)['"]?/i.exec(text);
  if (dispM) {
    out.parameters.dispatchers = dispM[1].trim();
    if (/PRESENTATION\s*=\s*HTTP/i.test(dispM[1])) {
      out.xdb.dispatcherHttp = true;
    }
  }
  const pdbLockM = /\bPDB_LOCKDOWN\s*=\s*['"]?([A-Z0-9_$#]*)['"]?/i.exec(text);
  if (pdbLockM) out.parameters.pdb_lockdown = pdbLockM[1].trim().toUpperCase();

  const mleM = /\bMLE_PROG_LANGUAGES\s*=\s*['"]?([A-Z,]+)['"]?/i.exec(text);
  if (mleM) out.parameters.mle_prog_languages = mleM[1].trim().toUpperCase();

  // AHF version detection
  const ahfM = /\b(?:AHF|TFA)[\s_-]*(?:VERSION)?[\s:=]+(2[0-9]\.\d+(?:\.\d+)?)/i.exec(text);
  if (ahfM) {
    out.ahf.version = ahfM[1];
    out.ahf.runningAsRoot = !/non-?root/i.test(text);
  }

  // Oracle RU detection
  const ruM = /\b(19\.\d+|21\.\d+|23\.26\.\d+|23\.\d+)\b/.exec(text);
  if (ruM) {
    out.database.ru = ruM[1];
    if (/dec(?:ember)?[\s_-]*2026[\s_-]*cspu|cspudec2026/i.test(text)) {
      out.database.dec2026CspuApplied = true;
    }
  }
  if (/\bCTXSYS\b|\bCTX_DDL\b|\bORACLE\s+TEXT\b/i.test(text)) {
    out.database.oracleTextInstalled = true;
  }

  // ORDS pool.xml
  const ordsUserM = /<entry\s+key="db\.username">([^<]+)<\/entry>/i.exec(text);
  if (ordsUserM) {
    out.ordsPools.push({ username: ordsUserM[1].trim().toUpperCase(), file: filePath });
  }

  return out;
}

/**
 * Normalize snapshot object, directory path, file path, or rulesEngine ctx into unified model.
 */
function normalizeInput(input, options = {}) {
  const merged = {
    users: [],
    rolePrivs: [],
    sysPrivs: [],
    tabPrivs: [],
    schemaPrivs: [],
    proxies: [],
    codeRolePrivs: [],
    procedures: [],
    dependencies: [],
    schedulerJobs: [],
    credentials: [],
    lockdownProfiles: [],
    domains: [],
    triggers: [],
    parameters: {},
    xdb: { httpPort: 0, httpsPort: 0, dispatcherHttp: false },
    ahf: { version: null, runningAsRoot: false },
    database: { version: null, ru: null, dec2026CspuApplied: null, oracleTextInstalled: null },
    privilegeUsage: { usedPrivs: [], unusedPrivs: [], usedSchemaPrivs: [] },
    ordsPools: [],
    pwfileUsers: [],
    inputLabel: 'inline-snapshot',
  };

  const mergeJsonSnapshot = (obj, label) => {
    if (!obj || typeof obj !== 'object') return;
    if (label) merged.inputLabel = label;
    const pf = obj.pathfinder && typeof obj.pathfinder === 'object' ? obj.pathfinder : obj;

    const pushArr = (target, ...candidates) => {
      for (const c of candidates) {
        if (Array.isArray(c)) target.push(...c);
      }
    };

    pushArr(merged.users, pf.users, pf.dba_users, obj.users, obj.dba_users);
    pushArr(merged.rolePrivs, pf.rolePrivs, pf.dba_role_privs, obj.rolePrivs, obj.dba_role_privs);
    pushArr(merged.sysPrivs, pf.sysPrivs, pf.dba_sys_privs, obj.sysPrivs, obj.dba_sys_privs);
    pushArr(merged.tabPrivs, pf.tabPrivs, pf.dba_tab_privs, obj.tabPrivs, obj.dba_tab_privs);
    pushArr(merged.schemaPrivs, pf.schemaPrivs, pf.dba_schema_privs, obj.schemaPrivs, obj.dba_schema_privs);
    pushArr(merged.proxies, pf.proxies, pf.dba_proxies, obj.proxies, obj.dba_proxies);
    pushArr(merged.codeRolePrivs, pf.codeRolePrivs, pf.dba_code_role_privs, obj.codeRolePrivs, obj.dba_code_role_privs);
    pushArr(merged.procedures, pf.procedures, pf.dba_procedures, obj.procedures, obj.dba_procedures);
    pushArr(merged.dependencies, pf.dependencies, pf.dba_dependencies, obj.dependencies, obj.dba_dependencies);
    pushArr(merged.schedulerJobs, pf.schedulerJobs, pf.dba_scheduler_jobs, obj.schedulerJobs, obj.dba_scheduler_jobs);
    pushArr(
      merged.credentials,
      pf.credentials,
      pf.dba_credentials,
      pf.dba_scheduler_credentials,
      obj.credentials
    );
    pushArr(
      merged.lockdownProfiles,
      pf.lockdownProfiles,
      pf.dba_lockdown_profiles,
      obj.lockdownProfiles,
      obj.dba_lockdown_profiles
    );
    pushArr(merged.domains, pf.domains, pf.dba_domains, obj.domains, obj.dba_domains);
    pushArr(merged.triggers, pf.triggers, pf.dba_triggers, obj.triggers, obj.dba_triggers);
    pushArr(merged.pwfileUsers, pf.pwfileUsers, pf.v$pwfile_users, obj.pwfileUsers);
    pushArr(merged.ordsPools, pf.ordsPools, obj.ordsPools);

    // Map v2.0 security.publicDangerousGrants seamlessly
    if (Array.isArray(obj.security?.publicDangerousGrants)) {
      for (const pkg of obj.security.publicDangerousGrants) {
        merged.tabPrivs.push({
          grantee: 'PUBLIC',
          owner: 'SYS',
          table_name: upperStr(pkg),
          privilege: 'EXECUTE',
        });
      }
    }

    const params = { ...(obj.parameters || {}), ...(pf.parameters || {}) };
    for (const [k, v] of Object.entries(params)) {
      merged.parameters[k.toLowerCase()] = v;
    }
    if (merged.parameters.dispatchers && /PRESENTATION\s*=\s*HTTP/i.test(String(merged.parameters.dispatchers))) {
      merged.xdb.dispatcherHttp = true;
    }

    const xdb = pf.xdb || obj.xdb;
    if (xdb && typeof xdb === 'object') {
      if (Number(xdb.httpPort) > 0) merged.xdb.httpPort = Number(xdb.httpPort);
      if (Number(xdb.httpsPort) > 0) merged.xdb.httpsPort = Number(xdb.httpsPort);
      if (xdb.dispatcherHttp) merged.xdb.dispatcherHttp = true;
    }

    const ahf = pf.ahf || obj.ahf;
    if (ahf && typeof ahf === 'object') {
      if (ahf.version) merged.ahf.version = String(ahf.version);
      if (ahf.runningAsRoot !== undefined) merged.ahf.runningAsRoot = Boolean(ahf.runningAsRoot);
      else if (ahf.version) merged.ahf.runningAsRoot = true;
    }

    const db = pf.database || obj.database;
    if (db && typeof db === 'object') {
      if (db.version) merged.database.version = String(db.version);
      if (db.ru) merged.database.ru = String(db.ru);
      if (db.dec2026CspuApplied !== undefined) merged.database.dec2026CspuApplied = Boolean(db.dec2026CspuApplied);
      if (db.oracleTextInstalled !== undefined) merged.database.oracleTextInstalled = Boolean(db.oracleTextInstalled);
    }

    const pu = pf.privilegeUsage || obj.privilegeUsage;
    if (pu && typeof pu === 'object') {
      pushArr(merged.privilegeUsage.usedPrivs, pu.usedPrivs, pu.dba_used_privs);
      pushArr(merged.privilegeUsage.unusedPrivs, pu.unusedPrivs, pu.dba_unused_privs);
      pushArr(merged.privilegeUsage.usedSchemaPrivs, pu.usedSchemaPrivs, pu.dba_used_schema_privs);
    }
  };

  if (typeof input === 'string') {
    const resolved = path.resolve(input);
    merged.inputLabel = resolved;
    if (fs.existsSync(resolved)) {
      const stat = fs.statSync(resolved);
      const readFileIntoMerged = (filePath) => {
        const raw = fs.readFileSync(filePath, 'utf8');
        if (filePath.toLowerCase().endsWith('.json') || raw.trimStart().startsWith('{')) {
          try {
            mergeJsonSnapshot(JSON.parse(raw), filePath);
            return;
          } catch {
            // Fall through to text parser
          }
        }
        mergeJsonSnapshot(extractSnapshotFromText(raw, filePath), filePath);
      };
      if (stat.isFile()) {
        readFileIntoMerged(resolved);
      } else if (stat.isDirectory()) {
        const walk = (dir) => {
          for (const d of fs.readdirSync(dir, { withFileTypes: true })) {
            if (d.name === 'node_modules' || d.name === '.git') continue;
            const full = path.join(dir, d.name);
            if (d.isDirectory()) walk(full);
            else if (/\.(json|sql|ora|xml|txt|conf|cfg|yaml|yml)$/i.test(d.name)) {
              readFileIntoMerged(full);
            }
          }
        };
        walk(resolved);
      }
    } else {
      // Inline text snippet
      mergeJsonSnapshot(extractSnapshotFromText(input, 'inline'), 'inline');
    }
  } else if (input && Array.isArray(input.entries)) {
    // rulesEngine ctx object
    merged.inputLabel = input.primaryFile || 'audit-context';
    for (const e of input.entries) {
      if (e.json) mergeJsonSnapshot(e.json, e.path);
      else mergeJsonSnapshot(extractSnapshotFromText(e.clean ?? e.raw, e.path), e.path);
    }
  } else if (input && typeof input === 'object') {
    mergeJsonSnapshot(input, options.inputLabel || 'snapshot.json');
  }

  if (options.extraArtifacts && typeof options.extraArtifacts === 'object') {
    for (const [k, v] of Object.entries(options.extraArtifacts)) {
      if (typeof v === 'string') mergeJsonSnapshot(extractSnapshotFromText(v, k), k);
      else if (v && typeof v === 'object') mergeJsonSnapshot(v, k);
    }
  }

  return merged;
}

/**
 * Resolve version & topology safely with v2/v3 compatibility.
 */
function resolveTargetMeta(snapshot, options = {}) {
  let verId = options.version && options.version !== 'auto' ? options.version : null;
  if (!verId) {
    const dbv = String(snapshot.database?.version || snapshot.database?.ru || '').toLowerCase();
    if (dbv.includes('26ai') || dbv.startsWith('26.') || dbv.startsWith('23.26')) verId = '26ai';
    else if (dbv.includes('23ai') || dbv.startsWith('23.')) verId = '23ai';
    else if (dbv.includes('21c') || dbv.startsWith('21.')) verId = '21c';
    else if (dbv.includes('19c') || dbv.startsWith('19.')) verId = '19c';
    else if (dbv.includes('18c') || dbv.startsWith('18.')) verId = '18c';
    else if (dbv.includes('12c') || dbv.startsWith('12.')) verId = '12c';
    else if (dbv.includes('11g') || dbv.startsWith('11.')) verId = '11g';
    else verId = '26ai';
  }
  const topoId =
    options.topology && options.topology !== 'auto' ? options.topology : 'onprem-linux';

  const versionSpec = getOracleVersion(verId);
  const topologySpec = getDeploymentTopology(topoId);
  return { versionSpec, topologySpec };
}

/**
 * Build the 5-tier directed weighted typed privilege & escape attack-path multigraph.
 *
 * @param {object|string} snapshotInput
 * @param {{ version?: string, topology?: string, maxK?: number, allowCutUsed?: boolean, extraArtifacts?: Record<string, any> }} [options]
 */
export function buildAttackGraph(snapshotInput, options = {}) {
  const snap = normalizeInput(snapshotInput, options);
  const { versionSpec, topologySpec } = resolveTargetMeta(snap, options);
  const allowCutUsed = Boolean(options.allowCutUsed);

  const nodesMap = new Map();
  const edges = [];

  const ensureNode = (id, tier, kind, meta = {}) => {
    if (!nodesMap.has(id)) {
      nodesMap.set(id, { id, tier, kind, ...meta });
    } else if (Object.keys(meta).length > 0) {
      Object.assign(nodesMap.get(id), meta);
    }
    return id;
  };

  // Build production-used privilege lookup set from DBA_USED_PRIVS / DBA_USED_SCHEMA_PRIVS
  const usedPrivSet = new Set();
  const usedRoleSet = new Set();
  for (const u of snap.privilegeUsage.usedPrivs || []) {
    const usr = upperStr(field(u, 'username', 'grantee'));
    const sysp = upperStr(field(u, 'sys_priv', 'privilege'));
    const objp = upperStr(field(u, 'obj_priv', 'privilege'));
    const objn = upperStr(field(u, 'object_name', 'table_name'));
    const role = upperStr(field(u, 'used_role', 'granted_role', 'role'));
    if (usr && sysp) usedPrivSet.add(`SYS:${usr}:${sysp}`);
    if (usr && objp && objn) usedPrivSet.add(`OBJ:${usr}:${objp}:${objn}`);
    if (role) usedRoleSet.add(role);
    if (usr && role) usedPrivSet.add(`ROLE:${usr}:${role}`);
  }
  for (const us of snap.privilegeUsage.usedSchemaPrivs || []) {
    const usr = upperStr(field(us, 'username', 'grantee'));
    const priv = upperStr(field(us, 'schema_priv', 'privilege'));
    const sch = upperStr(field(us, 'schema'));
    if (usr && priv && sch) usedPrivSet.add(`SCHEMA:${usr}:${priv}:${sch}`);
  }

  let edgeSeq = 0;
  const addEdge = (from, to, spec) => {
    edgeSeq += 1;
    const used = Boolean(spec.usedInProduction);
    const baseCap = spec.cutCapacity ?? 1.0;
    const effectiveCap = used && !allowCutUsed ? Infinity : baseCap;
    edges.push({
      id: `E${edgeSeq}`,
      from,
      to,
      edgeType: spec.edgeType,
      weight: spec.weight ?? 1.0,
      cutCapacity: effectiveCap,
      usedInProduction: used,
      actionType: spec.actionType || 'REVOKE_SQL',
      remediationMeta: spec.remediationMeta || {},
      evidence: spec.evidence || `${from} -> ${to}`,
      cves: spec.cves || [],
    });
  };

  // Canonical crown-jewel sinks & core infrastructure nodes
  ensureNode('USER:PUBLIC', 1, 'PRINCIPAL', { isEntry: true });
  ensureNode('SYSDBA:CDB$ROOT', 2, 'SINK', { isSink: true });
  ensureNode('OS:ORACLE', 3, 'SINK', { isSink: true });
  ensureNode('OS:ROOT', 4, 'SINK', { isSink: true });

  // Lockdown profile feature evaluation
  const activeLockdownName = upperStr(snap.parameters.pdb_lockdown || '');
  const disabledFeatures = new Set();
  for (const lp of snap.lockdownProfiles) {
    const pname = upperStr(field(lp, 'profile_name'));
    const rtype = upperStr(field(lp, 'rule_type'));
    const rule = upperStr(field(lp, 'rule'));
    const status = upperStr(field(lp, 'status'));
    if ((!activeLockdownName || pname === activeLockdownName) && rtype.startsWith('FEATURE') && status === 'DISABLE') {
      disabledFeatures.add(rule);
    }
  }
  const canApplyLockdown = Boolean(versionSpec.supportsPdbLockdown && topologySpec.hasSysdba);

  const registerLockdownGate = (featureName) => {
    const id = `LOCKDOWN:${featureName}`;
    const isBlocked = disabledFeatures.has(featureName) || disabledFeatures.has('ALL');
    ensureNode(id, 1, 'LOCKDOWN_GATE', {
      feature: featureName,
      disabled: isBlocked,
      splitCapacity: canApplyLockdown ? 1.5 : Infinity,
      actionType: 'LOCKDOWN_PROFILE',
    });
    return { id, isBlocked };
  };

  const osLock = registerLockdownGate('OS_ACCESS');
  const xdbLock = registerLockdownGate('XDB_PROTOCOLS');
  const commonLock = registerLockdownGate('COMMON_USER_LOCAL_SCHEMA_ACCESS');

  // Register users & identify entry points / common users
  const knownUsers = new Set(['PUBLIC']);
  const commonUsers = new Set();
  for (const u of snap.users) {
    const uname = upperStr(field(u, 'username'));
    if (!uname) continue;
    const status = upperStr(field(u, 'account_status'), 'OPEN');
    const isCommon = isYes(field(u, 'common')) || uname.startsWith('C##');
    if (isCommon) commonUsers.add(uname);
    knownUsers.add(uname);
    const isEntry = ENTRY_USER_PATTERN.test(uname) && !status.includes('LOCKED');
    const uid = `USER:${uname}`;
    ensureNode(uid, isCommon ? 2 : 1, 'PRINCIPAL', {
      username: uname,
      common: isCommon,
      accountStatus: status,
      isEntry,
      isPrivileged: PRIVILEGED_USERS.has(uname),
    });
    if (uname !== 'PUBLIC' && !status.includes('LOCKED')) {
      addEdge(uid, 'USER:PUBLIC', {
        edgeType: 'IMPLICIT_PUBLIC',
        weight: 0.1,
        cutCapacity: Infinity,
        actionType: 'STRUCTURAL',
        evidence: `${uname} implicitly inherits PUBLIC grants`,
      });
    }
    if (PRIVILEGED_USERS.has(uname) && uname !== 'PUBLIC') {
      addEdge(uid, 'SYSDBA:CDB$ROOT', {
        edgeType: 'PRIVILEGED_IDENTITY',
        weight: 0.2,
        cutCapacity: Infinity,
        actionType: 'STRUCTURAL',
        evidence: `${uname} is a privileged database identity`,
      });
    }
  }

  // ORDS pools as Tier-0 entry nodes
  for (const p of snap.ordsPools) {
    const poolUser = upperStr(field(p, 'username', 'db_username'));
    if (!poolUser) continue;
    const netId = `ORDS:POOL:${poolUser}`;
    const uid = ensureNode(`USER:${poolUser}`, 1, 'PRINCIPAL', { username: poolUser, isEntry: true });
    ensureNode(netId, 0, 'ENTRY', { isEntry: true });
    addEdge(netId, uid, {
      edgeType: 'ORDS_POOL_ENTRY',
      weight: 0.2,
      cutCapacity: Infinity,
      actionType: 'STRUCTURAL',
      evidence: `ORDS pool connects as ${poolUser}`,
    });
    addEdge(uid, 'USER:PUBLIC', {
      edgeType: 'IMPLICIT_PUBLIC',
      weight: 0.1,
      cutCapacity: Infinity,
      actionType: 'STRUCTURAL',
      evidence: `${poolUser} inherits PUBLIC`,
    });
  }

  // Pre-collect all role names (built-in + custom roles) so multi-hop role-to-role chains link accurately
  const allRoleNames = new Set(PRIVILEGED_ROLES);
  for (const rp of snap.rolePrivs) {
    const r = upperStr(field(rp, 'granted_role', 'role'));
    if (r) allRoleNames.add(r);
  }

  // Role grants (DBA_ROLE_PRIVS) — roles become split-capable nodes!
  for (const rp of snap.rolePrivs) {
    const grantee = upperStr(field(rp, 'grantee'));
    const role = upperStr(field(rp, 'granted_role', 'role'));
    if (!grantee || !role) continue;
    const isRoleGrantee = !knownUsers.has(grantee) && allRoleNames.has(grantee);
    const fromId = ensureNode(
      isRoleGrantee ? `ROLE:${grantee}` : `USER:${grantee}`,
      grantee.startsWith('C##') ? 2 : 1,
      isRoleGrantee ? 'ROLE' : 'PRINCIPAL',
      isRoleGrantee
        ? { roleName: grantee, splitCapacity: usedRoleSet.has(grantee) && !allowCutUsed ? Infinity : 1.0 }
        : { username: grantee, isEntry: ENTRY_USER_PATTERN.test(grantee) }
    );
    const roleId = ensureNode(`ROLE:${role}`, PRIVILEGED_ROLES.has(role) ? 2 : 1, 'ROLE', {
      roleName: role,
      splitCapacity: usedRoleSet.has(role) && !allowCutUsed ? Infinity : 1.0,
      actionType: 'REVOKE_SQL',
    });

    const used = usedPrivSet.has(`ROLE:${grantee}:${role}`);
    const adminOpt = isYes(field(rp, 'admin_option')) || isYes(field(rp, 'delegate_option'));
    addEdge(fromId, roleId, {
      edgeType: adminOpt ? 'ROLE_GRANT_ADMIN_OPTION' : 'ROLE_GRANT',
      weight: adminOpt ? 0.5 : 1.0,
      cutCapacity: 1.0,
      usedInProduction: used,
      actionType: 'REVOKE_SQL',
      remediationMeta: { kind: 'REVOKE_ROLE', role, grantee },
      evidence: `GRANT ${role} TO ${grantee}${adminOpt ? ' WITH ADMIN OPTION' : ''}`,
    });

    if (PRIVILEGED_ROLES.has(role)) {
      addEdge(roleId, 'SYSDBA:CDB$ROOT', {
        edgeType: 'PRIVILEGED_ROLE_TO_SYSDBA',
        weight: role === 'DBA' || role === 'SYSDBA' ? 0.3 : 0.8,
        cutCapacity: Infinity,
        actionType: 'STRUCTURAL',
        evidence: `Role ${role} provides privileged administrative escalation`,
      });
    }
    if (isYes(field(rp, 'common')) && !commonLock.isBlocked && versionSpec.supportsPdbLockdown) {
      addEdge(fromId, commonLock.id, {
        edgeType: 'COMMON_GRANT_CROSS_PDB',
        weight: 0.9,
        cutCapacity: 1.0,
        usedInProduction: used,
        actionType: 'REVOKE_SQL',
        remediationMeta: { kind: 'REVOKE_ROLE', role, grantee, common: true },
        evidence: `Common CONTAINER=ALL role grant ${role} to ${grantee}`,
      });
    }
  }

  // System privileges (DBA_SYS_PRIVS)
  const createSessionUsers = new Set();
  for (const sp of snap.sysPrivs) {
    const grantee = upperStr(field(sp, 'grantee'));
    const priv = upperStr(field(sp, 'privilege'));
    if (!grantee || !priv) continue;
    const isRoleNode = !knownUsers.has(grantee) && allRoleNames.has(grantee);
    const fromId = ensureNode(
      isRoleNode ? `ROLE:${grantee}` : `USER:${grantee}`,
      grantee.startsWith('C##') ? 2 : 1,
      isRoleNode ? 'ROLE' : 'PRINCIPAL',
      isRoleNode
        ? { roleName: grantee, splitCapacity: usedRoleSet.has(grantee) && !allowCutUsed ? Infinity : 1.0 }
        : { username: grantee, isEntry: ENTRY_USER_PATTERN.test(grantee) }
    );
    const used = usedPrivSet.has(`SYS:${grantee}:${priv}`);

    if (priv === 'CREATE SESSION') {
      createSessionUsers.add(grantee);
    }
    if (CROWN_JEWEL_SYS_PRIVS.has(priv) || isYes(field(sp, 'admin_option'))) {
      addEdge(fromId, 'SYSDBA:CDB$ROOT', {
        edgeType: 'SYS_PRIV_ESCALATION',
        weight: 0.6,
        cutCapacity: 1.0,
        usedInProduction: used,
        actionType: 'REVOKE_SQL',
        remediationMeta: { kind: 'REVOKE_SYS_PRIV', privilege: priv, grantee },
        evidence: `${grantee} holds ${priv}${isYes(field(sp, 'admin_option')) ? ' WITH ADMIN OPTION' : ''}`,
      });
    }
    if (OS_ESCAPE_SYS_PRIVS.has(priv) && !osLock.isBlocked) {
      addEdge(fromId, osLock.id, {
        edgeType: 'SYS_PRIV_OS_ESCAPE',
        weight: 0.9,
        cutCapacity: 1.0,
        usedInProduction: used,
        actionType: 'REVOKE_SQL',
        remediationMeta: { kind: 'REVOKE_SYS_PRIV', privilege: priv, grantee },
        evidence: `${grantee} holds OS/MLE escape privilege ${priv}`,
      });
    }
    if (priv === 'INHERIT ANY PRIVILEGES' || priv === 'INHERIT ANY REMOTE PRIVILEGES') {
      addEdge(fromId, 'SYSDBA:CDB$ROOT', {
        edgeType: 'INHERIT_ANY_HIJACK',
        weight: 0.7,
        cutCapacity: 1.0,
        usedInProduction: used,
        actionType: 'REVOKE_SQL',
        remediationMeta: { kind: 'REVOKE_SYS_PRIV', privilege: priv, grantee },
        evidence: `${grantee} holds ${priv} (universal caller privilege capture)`,
      });
    }
  }

  // Schema privileges (DBA_SCHEMA_PRIVS — 23ai/26ai)
  for (const scp of snap.schemaPrivs) {
    const grantee = upperStr(field(scp, 'grantee'));
    const priv = upperStr(field(scp, 'privilege'));
    const schema = upperStr(field(scp, 'schema'));
    if (!grantee || !priv || !schema) continue;
    const fromId = ensureNode(`USER:${grantee}`, 1, 'PRINCIPAL', {
      username: grantee,
      isEntry: ENTRY_USER_PATTERN.test(grantee),
    });
    const used = usedPrivSet.has(`SCHEMA:${grantee}:${priv}:${schema}`);
    if (/CREATE ANY PROCEDURE|ALTER ANY PROCEDURE|EXECUTE ANY PROCEDURE|CREATE ANY TRIGGER/i.test(priv)) {
      const targetOwner = ensureNode(`USER:${schema}`, PRIVILEGED_USERS.has(schema) ? 2 : 1, 'PRINCIPAL', {
        username: schema,
      });
      addEdge(fromId, targetOwner, {
        edgeType: 'SCHEMA_PRIV_ESCALATION',
        weight: 0.8,
        cutCapacity: 1.0,
        usedInProduction: used,
        actionType: 'REVOKE_SQL',
        remediationMeta: { kind: 'REVOKE_SCHEMA_PRIV', privilege: priv, schema, grantee },
        evidence: `GRANT ${priv} ON SCHEMA ${schema} TO ${grantee}`,
      });
    }
  }

  // Object & Package privileges (DBA_TAB_PRIVS)
  const definerMap = new Map();
  for (const pr of snap.procedures) {
    const owner = upperStr(field(pr, 'owner'));
    const obj = upperStr(field(pr, 'object_name', 'procedure_name'));
    const authid = upperStr(field(pr, 'authid'), 'DEFINER');
    if (owner && obj) definerMap.set(`${owner}.${obj}`, authid);
  }

  for (const tp of snap.tabPrivs) {
    const grantee = upperStr(field(tp, 'grantee'));
    const owner = upperStr(field(tp, 'owner'), 'SYS');
    const obj = upperStr(field(tp, 'table_name', 'object_name'));
    const priv = upperStr(field(tp, 'privilege'));
    if (!grantee || !obj || !priv) continue;

    const isRoleNode = !knownUsers.has(grantee) && allRoleNames.has(grantee);
    const fromId = ensureNode(
      isRoleNode ? `ROLE:${grantee}` : `USER:${grantee}`,
      1,
      isRoleNode ? 'ROLE' : 'PRINCIPAL',
      isRoleNode ? { roleName: grantee } : { username: grantee, isEntry: ENTRY_USER_PATTERN.test(grantee) }
    );
    const used = usedPrivSet.has(`OBJ:${grantee}:${priv}:${obj}`);

    if (priv === 'EXECUTE' && DANGEROUS_PACKAGES.has(obj) && !osLock.isBlocked) {
      addEdge(fromId, osLock.id, {
        edgeType: 'DANGEROUS_PKG_EXEC',
        weight: 1.0,
        cutCapacity: 1.0,
        usedInProduction: used,
        actionType: 'REVOKE_SQL',
        remediationMeta: { kind: 'REVOKE_OBJ_PRIV', privilege: 'EXECUTE', owner, objectName: obj, grantee },
        evidence: `${grantee} has EXECUTE on ${owner}.${obj}`,
      });
    } else if (priv === 'INHERIT PRIVILEGES' && PRIVILEGED_USERS.has(owner)) {
      addEdge(fromId, 'SYSDBA:CDB$ROOT', {
        edgeType: 'INHERIT_PRIVILEGES_CAPTURE',
        weight: 0.8,
        cutCapacity: 1.0,
        usedInProduction: used,
        actionType: 'REVOKE_SQL',
        remediationMeta: { kind: 'REVOKE_INHERIT', targetUser: owner, grantee },
        evidence: `${grantee} holds INHERIT PRIVILEGES ON USER ${owner}`,
      });
    } else if (priv === 'EXECUTE' && PRIVILEGED_USERS.has(owner) && definerMap.get(`${owner}.${obj}`) === 'DEFINER') {
      const procId = ensureNode(`PROC:${owner}.${obj}`, 1, 'PROGRAM_UNIT', { owner, objectName: obj, authid: 'DEFINER' });
      addEdge(fromId, procId, {
        edgeType: 'DEFINER_TRAMPOLINE_CALL',
        weight: 1.1,
        cutCapacity: 1.0,
        usedInProduction: used,
        actionType: 'REVOKE_SQL',
        remediationMeta: { kind: 'REVOKE_OBJ_PRIV', privilege: 'EXECUTE', owner, objectName: obj, grantee },
        evidence: `${grantee} can execute AUTHID DEFINER unit ${owner}.${obj}`,
      });
      addEdge(procId, 'SYSDBA:CDB$ROOT', {
        edgeType: 'DEFINER_PRIV_BRIDGE',
        weight: 0.4,
        cutCapacity: Infinity,
        actionType: 'STRUCTURAL',
        evidence: `${owner}.${obj} executes with ${owner} definer privileges`,
      });
    }
  }

  // Proxy delegation (DBA_PROXIES)
  for (const px of snap.proxies) {
    const proxy = upperStr(field(px, 'proxy'));
    const client = upperStr(field(px, 'client'));
    if (!proxy || !client) continue;
    const fromId = ensureNode(`USER:${proxy}`, 1, 'PRINCIPAL', {
      username: proxy,
      isEntry: ENTRY_USER_PATTERN.test(proxy),
    });
    const toId = ensureNode(`USER:${client}`, PRIVILEGED_USERS.has(client) ? 2 : 1, 'PRINCIPAL', {
      username: client,
    });
    addEdge(fromId, toId, {
      edgeType: 'PROXY_CONNECT_THROUGH',
      weight: 0.7,
      cutCapacity: 1.0,
      actionType: 'REVOKE_PROXY',
      remediationMeta: { kind: 'REVOKE_PROXY', client, proxy },
      evidence: `Proxy ${proxy} can connect through ${client}`,
    });
  }

  // Scheduler External Jobs -> OS_ACCESS -> OS:ORACLE
  for (const job of snap.schedulerJobs) {
    const jtype = upperStr(field(job, 'job_type'));
    if (jtype !== 'EXECUTABLE' && jtype !== 'EXTERNAL_SCRIPT') continue;
    if (field(job, 'enabled') !== undefined && !isYes(field(job, 'enabled'))) continue;
    const owner = upperStr(field(job, 'owner'), 'APP_USER');
    const jname = upperStr(field(job, 'job_name'), 'EXT_JOB');
    const fromId = ensureNode(`USER:${owner}`, 1, 'PRINCIPAL', {
      username: owner,
      isEntry: ENTRY_USER_PATTERN.test(owner),
    });
    if (!osLock.isBlocked) {
      addEdge(fromId, osLock.id, {
        edgeType: 'SCHEDULER_EXTERNAL_JOB',
        weight: 0.8,
        cutCapacity: 1.0,
        actionType: 'DISABLE_SCHEDULER_JOB',
        remediationMeta: { kind: 'DISABLE_JOB', owner, jobName: jname },
        evidence: `Enabled ${jtype} scheduler job ${owner}.${jname}`,
      });
    }
  }

  // Lockdown gate exits -> OS:ORACLE / CDB$ROOT
  if (!osLock.isBlocked) {
    addEdge(osLock.id, 'OS:ORACLE', {
      edgeType: 'LOCKDOWN_OS_ACCESS_OPEN',
      weight: 0.3,
      cutCapacity: Infinity,
      actionType: 'STRUCTURAL',
      evidence: 'PDB Lockdown feature OS_ACCESS is not disabled',
    });
  }
  if (!commonLock.isBlocked && versionSpec.supportsPdbLockdown) {
    addEdge(commonLock.id, 'SYSDBA:CDB$ROOT', {
      edgeType: 'LOCKDOWN_COMMON_ACCESS_OPEN',
      weight: 0.3,
      cutCapacity: Infinity,
      actionType: 'STRUCTURAL',
      evidence: 'PDB Lockdown feature COMMON_USER_LOCAL_SCHEMA_ACCESS is not disabled',
    });
  }

  // Common users (C##*) bridge when COMMON_USER_LOCAL_SCHEMA_ACCESS is open
  if (versionSpec.supportsPdbLockdown && !commonLock.isBlocked) {
    for (const cu of commonUsers) {
      if (cu === 'C##SYZYGY_AUDIT_RO') continue;
      addEdge(`USER:${cu}`, commonLock.id, {
        edgeType: 'COMMON_USER_BRIDGE',
        weight: 1.0,
        cutCapacity: 1.0,
        actionType: 'LOCKDOWN_PROFILE',
        remediationMeta: { kind: 'LOCKDOWN_FEATURE', feature: 'COMMON_USER_LOCAL_SCHEMA_ACCESS' },
        evidence: `Common user ${cu} crosses CDB/PDB boundary without lockdown confinement`,
      });
    }
  }

  // CVE-2026-127507 (Oracle24Shell 9.8): XDB HTTP/HTTPS dispatcher -> OS:ORACLE
  const missingDecCspu = isMissingDec2026Cspu(
    versionSpec.id,
    snap.database.ru || snap.database.version,
    snap.database.dec2026CspuApplied
  );
  const xdbExposed =
    Boolean(snap.xdb.dispatcherHttp) || Number(snap.xdb.httpPort) > 0 || Number(snap.xdb.httpsPort) > 0;
  if (xdbExposed && missingDecCspu && !xdbLock.isBlocked) {
    ensureNode('NET:UNAUTHENTICATED', 0, 'ENTRY', { isEntry: true });
    const cveXdb = ensureNode('CVE:CVE-2026-127507', 3, 'CVE_GADGET', {
      cve: 'CVE-2026-127507',
      splitCapacity: 0.5,
      actionType: 'PATCH_OR_CONFIG',
      remediationMeta: {
        kind: 'PATCH_OR_CONFIG',
        cve: 'CVE-2026-127507',
        action:
          'Apply Dec 15 2026 CSPU (19.33+Dec2026CSPU / 23.26.4+Dec2026CSPU), disable XDB HTTP/HTTPS ports via DBMS_XDB_CONFIG.SETHTTPPORT(0)/SETHTTPSPORT(0), and remove PRESENTATION=HTTP from DISPATCHERS.',
      },
    });
    addEdge('NET:UNAUTHENTICATED', xdbLock.id, {
      edgeType: 'XDB_PREAUTH_EXPOSURE',
      weight: 0.2,
      cutCapacity: Infinity,
      actionType: 'STRUCTURAL',
      cves: ['CVE-2026-127507'],
      evidence: `XDB HTTP/HTTPS reachable (httpPort=${snap.xdb.httpPort}, httpsPort=${snap.xdb.httpsPort}, dispatcherHttp=${snap.xdb.dispatcherHttp})`,
    });
    addEdge(xdbLock.id, cveXdb, {
      edgeType: 'XDB_LOCKDOWN_OPEN',
      weight: 0.2,
      cutCapacity: Infinity,
      actionType: 'STRUCTURAL',
      cves: ['CVE-2026-127507'],
      evidence: 'PDB Lockdown feature XDB_PROTOCOLS is open',
    });
    addEdge(cveXdb, 'OS:ORACLE', {
      edgeType: 'CVE_PREAUTH_RCE',
      weight: 0.2,
      cutCapacity: Infinity,
      actionType: 'STRUCTURAL',
      cves: ['CVE-2026-127507'],
      evidence: 'CVE-2026-127507 (Oracle24Shell, CVSS 9.8) pre-auth RCE as OS oracle user',
    });
  }

  // CVE-2026-127506 (CVSS 9.9 ONLY — Lock #3!): Oracle Text over Oracle Net with CREATE SESSION
  if (missingDecCspu && snap.database.oracleTextInstalled !== false && createSessionUsers.size > 0) {
    const cveText = ensureNode('CVE:CVE-2026-127506', 2, 'CVE_GADGET', {
      cve: 'CVE-2026-127506',
      splitCapacity: 0.5,
      actionType: 'PATCH_OR_CONFIG',
      remediationMeta: {
        kind: 'PATCH_OR_CONFIG',
        cve: 'CVE-2026-127506',
        action:
          'Apply Dec 15 2026 CSPU overlay (19.33+Dec2026CSPU / 21.24+Dec2026CSPU / 23.26.4+Dec2026CSPU) to close Oracle Text CVE-2026-127506 (CVSS 9.9); restrict CTXSYS EXECUTE grants.',
      },
    });
    for (const u of createSessionUsers) {
      if (PRIVILEGED_USERS.has(u)) continue;
      const uid = ensureNode(`USER:${u}`, 1, 'PRINCIPAL', { username: u, isEntry: true });
      addEdge(uid, cveText, {
        edgeType: 'ORACLE_TEXT_NET_REACH',
        weight: 0.4,
        cutCapacity: Infinity,
        actionType: 'STRUCTURAL',
        cves: ['CVE-2026-127506'],
        evidence: `${u} holds CREATE SESSION on unpatched Oracle Text (${snap.database.ru || versionSpec.id})`,
      });
    }
    addEdge(cveText, 'SYSDBA:CDB$ROOT', {
      edgeType: 'CVE_ORACLE_TEXT_TAKEOVER',
      weight: 0.2,
      cutCapacity: Infinity,
      actionType: 'STRUCTURAL',
      cves: ['CVE-2026-127506'],
      evidence: 'CVE-2026-127506 (CVSS 9.9) Oracle Text takeover over Oracle Net',
    });
  }

  // CVE-2026-101452 & CVE-2026-101478 (Lock #3!): Root-privileged AHF 26.3–26.8 OS oracle -> root
  if (isVulnerableAhfVersion(snap.ahf.version) && snap.ahf.runningAsRoot !== false) {
    const cveAhf = ensureNode('CVE:CVE-2026-101452', 4, 'CVE_GADGET', {
      cve: 'CVE-2026-101452',
      cves: ['CVE-2026-101452', 'CVE-2026-101478'],
      splitCapacity: 0.5,
      actionType: 'PATCH_OR_CONFIG',
      remediationMeta: {
        kind: 'PATCH_OR_CONFIG',
        cve: 'CVE-2026-101452',
        cves: ['CVE-2026-101452', 'CVE-2026-101478'],
        action:
          'Upgrade Oracle Autonomous Health Framework (AHF) to >= 26.9, revoke non-root platinum/privileged TFA roles via tfactl access revoke, and isolate oracle-tfa.service.',
      },
    });
    addEdge('OS:ORACLE', cveAhf, {
      edgeType: 'AHF_LOCAL_PRIV_ESC',
      weight: 0.3,
      cutCapacity: Infinity,
      actionType: 'STRUCTURAL',
      cves: ['CVE-2026-101452', 'CVE-2026-101478'],
      evidence: `Root-privileged AHF ${snap.ahf.version} exposed to local oracle user (CVE-2026-101452 / CVE-2026-101478)`,
    });
    addEdge(cveAhf, 'OS:ROOT', {
      edgeType: 'OS_ROOT_COMPROMISE',
      weight: 0.2,
      cutCapacity: Infinity,
      actionType: 'STRUCTURAL',
      cves: ['CVE-2026-101452', 'CVE-2026-101478'],
      evidence: 'Host root takeover via AHF Instant Diagnostic Replay / TFA privilege escalation',
    });
  }

  const nodes = [...nodesMap.values()];
  return {
    meta: {
      version: versionSpec.id,
      versionDisplayName: versionSpec.displayName,
      topology: topologySpec.id,
      topologyDisplayName: topologySpec.displayName,
      hasSysdba: topologySpec.hasSysdba,
      usesRdsAdmin: topologySpec.usesRdsAdmin,
      usesDbmsCloudAdmin: topologySpec.usesDbmsCloudAdmin,
      supportsPdbLockdown: versionSpec.supportsPdbLockdown,
      inputLabel: snap.inputLabel,
      allowCutUsed,
    },
    nodes,
    edges,
    stats: {
      nodeCount: nodes.length,
      edgeCount: edges.length,
      entryCount: nodes.filter((n) => n.isEntry).length,
      sinkCount: nodes.filter((n) => n.isSink).length,
      usedProdEdgesCount: edges.filter((e) => e.usedInProduction).length,
    },
  };
}

/**
 * Internal Dijkstra shortest path with optional banned nodes/edges (for Yen's algorithm).
 */
function dijkstraPath(adj, src, dst, bannedNodes = new Set(), bannedEdges = new Set()) {
  if (bannedNodes.has(src) || bannedNodes.has(dst)) return null;
  const dist = new Map([[src, 0]]);
  const prev = new Map();
  const visited = new Set();
  const queue = [{ node: src, d: 0 }];

  while (queue.length > 0) {
    queue.sort((a, b) => a.d - b.d);
    const { node: u, d } = queue.shift();
    if (visited.has(u)) continue;
    visited.add(u);
    if (u === dst) break;
    for (const e of adj.get(u) || []) {
      if (bannedEdges.has(e.id) || bannedNodes.has(e.to)) continue;
      const nd = d + e.weight;
      if (nd + EPS < (dist.get(e.to) ?? Infinity)) {
        dist.set(e.to, nd);
        prev.set(e.to, { from: u, edge: e });
        queue.push({ node: e.to, d: nd });
      }
    }
  }

  if (!dist.has(dst)) return null;
  const nodeSeq = [];
  const edgeSeq = [];
  let cur = dst;
  while (cur !== src) {
    nodeSeq.push(cur);
    const step = prev.get(cur);
    if (!step) return null;
    edgeSeq.push(step.edge);
    cur = step.from;
  }
  nodeSeq.push(src);
  nodeSeq.reverse();
  edgeSeq.reverse();
  return { nodes: nodeSeq, edges: edgeSeq, totalWeight: dist.get(dst) };
}

/**
 * Exact Dijkstra + Yen's K-Shortest Simple Paths solver from entry sources to crown-jewel sinks.
 *
 * @param {object} graph - Output from buildAttackGraph
 * @param {{ maxK?: number, sources?: string[], sinks?: string[] }} [options]
 */
export function solveShortestAttackPaths(graph, options = {}) {
  const maxK = Math.max(1, Math.min(25, Number(options.maxK) || 5));
  const adj = new Map();
  for (const n of graph.nodes) adj.set(n.id, []);
  for (const e of graph.edges) {
    if (!adj.has(e.from)) adj.set(e.from, []);
    adj.get(e.from).push(e);
  }

  const sources =
    Array.isArray(options.sources) && options.sources.length > 0
      ? options.sources
      : graph.nodes.filter((n) => n.isEntry).map((n) => n.id);
  const sinks =
    Array.isArray(options.sinks) && options.sinks.length > 0
      ? options.sinks
      : graph.nodes.filter((n) => n.isSink).map((n) => n.id);

  const allPaths = [];
  const seenKeys = new Set();

  for (const src of sources) {
    for (const dst of sinks) {
      if (src === dst) continue;
      const first = dijkstraPath(adj, src, dst);
      if (!first) continue;

      const A = [first];
      const B = [];
      const bKeys = new Set();

      for (let k = 1; k < maxK; k += 1) {
        const prevPath = A[k - 1];
        for (let i = 0; i < prevPath.nodes.length - 1; i += 1) {
          const spurNode = prevPath.nodes[i];
          const rootNodes = prevPath.nodes.slice(0, i + 1);
          const rootEdges = prevPath.edges.slice(0, i);

          const bannedEdges = new Set();
          for (const p of A) {
            if (
              p.nodes.length > i + 1 &&
              rootNodes.every((rn, idx) => p.nodes[idx] === rn)
            ) {
              bannedEdges.add(p.edges[i].id);
            }
          }
          const bannedNodes = new Set(rootNodes.slice(0, -1));
          const spur = dijkstraPath(adj, spurNode, dst, bannedNodes, bannedEdges);
          if (spur) {
            const totalNodes = [...rootNodes.slice(0, -1), ...spur.nodes];
            const totalEdges = [...rootEdges, ...spur.edges];
            const totalWeight = totalEdges.reduce((acc, e) => acc + e.weight, 0);
            const key = totalEdges.map((e) => e.id).join('>');
            if (!bKeys.has(key)) {
              bKeys.add(key);
              B.push({ nodes: totalNodes, edges: totalEdges, totalWeight });
            }
          }
        }
        if (B.length === 0) break;
        B.sort((a, b) => a.totalWeight - b.totalWeight);
        A.push(B.shift());
      }

      for (const p of A) {
        const key = `${src}->${dst}:${p.edges.map((e) => e.id).join('>')}`;
        if (seenKeys.has(key)) continue;
        seenKeys.add(key);

        const sinkBonus = dst === 'OS:ROOT' ? 100 : dst === 'OS:ORACLE' ? 96 : 92;
        const riskScore = Math.max(
          25,
          Math.min(100, Math.round(sinkBonus - Math.max(0, p.totalWeight - 0.5) * 6))
        );
        const hops = p.edges.map((e) => ({
          from: e.from,
          to: e.to,
          edgeId: e.id,
          edgeType: e.edgeType,
          weight: e.weight,
          usedInProduction: e.usedInProduction,
          evidence: e.evidence,
          cves: e.cves,
        }));

        const sarifCodeFlow = {
          message: { text: `Escalation path ${src} -> ${dst} (${hops.length} hops, risk=${riskScore}/100)` },
          threadFlows: [
            {
              locations: hops.map((h, idx) => ({
                executionOrder: idx + 1,
                location: {
                  physicalLocation: {
                    artifactLocation: { uri: graph.meta.inputLabel || 'oracle-snapshot.json' },
                    region: { startLine: 1 },
                  },
                  message: { text: `[${h.edgeType}] ${h.from} -> ${h.to}: ${h.evidence}` },
                },
              })),
            },
          ],
        };

        allPaths.push({
          source: src,
          sink: dst,
          totalWeight: Number(p.totalWeight.toFixed(3)),
          riskScore,
          hopCount: hops.length,
          hops,
          cves: [...new Set(hops.flatMap((h) => h.cves || []))].sort(),
          sarifCodeFlow,
        });
      }
    }
  }

  allPaths.sort((a, b) => b.riskScore - a.riskScore || a.totalWeight - b.totalWeight);
  const limit = maxK * 3;
  const selected = [];
  const selectedIdx = new Set();
  for (const sinkId of ['OS:ROOT', 'OS:ORACLE', 'SYSDBA:CDB$ROOT']) {
    let taken = 0;
    for (let i = 0; i < allPaths.length && taken < Math.max(2, Math.floor(limit / 3)); i += 1) {
      if (allPaths[i].sink === sinkId && !selectedIdx.has(i)) {
        selectedIdx.add(i);
        selected.push(allPaths[i]);
        taken += 1;
      }
    }
  }
  for (let i = 0; i < allPaths.length && selected.length < limit; i += 1) {
    if (!selectedIdx.has(i)) {
      selectedIdx.add(i);
      selected.push(allPaths[i]);
    }
  }
  selected.sort((a, b) => b.riskScore - a.riskScore || a.totalWeight - b.totalWeight);
  const topPaths = selected.map((p, idx) => ({ rank: idx + 1, ...p }));
  const maxPathRisk = topPaths.length > 0 ? topPaths[0].riskScore : 0;

  return {
    sources,
    sinks,
    paths: topPaths,
    maxPathRisk,
    summary: {
      totalPathsFound: allPaths.length,
      reportedPathsCount: topPaths.length,
      reachesSysdba: allPaths.some((p) => p.sink === 'SYSDBA:CDB$ROOT'),
      reachesOsOracle: allPaths.some((p) => p.sink === 'OS:ORACLE'),
      reachesOsRoot: allPaths.some((p) => p.sink === 'OS:ROOT'),
      maxPathRisk,
    },
  };
}

/**
 * Node-Split Dinic Max-Flow / Min-s-t-Cut Minimum Non-Breaking Cut-Set Synthesizer.
 * Splits revocable Role, Lockdown Feature, and CVE Gadget vertices into (v_in -> v_out)
 * so single role revocations, lockdown features, and CVE patch/config actions are cut cleanly.
 *
 * @param {object} graph
 * @param {{ sources?: string[], sinks?: string[], lockdownProfileName?: string }} [options]
 */
export function synthesizeMinNonBreakingCut(graph, options = {}) {
  const sources =
    Array.isArray(options.sources) && options.sources.length > 0
      ? options.sources
      : graph.nodes.filter((n) => n.isEntry).map((n) => n.id);
  const sinks =
    Array.isArray(options.sinks) && options.sinks.length > 0
      ? options.sinks
      : graph.nodes.filter((n) => n.isSink).map((n) => n.id);

  const SUPER_SRC = '__SUPER_SRC__';
  const SUPER_SNK = '__SUPER_SNK__';

  const nodeById = new Map(graph.nodes.map((n) => [n.id, n]));
  const flowAdj = new Map();
  const forwardEdgeRecords = [];

  const addFlowEdge = (u, v, cap, meta = null) => {
    if (!flowAdj.has(u)) flowAdj.set(u, []);
    if (!flowAdj.has(v)) flowAdj.set(v, []);
    const fwd = { to: v, rev: flowAdj.get(v).length, cap, origCap: cap, meta };
    const bwd = { to: u, rev: flowAdj.get(u).length, cap: 0, origCap: 0, meta: null };
    flowAdj.get(u).push(fwd);
    flowAdj.get(v).push(bwd);
    if (meta) forwardEdgeRecords.push({ from: u, to: v, edge: fwd, meta });
  };

  // Determine which vertices use node splitting (Roles, Lockdown Gates, CVE Gadgets)
  const splitNodes = new Set();
  for (const n of graph.nodes) {
    if (n.kind === 'ROLE' || n.kind === 'LOCKDOWN_GATE' || n.kind === 'CVE_GADGET') {
      splitNodes.add(n.id);
      const cap = n.splitCapacity ?? Infinity;
      addFlowEdge(`${n.id}::IN`, `${n.id}::OUT`, cap, {
        cutKind: 'NODE_SPLIT',
        nodeId: n.id,
        nodeKind: n.kind,
        actionType: n.actionType || (n.kind === 'ROLE' ? 'REVOKE_SQL' : 'PATCH_OR_CONFIG'),
        nodeMeta: n,
      });
    }
  }

  const inEndpoint = (id) => (splitNodes.has(id) ? `${id}::IN` : id);
  const outEndpoint = (id) => (splitNodes.has(id) ? `${id}::OUT` : id);

  for (const s of sources) {
    if (nodeById.has(s)) addFlowEdge(SUPER_SRC, inEndpoint(s), Infinity, null);
  }
  for (const t of sinks) {
    if (nodeById.has(t)) addFlowEdge(outEndpoint(t), SUPER_SNK, Infinity, null);
  }

  for (const e of graph.edges) {
    addFlowEdge(outEndpoint(e.from), inEndpoint(e.to), e.cutCapacity, {
      cutKind: 'EDGE',
      graphEdge: e,
      actionType: e.actionType,
    });
  }

  // Dinic's Max-Flow Algorithm
  const level = new Map();
  const bfsLevel = () => {
    level.clear();
    level.set(SUPER_SRC, 0);
    const q = [SUPER_SRC];
    while (q.length > 0) {
      const u = q.shift();
      const lu = level.get(u);
      for (const e of flowAdj.get(u) || []) {
        if (e.cap > EPS && !level.has(e.to)) {
          level.set(e.to, lu + 1);
          q.push(e.to);
        }
      }
    }
    return level.has(SUPER_SNK);
  };

  const dfsPush = (u, pushed, ptr) => {
    if (u === SUPER_SNK || pushed <= EPS) return pushed;
    const list = flowAdj.get(u) || [];
    for (let idx = ptr.get(u) || 0; idx < list.length; idx += 1) {
      ptr.set(u, idx);
      const e = list[idx];
      if (e.cap > EPS && level.get(e.to) === level.get(u) + 1) {
        const flow = dfsPush(e.to, Math.min(pushed, e.cap), ptr);
        if (flow > EPS) {
          e.cap -= flow;
          flowAdj.get(e.to)[e.rev].cap += flow;
          return flow;
        }
      }
    }
    return 0;
  };

  let maxFlow = 0;
  let unbreakableFlow = false;
  while (bfsLevel()) {
    const ptr = new Map();
    let pushed;
    do {
      pushed = dfsPush(SUPER_SRC, 1e12, ptr);
      if (pushed >= 1e11) {
        unbreakableFlow = true;
        break;
      }
      maxFlow += pushed;
    } while (pushed > EPS);
    if (unbreakableFlow) break;
  }

  // Residual reachability from SUPER_SRC yields the exact minimum s-t cut
  const reachable = new Set([SUPER_SRC]);
  const rq = [SUPER_SRC];
  while (rq.length > 0) {
    const u = rq.shift();
    for (const e of flowAdj.get(u) || []) {
      if (e.cap > EPS && !reachable.has(e.to)) {
        reachable.add(e.to);
        rq.push(e.to);
      }
    }
  }

  const cutSet = [];
  for (const rec of forwardEdgeRecords) {
    if (
      reachable.has(rec.from) &&
      !reachable.has(rec.to) &&
      Number.isFinite(rec.edge.origCap) &&
      rec.edge.origCap > 0
    ) {
      cutSet.push(rec.meta);
    }
  }

  const unbreakableUsedEdges = graph.edges
    .filter((e) => e.usedInProduction && !Number.isFinite(e.cutCapacity))
    .map((e) => ({
      edgeId: e.id,
      from: e.from,
      to: e.to,
      edgeType: e.edgeType,
      evidence: e.evidence,
      guidance: 'Observed in DBA_USED_PRIVS; refactor to CBAC (DBA_CODE_ROLE_PRIVS) or least-privilege view before revoking.',
    }));

  // Compile TOPO-GUARD-safe, Rule-1 non-destructive remediation & rollback SQL
  const profileName = upperStr(options.lockdownProfileName || 'SYZ_PDB_ZERO_TRUST');
  const remLines = [
    `-- =============================================================================`,
    `-- ORACLE-PATHFINDER Minimum Non-Breaking Cut-Set Remediation Pack`,
    `-- Generator : ${PACKAGE_NAME}@${PACKAGE_VERSION}`,
    `-- Target    : ${graph.meta.versionDisplayName} | ${graph.meta.topologyDisplayName}`,
    `-- Safety    : RULE 1 NON-DESTRUCTIVE (ZERO DROP/TRUNCATE/DELETE) + TOPO-GUARD`,
    `-- =============================================================================`,
    `WHENEVER SQLERROR CONTINUE`,
    ``,
  ];
  const rollLines = [
    `-- =============================================================================`,
    `-- ORACLE-PATHFINDER Rollback Script (Re-grants only revoked items)`,
    `-- =============================================================================`,
    `WHENEVER SQLERROR CONTINUE`,
    ``,
  ];
  const topoGuardNotes = [];
  const emittedCutItems = [];
  const lockdownFeaturesToDisable = new Set();

  if (graph.meta.usesRdsAdmin) {
    topoGuardNotes.push(
      'TOPO-GUARD [aws-rds-oracle]: SYS object revocations routed via rdsadmin.rdsadmin_util.revoke_sys_object; CDB-root lockdown DDL omitted.'
    );
  }
  if (graph.meta.usesDbmsCloudAdmin) {
    topoGuardNotes.push(
      'TOPO-GUARD [oci-autonomous]: Zero AS SYSDBA commands; CDB-root lockdown DDL managed by OCI Autonomous control plane.'
    );
  }

  for (const item of cutSet) {
    if (item.cutKind === 'NODE_SPLIT') {
      const n = item.nodeMeta;
      if (n.kind === 'CVE_GADGET') {
        const meta = n.remediationMeta || {};
        remLines.push(`-- [PATCH_OR_CONFIG | ${n.cve}] ${meta.action || 'Apply Dec 2026 CSPU / AHF >= 26.9'}`);
        emittedCutItems.push({
          actionType: 'PATCH_OR_CONFIG',
          target: n.cve,
          cves: n.cves || [n.cve],
          statement: meta.action || `Patch ${n.cve}`,
        });
      } else if (n.kind === 'LOCKDOWN_GATE') {
        if (graph.meta.hasSysdba && graph.meta.supportsPdbLockdown) {
          lockdownFeaturesToDisable.add(n.feature);
          emittedCutItems.push({
            actionType: 'LOCKDOWN_PROFILE',
            target: n.feature,
            statement: `ALTER LOCKDOWN PROFILE ${profileName} DISABLE FEATURE = ('${n.feature}');`,
          });
        } else {
          topoGuardNotes.push(
            `Managed topology (${graph.meta.topology}): Lockdown feature ${n.feature} enforced via cloud console / provider profile rather than CDB-root DDL.`
          );
        }
      } else if (n.kind === 'ROLE') {
        // Revoke inbound grants into this split role node
        const inbound = graph.edges.filter((e) => e.to === n.id && !e.usedInProduction);
        for (const ie of inbound) {
          const rm = ie.remediationMeta || {};
          if (rm.kind === 'REVOKE_ROLE') {
            const stmt = `REVOKE ${rm.role} FROM ${rm.grantee}${rm.common ? ' CONTAINER=ALL' : ''};`;
            remLines.push(stmt);
            rollLines.push(`GRANT ${rm.role} TO ${rm.grantee}${rm.common ? ' CONTAINER=ALL' : ''};`);
            emittedCutItems.push({ actionType: 'REVOKE_SQL', target: n.id, statement: stmt });
          }
        }
      }
    } else if (item.cutKind === 'EDGE') {
      const e = item.graphEdge;
      const rm = e.remediationMeta || {};
      if (rm.kind === 'REVOKE_ROLE') {
        const stmt = `REVOKE ${rm.role} FROM ${rm.grantee}${rm.common ? ' CONTAINER=ALL' : ''};`;
        remLines.push(stmt);
        rollLines.push(`GRANT ${rm.role} TO ${rm.grantee}${rm.common ? ' CONTAINER=ALL' : ''};`);
        emittedCutItems.push({ actionType: 'REVOKE_SQL', edgeId: e.id, statement: stmt });
      } else if (rm.kind === 'REVOKE_SYS_PRIV') {
        const stmt = `REVOKE ${rm.privilege} FROM ${rm.grantee};`;
        remLines.push(stmt);
        rollLines.push(`GRANT ${rm.privilege} TO ${rm.grantee};`);
        emittedCutItems.push({ actionType: 'REVOKE_SQL', edgeId: e.id, statement: stmt });
      } else if (rm.kind === 'REVOKE_SCHEMA_PRIV') {
        const stmt = `REVOKE ${rm.privilege} ON SCHEMA ${rm.schema} FROM ${rm.grantee};`;
        remLines.push(stmt);
        rollLines.push(`GRANT ${rm.privilege} ON SCHEMA ${rm.schema} TO ${rm.grantee};`);
        emittedCutItems.push({ actionType: 'REVOKE_SQL', edgeId: e.id, statement: stmt });
      } else if (rm.kind === 'REVOKE_OBJ_PRIV') {
        const stmt =
          graph.meta.usesRdsAdmin && rm.owner === 'SYS'
            ? `EXEC rdsadmin.rdsadmin_util.revoke_sys_object(p_obj_name => '${rm.objectName}', p_revokee => '${rm.grantee}', p_privilege => '${rm.privilege}');`
            : `REVOKE ${rm.privilege} ON ${rm.owner}.${rm.objectName} FROM ${rm.grantee};`;
        const roll =
          graph.meta.usesRdsAdmin && rm.owner === 'SYS'
            ? `EXEC rdsadmin.rdsadmin_util.grant_sys_object(p_obj_name => '${rm.objectName}', p_grantee => '${rm.grantee}', p_privilege => '${rm.privilege}');`
            : `GRANT ${rm.privilege} ON ${rm.owner}.${rm.objectName} TO ${rm.grantee};`;
        remLines.push(stmt);
        rollLines.push(roll);
        emittedCutItems.push({ actionType: 'REVOKE_SQL', edgeId: e.id, statement: stmt });
      } else if (rm.kind === 'REVOKE_INHERIT') {
        const stmt = `REVOKE INHERIT PRIVILEGES ON USER ${rm.targetUser} FROM ${rm.grantee};`;
        remLines.push(stmt);
        rollLines.push(`GRANT INHERIT PRIVILEGES ON USER ${rm.targetUser} TO ${rm.grantee};`);
        emittedCutItems.push({ actionType: 'REVOKE_SQL', edgeId: e.id, statement: stmt });
      } else if (rm.kind === 'REVOKE_PROXY') {
        const stmt = `ALTER USER ${rm.client} REVOKE CONNECT THROUGH ${rm.proxy};`;
        remLines.push(stmt);
        rollLines.push(`ALTER USER ${rm.client} GRANT CONNECT THROUGH ${rm.proxy};`);
        emittedCutItems.push({ actionType: 'REVOKE_PROXY', edgeId: e.id, statement: stmt });
      } else if (rm.kind === 'DISABLE_JOB') {
        const stmt = `EXEC DBMS_SCHEDULER.DISABLE(name => '${rm.owner}.${rm.jobName}', force => TRUE);`;
        remLines.push(stmt);
        rollLines.push(`EXEC DBMS_SCHEDULER.ENABLE(name => '${rm.owner}.${rm.jobName}');`);
        emittedCutItems.push({ actionType: 'DISABLE_SCHEDULER_JOB', edgeId: e.id, statement: stmt });
      } else if (rm.kind === 'LOCKDOWN_FEATURE' && graph.meta.hasSysdba && graph.meta.supportsPdbLockdown) {
        lockdownFeaturesToDisable.add(rm.feature);
      }
    }
  }

  if (lockdownFeaturesToDisable.size > 0 && graph.meta.hasSysdba && graph.meta.supportsPdbLockdown) {
    const featList = [...lockdownFeaturesToDisable].sort().map((f) => `'${f}'`).join(', ');
    remLines.push(
      ``,
      `-- Execute in CDB$ROOT to seal PDB escape vectors without dropping any objects:`,
      `CREATE LOCKDOWN PROFILE ${profileName};`,
      `ALTER LOCKDOWN PROFILE ${profileName} DISABLE FEATURE = (${featList});`,
      `-- Apply inside target PDB: ALTER SYSTEM SET PDB_LOCKDOWN = '${profileName}' SCOPE=BOTH;`
    );
    rollLines.push(
      ``,
      `-- Rollback lockdown feature restriction (non-destructive):`,
      `ALTER LOCKDOWN PROFILE ${profileName} ENABLE FEATURE = (${featList});`
    );
  }

  return {
    cuttable: !unbreakableFlow,
    residualFlow: unbreakableFlow ? Infinity : Number(maxFlow.toFixed(3)),
    cutSet: emittedCutItems,
    unbreakableUsedEdges,
    remediationSql: `${remLines.join('\n')}\n`,
    rollbackSql: `${rollLines.join('\n')}\n`,
    topoGuardNotes,
  };
}

/**
 * Fixed-Point Abstract Interpretation (Tarjan SCC + topological propagation) for
 * AUTHID DEFINER/CURRENT_USER, INHERIT PRIVILEGES, 23ai/26ai DBA_DOMAINS, and CBAC synthesis.
 *
 * @param {object|string} snapshotInput
 * @param {{ version?: string, topology?: string }} [options]
 */
export function analyzeCbacAndInheritHijacks(snapshotInput, options = {}) {
  const snap = normalizeInput(snapshotInput, options);
  const { versionSpec, topologySpec } = resolveTargetMeta(snap, options);

  // Build call/dependency adjacency list for Tarjan SCC
  const depAdj = new Map();
  const unitMeta = new Map();
  const addUnit = (key, meta) => {
    if (!unitMeta.has(key)) unitMeta.set(key, meta);
    if (!depAdj.has(key)) depAdj.set(key, new Set());
  };

  for (const pr of snap.procedures) {
    const owner = upperStr(field(pr, 'owner'));
    const name = upperStr(field(pr, 'object_name', 'procedure_name'));
    const authid = upperStr(field(pr, 'authid'), 'DEFINER');
    const objType = upperStr(field(pr, 'object_type'), 'PROCEDURE');
    if (owner && name) addUnit(`${owner}.${name}`, { owner, name, authid, objectType: objType });
  }
  for (const dm of snap.domains) {
    const owner = upperStr(field(dm, 'owner'));
    const name = upperStr(field(dm, 'name', 'domain_name'));
    if (owner && name) addUnit(`${owner}.${name}`, { owner, name, authid: 'CURRENT_USER', objectType: 'DOMAIN' });
  }
  for (const tr of snap.triggers) {
    const owner = upperStr(field(tr, 'owner'));
    const name = upperStr(field(tr, 'trigger_name', 'name'));
    if (owner && name) addUnit(`${owner}.${name}`, { owner, name, authid: 'DEFINER', objectType: 'TRIGGER' });
  }
  for (const d of snap.dependencies) {
    const caller = `${upperStr(field(d, 'owner'))}.${upperStr(field(d, 'name'))}`;
    const callee = `${upperStr(field(d, 'referenced_owner'))}.${upperStr(field(d, 'referenced_name'))}`;
    if (caller === '.' || callee === '.') continue;
    addUnit(caller, { owner: upperStr(field(d, 'owner')), name: upperStr(field(d, 'name')), authid: 'DEFINER', objectType: upperStr(field(d, 'type'), 'OBJECT') });
    addUnit(callee, { owner: upperStr(field(d, 'referenced_owner')), name: upperStr(field(d, 'referenced_name')), authid: 'DEFINER', objectType: upperStr(field(d, 'referenced_type'), 'OBJECT') });
    depAdj.get(caller).add(callee);
  }

  // Tarjan's Strongly Connected Components (O(|V|+|E|))
  let index = 0;
  const indices = new Map();
  const lowlink = new Map();
  const onStack = new Set();
  const stack = [];
  const sccs = [];

  const strongConnect = (v) => {
    indices.set(v, index);
    lowlink.set(v, index);
    index += 1;
    stack.push(v);
    onStack.add(v);
    for (const w of depAdj.get(v) || []) {
      if (!indices.has(w)) {
        strongConnect(w);
        lowlink.set(v, Math.min(lowlink.get(v), lowlink.get(w)));
      } else if (onStack.has(w)) {
        lowlink.set(v, Math.min(lowlink.get(v), indices.get(w)));
      }
    }
    if (lowlink.get(v) === indices.get(v)) {
      const comp = [];
      let w;
      do {
        w = stack.pop();
        onStack.delete(w);
        comp.push(w);
      } while (w !== v);
      sccs.push(comp);
    }
  };
  for (const v of depAdj.keys()) {
    if (!indices.has(v)) strongConnect(v);
  }

  // Track CBAC role bindings (DBA_CODE_ROLE_PRIVS)
  const cbacBoundUnits = new Map();
  for (const cr of snap.codeRolePrivs) {
    const key = `${upperStr(field(cr, 'owner'))}.${upperStr(field(cr, 'object_name'))}`;
    if (!cbacBoundUnits.has(key)) cbacBoundUnits.set(key, []);
    cbacBoundUnits.get(key).push(upperStr(field(cr, 'granted_role', 'role')));
  }

  // Track INHERIT PRIVILEGES grants & INHERIT ANY PRIVILEGES
  const reverseHijacks = [];
  const safeRevokeUsers = new Set();

  for (const tp of snap.tabPrivs) {
    if (upperStr(field(tp, 'privilege')) !== 'INHERIT PRIVILEGES') continue;
    const targetUser = upperStr(field(tp, 'owner', 'table_name'));
    const grantee = upperStr(field(tp, 'grantee'));
    if (PRIVILEGED_USERS.has(targetUser) && (grantee === 'PUBLIC' || !PRIVILEGED_USERS.has(grantee))) {
      // Check DBA_DEPENDENCIES for any legitimate Oracle-maintained caller relying on this inherit grant
      const oracleMaintainedDeps = snap.dependencies.filter(
        (d) =>
          upperStr(field(d, 'owner')) === targetUser &&
          upperStr(field(d, 'referenced_owner')) === grantee
      );
      reverseHijacks.push({
        ruleId: 'CBAC-001',
        severity: 'CRITICAL',
        targetPrivilegedUser: targetUser,
        grantee,
        safeToRevoke: oracleMaintainedDeps.length === 0,
        evidence: `INHERIT PRIVILEGES ON USER ${targetUser} granted to ${grantee}`,
      });
      if (oracleMaintainedDeps.length === 0 && grantee === 'PUBLIC') {
        safeRevokeUsers.add(targetUser);
      }
    }
  }
  for (const sp of snap.sysPrivs) {
    const priv = upperStr(field(sp, 'privilege'));
    const grantee = upperStr(field(sp, 'grantee'));
    if ((priv === 'INHERIT ANY PRIVILEGES' || priv === 'INHERIT ANY REMOTE PRIVILEGES') && !PRIVILEGED_USERS.has(grantee)) {
      reverseHijacks.push({
        ruleId: 'CBAC-001',
        severity: 'CRITICAL',
        targetPrivilegedUser: 'ALL_USERS',
        grantee,
        safeToRevoke: true,
        evidence: `${grantee} holds ${priv}`,
      });
    }
  }

  // Reverse Hijack via 23ai/26ai DBA_DOMAINS or low-priv INVOKER routines called by privileged schemas
  const domainHijacks = [];
  for (const dm of snap.domains) {
    const owner = upperStr(field(dm, 'owner'));
    const name = upperStr(field(dm, 'name', 'domain_name'));
    if (!owner || PRIVILEGED_USERS.has(owner)) continue;
    const privCallers = snap.dependencies.filter(
      (d) =>
        PRIVILEGED_USERS.has(upperStr(field(d, 'owner'))) &&
        upperStr(field(d, 'referenced_owner')) === owner &&
        upperStr(field(d, 'referenced_name')) === name
    );
    if (privCallers.length > 0 || reverseHijacks.length > 0) {
      domainHijacks.push({
        ruleId: 'CBAC-003',
        severity: 'HIGH',
        domain: `${owner}.${name}`,
        privilegedCallers: privCallers.map((c) => `${upperStr(field(c, 'owner'))}.${upperStr(field(c, 'name'))}`),
        evidence: `Low-privilege SQL Domain ${owner}.${name} executable under privileged caller context`,
      });
    }
  }

  // Forward Trampolines: AUTHID DEFINER units owned by privileged/schema owners granted EXECUTE to PUBLIC/app/MCP
  // Fixed-point propagation across SCC condensation order
  const reachablePrivOwner = new Map();
  for (const comp of sccs) {
    let escalatesTo = null;
    for (const u of comp) {
      const meta = unitMeta.get(u);
      if (meta && meta.authid === 'DEFINER' && PRIVILEGED_USERS.has(meta.owner)) {
        escalatesTo = meta.owner;
      }
      for (const callee of depAdj.get(u) || []) {
        if (reachablePrivOwner.has(callee)) escalatesTo = reachablePrivOwner.get(callee);
      }
    }
    if (escalatesTo) {
      for (const u of comp) reachablePrivOwner.set(u, escalatesTo);
    }
  }

  const forwardTrampolines = [];
  const missingCbacUnits = [];
  for (const tp of snap.tabPrivs) {
    if (upperStr(field(tp, 'privilege')) !== 'EXECUTE') continue;
    const grantee = upperStr(field(tp, 'grantee'));
    const owner = upperStr(field(tp, 'owner'));
    const obj = upperStr(field(tp, 'table_name', 'object_name'));
    const key = `${owner}.${obj}`;
    const meta = unitMeta.get(key);
    const escalatesTo = reachablePrivOwner.get(key) || (meta?.authid === 'DEFINER' && PRIVILEGED_USERS.has(owner) ? owner : null);

    if (escalatesTo && !PRIVILEGED_USERS.has(grantee)) {
      const hasCbac = cbacBoundUnits.has(key);
      forwardTrampolines.push({
        ruleId: 'CBAC-002',
        severity: 'HIGH',
        unit: key,
        grantee,
        authid: meta?.authid || 'DEFINER',
        escalatesTo,
        cbacRoles: cbacBoundUnits.get(key) || [],
        evidence: `${grantee} executes AUTHID DEFINER trampoline ${key} reaching ${escalatesTo} privileges`,
      });
      if (!hasCbac) {
        missingCbacUnits.push({
          ruleId: 'CBAC-004',
          severity: 'MEDIUM',
          unit: key,
          owner,
          objectName: obj,
          objectType: meta?.objectType || 'PACKAGE',
          evidence: `Privileged unit ${key} lacks Code-Based Access Control (DBA_CODE_ROLE_PRIVS)`,
        });
      }
    }
  }

  // Synthesize non-destructive REVOKE INHERIT & CBAC SQL
  const revokeInheritSqlLines = [
    `-- =============================================================================`,
    `-- CBAC-INHERIT-BREAKER Safe INHERIT PRIVILEGES Revocation Pack`,
    `-- Target: ${versionSpec.displayName} | ${topologySpec.displayName}`,
    `-- Safety: Verified zero Oracle-maintained DBA_DEPENDENCIES conflicts; ZERO DROP/DELETE`,
    `-- =============================================================================`,
    `WHENEVER SQLERROR CONTINUE`,
  ];
  for (const u of [...safeRevokeUsers].sort()) {
    revokeInheritSqlLines.push(`REVOKE INHERIT PRIVILEGES ON USER ${u} FROM PUBLIC;`);
  }
  for (const h of reverseHijacks.filter((x) => x.targetPrivilegedUser === 'ALL_USERS')) {
    revokeInheritSqlLines.push(`REVOKE INHERIT ANY PRIVILEGES FROM ${h.grantee};`);
  }

  const cbacSqlLines = [
    `-- =============================================================================`,
    `-- CBAC-INHERIT-BREAKER Least-Privilege CBAC Migration Blueprints`,
    `-- Converts AUTHID DEFINER trampolines to AUTHID CURRENT_USER + scoped CBAC roles`,
    `-- =============================================================================`,
    `WHENEVER SQLERROR CONTINUE`,
  ];
  for (const u of missingCbacUnits) {
    const roleName = `SYZ_CBAC_${u.objectName.slice(0, 18)}`;
    cbacSqlLines.push(
      `-- Unit: ${u.unit} (${u.objectType})`,
      `CREATE ROLE ${roleName};`,
      `-- Grant ONLY minimal required table/view privileges to ${roleName}, then bind via CBAC:`,
      `GRANT ${roleName} TO ${u.objectType} ${u.unit};`,
      `-- Refactor ${u.unit} specification header to AUTHID CURRENT_USER before revoking broad owner privs.`,
      ``
    );
  }

  return {
    reverseHijacks,
    forwardTrampolines,
    domainHijacks,
    missingCbacUnits,
    sccCount: sccs.length,
    safeRevokeInheritSql: `${revokeInheritSqlLines.join('\n')}\n`,
    cbacMigrationSql: `${cbacSqlLines.join('\n')}\n`,
    summary: {
      reverseHijackCount: reverseHijacks.length,
      forwardTrampolineCount: forwardTrampolines.length,
      domainHijackCount: domainHijacks.length,
      missingCbacCount: missingCbacUnits.length,
      safeRevokeInheritCount: safeRevokeUsers.size,
      sccCount: sccs.length,
    },
  };
}

/**
 * Full Attack-Path + Min-Cut + CBAC orchestration returning canonical v3.0 URI envelope.
 */
export function runAttackPathAnalysis(snapshotInput, options = {}) {
  const graph = buildAttackGraph(snapshotInput, options);
  const pathsResult = solveShortestAttackPaths(graph, options);
  const cutResult = synthesizeMinNonBreakingCut(graph, options);
  const cbacResult = analyzeCbacAndInheritHijacks(snapshotInput, options);

  const findings = [];
  for (const p of pathsResult.paths) {
    findings.push({
      ruleId: p.sink === 'OS:ROOT' ? 'PATH-005' : p.cves.includes('CVE-2026-127506') ? 'PATH-006' : 'PATH-001',
      title: `Privilege / Escape Attack Path: ${p.source} -> ${p.sink}`,
      category: 'ATTACK-PATH-CBAC',
      severity: p.riskScore >= 85 ? 'CRITICAL' : 'HIGH',
      file: graph.meta.inputLabel,
      line: 1,
      evidence: p.hops.map((h) => `${h.from} -[${h.edgeType}]-> ${h.to}`).join(' | '),
      cves: p.cves,
      frameworks: ['CIS-ORACLE-26AI-1.0.0', 'DISA-STIG-ORACLE', 'EU-DORA'],
      remediation: 'Apply the synthesized Minimum Non-Breaking Cut-Set SQL and patch/config cards.',
      codeFlows: [p.sarifCodeFlow],
    });
  }
  for (const h of cbacResult.reverseHijacks) {
    findings.push({
      ruleId: h.ruleId,
      title: 'INHERIT PRIVILEGES Reverse Privilege Capture Vector',
      category: 'ATTACK-PATH-CBAC',
      severity: h.severity,
      file: graph.meta.inputLabel,
      line: 1,
      evidence: h.evidence,
      cves: [],
      frameworks: ['CIS-ORACLE-26AI-1.0.0', 'CIS-ORACLE-19C-2.0.0', 'SOX'],
      remediation: 'Execute REVOKE INHERIT PRIVILEGES ON USER <privileged> FROM PUBLIC and restrict INHERIT ANY PRIVILEGES.',
    });
  }
  for (const f of cbacResult.forwardTrampolines) {
    findings.push({
      ruleId: f.ruleId,
      title: 'AUTHID DEFINER Privilege-Amplification Trampoline',
      category: 'ATTACK-PATH-CBAC',
      severity: f.severity,
      file: graph.meta.inputLabel,
      line: 1,
      evidence: f.evidence,
      cves: [],
      frameworks: ['CIS-ORACLE-26AI-1.0.0', 'OWASP-AGENTIC-2026'],
      remediation: 'Convert to AUTHID CURRENT_USER with scoped Code-Based Access Control (DBA_CODE_ROLE_PRIVS).',
    });
  }
  for (const d of cbacResult.domainHijacks) {
    findings.push({
      ruleId: d.ruleId,
      title: '23ai/26ai SQL Domain Caller-Context Hijack Exposure',
      category: 'ATTACK-PATH-CBAC',
      severity: d.severity,
      file: graph.meta.inputLabel,
      line: 1,
      evidence: d.evidence,
      cves: [],
      frameworks: ['CIS-ORACLE-26AI-1.0.0', 'DISA-STIG-ORACLE'],
      remediation: 'Revoke INHERIT PRIVILEGES from untrusted domain owners and isolate domain schemas.',
    });
  }

  findings.sort((a, b) => (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0));
  const bySeverity = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  const cvesSet = new Set();
  const fwSet = new Set();
  for (const f of findings) {
    bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;
    for (const c of f.cves || []) cvesSet.add(c);
    for (const fw of f.frameworks || []) fwSet.add(fw);
  }

  return buildEnvelope(
    options.subcommand || 'attack-path',
    {
      version: graph.meta.version,
      topology: graph.meta.topology,
      inputPath: graph.meta.inputLabel,
    },
    {
      status: findings.length === 0 ? 'PASS' : bySeverity.CRITICAL > 0 ? 'CRITICAL_RISK' : 'FINDINGS',
      findingsCount: findings.length,
      bySeverity,
      cvesFlagged: [...cvesSet].sort(),
      frameworksImpacted: [...fwSet].sort(),
      graphStats: graph.stats,
      pathsSummary: pathsResult.summary,
      minCutCount: cutResult.cutSet.length,
      cuttableWithoutBreakingProd: cutResult.cuttable,
      cbacSummary: cbacResult.summary,
    },
    findings,
    {
      graph,
      shortestPaths: pathsResult.paths,
      minCut: cutResult,
      cbac: cbacResult,
      remediationSql: `${cutResult.remediationSql}\n${cbacResult.safeRevokeInheritSql}\n${cbacResult.cbacMigrationSql}`,
      rollbackSql: cutResult.rollbackSql,
    },
    cutResult.topoGuardNotes
  );
}

/**
 * Format an attack-path result as json | sarif (with SARIF 2.1.0 codeFlows) | mermaid | dot | markdown | text.
 *
 * @param {object} result - Output of runAttackPathAnalysis
 * @param {string} [format='text']
 */
export function exportAttackGraphFormat(result, format = 'text') {
  const fmt = String(format || 'text').toLowerCase();
  if (fmt === 'json') return `${JSON.stringify(result, null, 2)}\n`;

  const graph = result.artifacts?.graph || { nodes: [], edges: [] };
  const paths = result.artifacts?.shortestPaths || [];
  const minCut = result.artifacts?.minCut || { cutSet: [], cuttable: true };

  if (fmt === 'mermaid') {
    const sanitizeId = (s) => s.replace(/[^A-Za-z0-9_]/g, '_');
    const lines = ['flowchart LR'];
    for (const n of graph.nodes) {
      lines.push(`  ${sanitizeId(n.id)}["${n.id.replace(/"/g, "'")}"]`);
    }
    for (const e of graph.edges) {
      lines.push(`  ${sanitizeId(e.from)} -->|"${e.edgeType}"| ${sanitizeId(e.to)}`);
    }
    return `${lines.join('\n')}\n`;
  }

  if (fmt === 'dot') {
    const lines = ['digraph OraclePathfinder {', '  rankdir=LR;'];
    for (const n of graph.nodes) {
      const shape = n.isSink ? 'doubleoctagon' : n.isEntry ? 'box' : 'ellipse';
      lines.push(`  "${n.id}" [shape=${shape}];`);
    }
    for (const e of graph.edges) {
      lines.push(`  "${e.from}" -> "${e.to}" [label="${e.edgeType}"];`);
    }
    lines.push('}');
    return `${lines.join('\n')}\n`;
  }

  if (fmt === 'sarif' || fmt === 'sarif-2.1.0') {
    const sarif = {
      $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: `${PACKAGE_NAME}/ORACLE-PATHFINDER`,
              version: PACKAGE_VERSION,
              rules: PATHFINDER_RULES.map((r) => ({
                id: r.id,
                shortDescription: { text: r.title },
                fullDescription: { text: r.description },
                properties: { tags: [...r.frameworks, ...r.cves] },
              })),
            },
          },
          results: (result.findings || []).map((f) => ({
            ruleId: f.ruleId,
            level: f.severity === 'CRITICAL' || f.severity === 'HIGH' ? 'error' : 'warning',
            message: { text: `${f.title}: ${f.evidence}` },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: f.file || 'oracle-snapshot.json' },
                  region: { startLine: f.line || 1 },
                },
              },
            ],
            ...(Array.isArray(f.codeFlows) && f.codeFlows.length > 0 ? { codeFlows: f.codeFlows } : {}),
          })),
        },
      ],
    };
    return `${JSON.stringify(sarif, null, 2)}\n`;
  }

  if (fmt === 'markdown' || fmt === 'md') {
    const lines = [
      `# ORACLE-PATHFINDER & CBAC-INHERIT-BREAKER Report`,
      ``,
      `> **Target:** \`${result.target?.version}\` on \`${result.target?.topology}\` | **Nodes:** ${graph.nodes.length} | **Edges:** ${graph.edges.length} | **Shortest Paths:** ${paths.length} | **Min-Cut Actions:** ${minCut.cutSet.length}`,
      ``,
      `## Top Escalation Paths`,
      ...(paths.length === 0
        ? ['None detected — zero escalation path from entry principals to SYSDBA/OS/root.']
        : paths.map(
            (p) =>
              `- **#${p.rank} [Risk ${p.riskScore}/100]** \`${p.source}\` → \`${p.sink}\` (${p.hopCount} hops): ${p.hops.map((h) => `\`${h.edgeType}\``).join(' → ')}`
          )),
      ``,
      `## Minimum Non-Breaking Cut-Set (${minCut.cutSet.length} actions)`,
      ...(minCut.cutSet.length === 0
        ? ['No cuts required.']
        : minCut.cutSet.map((c) => `- **[${c.actionType}]** \`${c.statement}\``)),
    ];
    return `${lines.join('\n')}\n`;
  }

  // Default: text
  const lines = [
    `================================================================================`,
    `ORACLE-PATHFINDER & CBAC-INHERIT-BREAKER (${result.tool})`,
    `================================================================================`,
    `Target       : ${result.target?.version} / ${result.target?.topology}`,
    `Graph        : ${graph.nodes.length} nodes, ${graph.edges.length} edges`,
    `Attack Paths : ${paths.length} (Max Risk: ${result.summary?.pathsSummary?.maxPathRisk ?? 0}/100)`,
    `Min-Cut Set  : ${minCut.cutSet.length} actions (Non-Breaking: ${minCut.cuttable ? 'YES' : 'PARTIAL — USED_PRIVS PRESENT'})`,
    `CBAC/Inherit : reverseHijacks=${result.summary?.cbacSummary?.reverseHijackCount ?? 0}, definerTrampolines=${result.summary?.cbacSummary?.forwardTrampolineCount ?? 0}, domainHijacks=${result.summary?.cbacSummary?.domainHijackCount ?? 0}`,
    `--------------------------------------------------------------------------------`,
    ...(paths.length === 0
      ? ['PASS: Zero privilege/escape paths found.']
      : paths.map(
          (p) =>
            `[Path #${p.rank} | Risk ${p.riskScore}] ${p.source} -> ${p.sink} (${p.hopCount} hops)\n  ${p.hops.map((h) => `${h.from} -[${h.edgeType}]-> ${h.to}`).join(' -> ')}`
        )),
    `================================================================================`,
  ];
  return `${lines.join('\n')}\n`;
}

function defineRule(def) {
  return Object.freeze({
    cves: [],
    frameworks: ['CIS-ORACLE-26AI-1.0.0'],
    pqcImpact: 'NONE',
    ...def,
  });
}

/**
 * 10 Deterministic Rules contributed by pathfinderGraph.mjs (PATH-001..006, CBAC-001..004)
 * in category ATTACK-PATH-CBAC — matches rulesEngine.mjs rule contract identically.
 */
export const PATHFINDER_RULES = Object.freeze([
  defineRule({
    id: 'PATH-001',
    title: 'Multi-Hop Privilege Escalation Path from PUBLIC/ORDS/APEX/MCP to SYSDBA/CDB$ROOT',
    category: 'ATTACK-PATH-CBAC',
    severity: 'CRITICAL',
    frameworks: ['CIS-ORACLE-26AI-1.0.0', 'DISA-STIG-ORACLE', 'SOX'],
    description:
      'ORACLE-PATHFINDER detected a reachable privilege escalation chain from an entry-point principal (PUBLIC, ORDS, APEX, or MCP/agent pool) to SYSDBA/CDB$ROOT.',
    remediation:
      'Run syzygy-oracle-hardening attack-path to synthesize and apply the Minimum Non-Breaking Cut-Set REVOKE and PDB Lockdown profile pack.',
    evaluate(ctx) {
      const g = buildAttackGraph(ctx, { version: ctx.version, topology: ctx.topology });
      const res = solveShortestAttackPaths(g, { maxK: 3 });
      const hit = res.paths.find((p) => p.sink === 'SYSDBA:CDB$ROOT' && !p.cves.includes('CVE-2026-127506'));
      if (hit) {
        return {
          file: ctx.primaryFile,
          line: 1,
          evidence: `Attack path (${hit.hopCount} hops, risk=${hit.riskScore}): ${hit.hops.map((h) => `${h.from}->${h.to}[${h.edgeType}]`).join(' | ')}`,
        };
      }
      return null;
    },
  }),

  defineRule({
    id: 'PATH-002',
    title: 'Missing or Permissive Multitenant PDB Lockdown Profile (OS_ACCESS / XDB_PROTOCOLS / COMMON_USER_LOCAL_SCHEMA_ACCESS)',
    category: 'ATTACK-PATH-CBAC',
    severity: 'CRITICAL',
    cves: ['CVE-2026-127507'],
    frameworks: ['CIS-ORACLE-26AI-1.0.0', 'EU-DORA', 'DISA-STIG-ORACLE'],
    description:
      'Multitenant 12c–26ai PDB lacks an active PDB_LOCKDOWN profile disabling OS_ACCESS, XDB_PROTOCOLS, and COMMON_USER_LOCAL_SCHEMA_ACCESS.',
    remediation:
      "Create and enable a CDB-root lockdown profile: ALTER LOCKDOWN PROFILE syz_pdb_zero_trust DISABLE FEATURE = ('OS_ACCESS', 'XDB_PROTOCOLS', 'COMMON_USER_LOCAL_SCHEMA_ACCESS');",
    evaluate(ctx) {
      if (!ctx.versionSpec?.supportsPdbLockdown) return null;
      const snap = normalizeInput(ctx);
      const hasLockdownParam = Boolean(snap.parameters.pdb_lockdown);
      const disabled = new Set(
        snap.lockdownProfiles
          .filter((r) => upperStr(field(r, 'status')) === 'DISABLE')
          .map((r) => upperStr(field(r, 'rule')))
      );
      const explicitEmpty = findRegex(ctx.entries, /\bPDB_LOCKDOWN\s*=\s*(?:''|""|NULL|NONE)\b/i);
      if (explicitEmpty) return explicitEmpty;
      if (snap.lockdownProfiles.length > 0 && !disabled.has('ALL')) {
        const missing = ['OS_ACCESS', 'XDB_PROTOCOLS', 'COMMON_USER_LOCAL_SCHEMA_ACCESS'].filter(
          (f) => !disabled.has(f)
        );
        if (missing.length > 0) {
          return {
            file: ctx.primaryFile,
            line: 1,
            evidence: `PDB Lockdown profile leaves escape features enabled: ${missing.join(', ')}`,
          };
        }
      }
      if (!hasLockdownParam && (snap.xdb.dispatcherHttp || snap.users.some((u) => isYes(field(u, 'common'))))) {
        return {
          file: ctx.primaryFile,
          line: 1,
          evidence: 'Multitenant configuration exposes XDB/common users with no PDB_LOCKDOWN profile assigned',
        };
      }
      return null;
    },
  }),

  defineRule({
    id: 'PATH-003',
    title: 'Uncontained Common User (C##*) or CONTAINER=ALL Privilege Grant Across PDBs',
    category: 'ATTACK-PATH-CBAC',
    severity: 'HIGH',
    frameworks: ['CIS-ORACLE-26AI-1.0.0', 'GDPR-ART-32', 'SOX'],
    description:
      'Common C##* user or CONTAINER=ALL role/privilege grant spans all PDBs without PDB lockdown isolation, enabling cross-tenant lateral movement.',
    remediation:
      'Replace common C##* application accounts with local PDB users, revoke CONTAINER=ALL grants, and disable COMMON_USER_LOCAL_SCHEMA_ACCESS.',
    evaluate(ctx) {
      if (!ctx.versionSpec?.supportsPdbLockdown) return null;
      const m = findRegex(
        ctx.entries,
        /\b(?:CREATE\s+USER\s+C##(?!SYZYGY_AUDIT_RO)\w+|GRANT\s+[^\r\n;]+?\bCONTAINER\s*=\s*ALL)\b/i
      );
      if (m) return m;
      const snap = normalizeInput(ctx);
      const leaked = snap.rolePrivs.find(
        (r) => isYes(field(r, 'common')) && !PRIVILEGED_USERS.has(upperStr(field(r, 'grantee')))
      );
      if (leaked) {
        return {
          file: ctx.primaryFile,
          line: 1,
          evidence: `Common CONTAINER=ALL grant ${field(leaked, 'granted_role')} to ${field(leaked, 'grantee')}`,
        };
      }
      return null;
    },
  }),

  defineRule({
    id: 'PATH-004',
    title: 'OS Command Execution Escape via DBMS_SCHEDULER External Job or CREATE EXTERNAL JOB',
    category: 'ATTACK-PATH-CBAC',
    severity: 'CRITICAL',
    frameworks: ['CIS-ORACLE-26AI-1.0.0', 'DISA-STIG-ORACLE'],
    description:
      'Database exposes OS command execution via CREATE EXTERNAL JOB, EXECUTABLE/EXTERNAL_SCRIPT scheduler jobs, or unconstrained DBA_CREDENTIALS.',
    remediation:
      'Revoke CREATE EXTERNAL JOB from non-admin accounts, disable unauthorized EXECUTABLE/EXTERNAL_SCRIPT scheduler jobs, and disable OS_ACCESS in PDB Lockdown.',
    evaluate(ctx) {
      const m = findRegex(
        ctx.entries,
        /\b(?:GRANT\s+CREATE\s+EXTERNAL\s+JOB\s+TO\s+(?!SYS\b)\w+|JOB_TYPE\s*=>\s*'(?:EXECUTABLE|EXTERNAL_SCRIPT)')/i
      );
      if (m) return m;
      const snap = normalizeInput(ctx);
      const job = snap.schedulerJobs.find(
        (j) =>
          ['EXECUTABLE', 'EXTERNAL_SCRIPT'].includes(upperStr(field(j, 'job_type'))) &&
          (field(j, 'enabled') === undefined || isYes(field(j, 'enabled')))
      );
      if (job) {
        return {
          file: ctx.primaryFile,
          line: 1,
          evidence: `Enabled external OS scheduler job ${field(job, 'owner')}.${field(job, 'job_name')} (${field(job, 'job_type')})`,
        };
      }
      const priv = snap.sysPrivs.find(
        (p) =>
          upperStr(field(p, 'privilege')) === 'CREATE EXTERNAL JOB' &&
          !PRIVILEGED_USERS.has(upperStr(field(p, 'grantee')))
      );
      if (priv) {
        return {
          file: ctx.primaryFile,
          line: 1,
          evidence: `Non-admin ${field(priv, 'grantee')} holds CREATE EXTERNAL JOB`,
        };
      }
      return null;
    },
  }),

  defineRule({
    id: 'PATH-005',
    title: 'DB-to-Root Host Escalation Chain via Unpatched Root-Privileged AHF (CVE-2026-101452 / CVE-2026-101478)',
    category: 'ATTACK-PATH-CBAC',
    severity: 'CRITICAL',
    cves: ['CVE-2026-101452', 'CVE-2026-101478'],
    frameworks: ['EU-NIS2', 'EU-DORA', 'DISA-STIG-ORACLE'],
    description:
      'Host runs root-privileged Oracle Autonomous Health Framework (AHF 26.3–26.8 / < 26.9), creating a local OS oracle-to-root escalation chain via CVE-2026-101452 and CVE-2026-101478.',
    remediation:
      'Upgrade AHF to >= 26.9 immediately, revoke non-root platinum/privileged roles via tfactl access revoke, and harden oracle-tfa.service.',
    evaluate(ctx) {
      const snap = normalizeInput(ctx);
      if (isVulnerableAhfVersion(snap.ahf.version) && snap.ahf.runningAsRoot !== false) {
        return {
          file: ctx.primaryFile,
          line: 1,
          evidence: `Root-privileged AHF ${snap.ahf.version} (< 26.9) exposes OS oracle -> root escalation (CVE-2026-101452, CVE-2026-101478)`,
        };
      }
      return findRegex(
        ctx.entries,
        /\b(?:AHF|TFA)[\s_-]*(?:VERSION)?[\s:=]+26\.[0-8]\b/i
      );
    },
  }),

  defineRule({
    id: 'PATH-006',
    title: 'Oracle Text Network Takeover Path via CREATE SESSION Without Dec 2026 CSPU (CVE-2026-127506)',
    category: 'ATTACK-PATH-CBAC',
    severity: 'CRITICAL',
    cves: ['CVE-2026-127506'],
    frameworks: ['EU-NIS2', 'EU-DORA', 'CIS-ORACLE-26AI-1.0.0'],
    description:
      'Unpatched Oracle Database (including bare 19.33 / 21.24 / 23.26.4 lacking the Dec 15 2026 CSPU overlay) exposes Oracle Text (CTXSYS) to CVSS 9.9 takeover via any account holding CREATE SESSION.',
    remediation:
      'Apply the Dec 15 2026 CSPU overlay (19.33+Dec2026CSPU / 21.24+Dec2026CSPU / 23.26.4+Dec2026CSPU) and revoke unnecessary CTXSYS/CTX_DDL execute grants.',
    evaluate(ctx) {
      const snap = normalizeInput(ctx);
      const ru = snap.database.ru || snap.database.version;
      const missingCspu = isMissingDec2026Cspu(ctx.version, ru, snap.database.dec2026CspuApplied);
      const hasSession =
        snap.sysPrivs.some((p) => upperStr(field(p, 'privilege')) === 'CREATE SESSION') ||
        /\bGRANT\s+CREATE\s+SESSION\b/i.test(ctx.allClean || '');
      const hasText =
        snap.database.oracleTextInstalled === true ||
        /\b(CTXSYS|CTX_DDL|ORACLE\s+TEXT)\b/i.test(ctx.allClean || '');
      if (missingCspu && (hasSession || hasText)) {
        return {
          file: ctx.primaryFile,
          line: 1,
          evidence: `Oracle ${ctx.version} (${ru || 'unpatched'}) lacks Dec 2026 CSPU overlay with Oracle Text / CREATE SESSION reachable (CVE-2026-127506, CVSS 9.9)`,
        };
      }
      return null;
    },
  }),

  defineRule({
    id: 'CBAC-001',
    title: 'INHERIT PRIVILEGES Granted to PUBLIC or INHERIT ANY PRIVILEGES Reverse-Hijack Exposure',
    category: 'ATTACK-PATH-CBAC',
    severity: 'CRITICAL',
    frameworks: ['CIS-ORACLE-26AI-1.0.0', 'CIS-ORACLE-19C-2.0.0', 'SOX'],
    description:
      'Privileged user grants INHERIT PRIVILEGES TO PUBLIC (or non-admin holds INHERIT ANY [REMOTE] PRIVILEGES), allowing low-privileged invoker-rights code to silently capture DBA session privileges.',
    remediation:
      'Execute REVOKE INHERIT PRIVILEGES ON USER <privileged_user> FROM PUBLIC; after verifying DBA_DEPENDENCIES, and revoke INHERIT ANY PRIVILEGES from non-DBAs.',
    evaluate(ctx) {
      const m = findRegex(
        ctx.entries,
        /\b(?:GRANT\s+INHERIT\s+PRIVILEGES\s+ON\s+USER\s+\w+\s+TO\s+PUBLIC|GRANT\s+INHERIT\s+ANY\s+(?:REMOTE\s+)?PRIVILEGES\s+TO\s+(?!SYS\b)\w+)/i
      );
      if (m) return m;
      const res = analyzeCbacAndInheritHijacks(ctx, { version: ctx.version, topology: ctx.topology });
      if (res.reverseHijacks.length > 0) {
        return { file: ctx.primaryFile, line: 1, evidence: res.reverseHijacks[0].evidence };
      }
      return null;
    },
  }),

  defineRule({
    id: 'CBAC-002',
    title: 'Over-Privileged AUTHID DEFINER Program Unit Exposed to PUBLIC/App/MCP Principal',
    category: 'ATTACK-PATH-CBAC',
    severity: 'HIGH',
    frameworks: ['CIS-ORACLE-26AI-1.0.0', 'OWASP-AGENTIC-2026', 'SOX'],
    description:
      'Privileged schema exposes an AUTHID DEFINER PL/SQL program unit to PUBLIC, application, or MCP/agent roles, acting as a forward privilege-amplification trampoline.',
    remediation:
      'Refactor the unit to AUTHID CURRENT_USER and bind minimal required privileges using Code-Based Access Control (GRANT <min_role> TO PACKAGE <owner>.<pkg>).',
    evaluate(ctx) {
      const res = analyzeCbacAndInheritHijacks(ctx, { version: ctx.version, topology: ctx.topology });
      if (res.forwardTrampolines.length > 0) {
        return { file: ctx.primaryFile, line: 1, evidence: res.forwardTrampolines[0].evidence };
      }
      return null;
    },
  }),

  defineRule({
    id: 'CBAC-003',
    title: '23ai/26ai SQL Domain (DBA_DOMAINS) or Low-Priv View Callable by Privileged Schema (Reverse Hijack)',
    category: 'ATTACK-PATH-CBAC',
    severity: 'HIGH',
    frameworks: ['CIS-ORACLE-26AI-1.0.0', 'DISA-STIG-ORACLE'],
    description:
      'Low-privilege schema owns a 23ai/26ai SQL Domain (DBA_DOMAINS) or object referenced by a privileged schema while INHERIT PRIVILEGES remains permissive.',
    remediation:
      'Revoke INHERIT PRIVILEGES from untrusted schemas and confine SQL Domains to vetted, locked schema-only owners.',
    evaluate(ctx) {
      if (ctx.versionSpec && ctx.versionSpec.numericMajor < 23) return null;
      const res = analyzeCbacAndInheritHijacks(ctx, { version: ctx.version, topology: ctx.topology });
      if (res.domainHijacks.length > 0) {
        return { file: ctx.primaryFile, line: 1, evidence: res.domainHijacks[0].evidence };
      }
      return null;
    },
  }),

  defineRule({
    id: 'CBAC-004',
    title: 'Privileged PL/SQL Unit Missing Code-Based Access Control (DBA_CODE_ROLE_PRIVS)',
    category: 'ATTACK-PATH-CBAC',
    severity: 'MEDIUM',
    frameworks: ['CIS-ORACLE-26AI-1.0.0', 'SOX'],
    description:
      'Privileged PL/SQL package relies on full schema-owner privileges rather than granular Code-Based Access Control (CBAC) roles verified in DBA_CODE_ROLE_PRIVS.',
    remediation:
      'Create a dedicated least-privilege role and bind it directly to the PL/SQL program unit via GRANT <min_role> TO PACKAGE <owner>.<pkg>.',
    evaluate(ctx) {
      const res = analyzeCbacAndInheritHijacks(ctx, { version: ctx.version, topology: ctx.topology });
      if (res.missingCbacUnits.length > 0) {
        return { file: ctx.primaryFile, line: 1, evidence: res.missingCbacUnits[0].evidence };
      }
      return null;
    },
  }),
]);
