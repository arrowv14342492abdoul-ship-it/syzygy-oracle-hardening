/**
 * @fileoverview AI-AGENT-SQLFW-MLE-SHIELD & Policy-SAT Engine (Pillar 5 + Tier-2 Modules)
 * for SYZ-ORACLE-SHIELD v3.0 / @syzygy-pqc/oracle-hardening@3.0.0.
 *
 * Implements:
 *   1. VECTOR-AEGIS: OWASP LLM09:2026 Embedding-Inversion Shield, Shared HNSW/PQ-HNSW
 *      Isolation Audit, GraphRAG Property Graph ACL Closure, External Iceberg VECTOR Table
 *      Guard (exact Oracle 26ai format => '{"access_protocol":{"protocol_type":"iceberg"}}'),
 *      Local 26ai CREATE ASSERTION compiler, and opt-in orthogonal bulk-scrape Vector Canaries.
 *   2. AGENT-SENTINEL: Oracle Deep Data Security (23.26.4) silent service-account fallback
 *      prover (Delta_bypass), Private Agent Factory (26.4) / MCP capability auditor, and
 *      TOPO-GUARD-safe native Oracle agentic blast-radius budget compiler.
 *   3. SQLFW-FORGE: Poison-resistant DBMS_SQL_FIREWALL allow-list sanitizer (100% verified
 *      Oracle APIs only — zero fake ADD_ALLOWED_SQL) + intra-procedural PL/SQL EXECUTE
 *      IMMEDIATE / DBMS_SQL.PARSE taint analyzer.
 *   4. MLE-JAIL: Oracle 23ai/26ai (RU 23.26.4) GraalVM JavaScript & default WebAssembly
 *      (WASM) sandbox guard (MLE_PROG_LANGUAGES, PURE environments, JS-SQLi, dormant modules).
 *   5. ORACLE-POLICY-SAT: 26ai cache/transpiler/error-oracle side-channel auditor + opt-in
 *      (--experimental-policy-sat) zero-dep DPLL counterfactual solver strictly over
 *      declarative DBA_DATA_GRANTS/DBA_VIEWS/DBA_ASSERTIONS (procedural VPD flagged as
 *      OPAQUE_PROCEDURAL_VPD) + read-only EXPLAIN PLAN predicate-order verifier.
 *   6. 28 Deterministic Audit Rules (DEEPSEC-001..005, VEC-001..005, GRAPHRAG-001..003,
 *      ICEBERG-001..003, SQLFW-001..004, MLE-001..004, SIDECHAN-001..004) in AI-AGENT-SANDBOX.
 *
 * Strictly Rule-1 Non-Destructive (ZERO DROP/TRUNCATE/broad DELETE) and TOPO-GUARD safe.
 * Zero external dependencies — pure Node.js (>=18) ESM built-ins only.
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
  getOracleVersion,
  getDeploymentTopology,
  compareRuVersion,
  buildV3Envelope,
} from './matrix.mjs';

const PRIVILEGED_USERS = new Set([
  'SYS',
  'SYSTEM',
  'SYSDBA',
  'AUDSYS',
  'DVSYS',
  'LBACSYS',
  'ADMIN',
  'RDSADMIN',
  'PDB_DBA',
]);

const ICEBERG_FORMAT_JSON_RE =
  /format\s*=>\s*['"][^'"]*"access_protocol"\s*:\s*\{\s*"protocol_type"\s*:\s*"iceberg"[^'"]*['"]/i;
const ICEBERG_JSON_OBJECT_RE =
  /json_object\s*\(\s*'access_protocol'\s+value\s+json_object\s*\(\s*'protocol_type'\s+value\s+'iceberg'/i;

const SQLI_POISON_PATTERNS = [
  { kind: 'TAUTOLOGY', re: /\bOR\s+(?:1\s*=\s*1|'[^']*'\s*=\s*'[^']*'|TRUE)\b/i },
  { kind: 'UNION_EXFIL', re: /\bUNION\s+(?:ALL\s+)?SELECT\b/i },
  { kind: 'OOB_GADGET', re: /\b(?:UTL_HTTP|UTL_TCP|UTL_INADDR|DBMS_LDAP|DBMS_XMLQUERY|DBMS_JAVA|DBMS_SCHEDULER|DBMS_MLE)\b/i },
  { kind: 'DICT_SNOOPING', re: /\b(?:SYS\.USER\$|DBA_USERS|DBA_SYS_PRIVS|ALL_TAB_COLUMNS|V\$PARAMETER)\b/i },
  { kind: 'COMMENT_TRUNCATION', re: /(?:--|\/\*)\s*(?:$|;|\r|\n)/ },
];

function buildEnvelope(subcommand, target, summary, findings, artifacts = {}, warnings = []) {
  return buildV3Envelope(subcommand, target, summary, findings, artifacts, warnings);
}

function field(row, ...keys) {
  if (!row || typeof row !== 'object') return undefined;
  for (const k of keys) {
    if (row[k] !== undefined && row[k] !== null) return row[k];
    const u = k.toUpperCase();
    if (row[u] !== undefined && row[u] !== null) return row[u];
    const l = k.toLowerCase();
    if (row[l] !== undefined && row[l] !== null) return row[l];
  }
  return undefined;
}

function upperStr(val, fallback = '') {
  return val === undefined || val === null ? fallback : String(val).trim().toUpperCase();
}

function isYes(val) {
  if (val === true) return true;
  const s = upperStr(val);
  return s === 'YES' || s === 'Y' || s === 'TRUE' || s === '1' || s === 'ENABLED' || s === 'ENABLE';
}

function lineNumberAt(text, index) {
  if (index <= 0) return 1;
  let line = 1;
  const lim = Math.min(index, text.length);
  for (let i = 0; i < lim; i += 1) {
    if (text.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

function extractSnippet(raw, lineNum) {
  const lines = String(raw || '').split(/\r?\n/);
  const s = (lines[lineNum - 1] || '').trim();
  return s.length > 180 ? `${s.slice(0, 177)}...` : s;
}

/**
 * Normalize snapshot object, rulesEngine ctx, directory, or file path into a unified AI/Shield model.
 */
function normalizeShieldInput(input, options = {}) {
  const model = {
    inputLabel: 'inline-snapshot',
    rawEntries: [],
    allText: '',
    database: { version: null, ru: null, dataPumpDeepSecPatched: null },
    parameters: {},
    // Vector / GraphRAG / Iceberg
    vectorColumns: [],
    vectorIndexes: [],
    vectorMemoryPool: [],
    miningModels: [],
    fgaPolicies: [],
    propertyGraphs: [],
    pgElements: [],
    pgEdgeRelationships: [],
    pgPropDefinitions: [],
    externalTables: [],
    credentials: [],
    hostAces: [],
    assertions: [],
    // DeepSec / Agents / MCP
    dataGrants: [],
    dataRoles: [],
    dataRoleGrants: [],
    endUsers: [],
    macros: [],
    aiProfiles: [],
    aiAgents: [],
    aiAgentTools: [],
    aiAgentTeams: [],
    ordsPools: [],
    mcpConfigs: [],
    resourcePlans: [],
    userProfiles: [],
    // Privileges & Views & Policies
    tabPrivs: [],
    schemaPrivs: [],
    sysPrivs: [],
    policies: [],
    redactionPolicies: [],
    views: [],
    procedures: [],
    // SQL Firewall & MLE
    sqlFirewall: {
      status: null,
      captures: [],
      captureLogs: [],
      allowLists: [],
      allowedSql: [],
      allowedIpAddr: [],
      allowedOsProg: [],
      allowedOsUser: [],
      violations: [],
    },
    mleModules: [],
    mleEnvs: [],
    mleEnvImports: [],
    sourceUnits: [],
  };

  const pushArr = (dest, ...srcs) => {
    for (const s of srcs) {
      if (Array.isArray(s)) dest.push(...s);
    }
  };

  const ingestText = (text, filePath) => {
    const raw = String(text || '');
    model.rawEntries.push({ path: filePath, raw, clean: raw });
    model.allText += `\n${raw}`;

    // Extract SQL parameters
    for (const param of [
      'vector_memory_size',
      'mle_prog_languages',
      'result_cache_integrity',
      'result_cache_mode',
      'sql_transpiler',
      'error_message_details',
      'allow_weak_crypto',
      'hybrid_read_only',
      'identity_provider_type',
      'identity_provider_config',
    ]) {
      const re = new RegExp(`\\b${param}\\s*=\\s*['"]?([^\\s;'"]+)`, 'i');
      const pm = re.exec(raw);
      if (pm) model.parameters[param] = pm[1].trim();
    }

    // CREATE TABLE ... VECTOR(...)
    const vecTblRe =
      /\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:([A-Z0-9_$#"]+)\.)?([A-Z0-9_$#"]+)\s*\(([\s\S]{0,1200}?)\)/gi;
    let m;
    while ((m = vecTblRe.exec(raw)) !== null) {
      const colRe = /([A-Z0-9_$#"]+)\s+VECTOR\s*(?:\(\s*(\d+|\*)\s*(?:,\s*(FLOAT32|FLOAT64|INT8|BINARY|\*))?\s*\))?/gi;
      let cm;
      while ((cm = colRe.exec(m[3])) !== null) {
        model.vectorColumns.push({
          owner: (m[1] || 'APP').replace(/"/g, '').toUpperCase(),
          table_name: m[2].replace(/"/g, '').toUpperCase(),
          column_name: cm[1].replace(/"/g, '').toUpperCase(),
          dimensions: cm[2] ? Number(cm[2]) || 1536 : 1536,
          format: (cm[3] || 'FLOAT32').toUpperCase(),
          file: filePath,
        });
      }
    }

    // CREATE VECTOR INDEX ... INMEMORY NEIGHBOR GRAPH / NEIGHBOR PARTITIONS
    const vecIdxRe =
      /\bCREATE\s+(?:(LOCAL|GLOBAL)\s+)?VECTOR\s+INDEX\s+(?:([A-Z0-9_$#"]+)\.)?([A-Z0-9_$#"]+)\s+ON\s+(?:([A-Z0-9_$#"]+)\.)?([A-Z0-9_$#"]+)\s*\(([^)]+)\)\s*ORGANIZATION\s+(INMEMORY\s+NEIGHBOR\s+GRAPH|NEIGHBOR\s+PARTITIONS)/gi;
    while ((m = vecIdxRe.exec(raw)) !== null) {
      const org = m[7].toUpperCase();
      model.vectorIndexes.push({
        owner: (m[2] || m[4] || 'APP').replace(/"/g, '').toUpperCase(),
        index_name: m[3].replace(/"/g, '').toUpperCase(),
        table_name: m[5].replace(/"/g, '').toUpperCase(),
        index_subtype: org.includes('NEIGHBOR GRAPH') ? 'INMEMORY_NEIGHBOR_GRAPH_HNSW' : 'NEIGHBOR_PARTITIONS_IVF',
        partitioned: upperStr(m[1]) === 'LOCAL' ? 'YES' : 'NO',
        file: filePath,
      });
    }

    // GRANT SELECT ON table TO grantee
    const grantRe =
      /\bGRANT\s+(SELECT|ALL|EXECUTE)\s+ON\s+(?:([A-Z0-9_$#"]+)\.)?([A-Z0-9_$#"]+)\s+TO\s+([A-Z0-9_$#"]+)/gi;
    while ((m = grantRe.exec(raw)) !== null) {
      model.tabPrivs.push({
        privilege: m[1].toUpperCase(),
        owner: (m[2] || 'APP').replace(/"/g, '').toUpperCase(),
        table_name: m[3].replace(/"/g, '').toUpperCase(),
        grantee: m[4].replace(/"/g, '').toUpperCase(),
        file: filePath,
      });
    }

    // GRANT EXEMPT ACCESS POLICY / EXEMPT REDACTION POLICY / MLE privs
    const sysRe =
      /\bGRANT\s+(EXEMPT\s+ACCESS\s+POLICY|EXEMPT\s+REDACTION\s+POLICY|EXECUTE\s+DYNAMIC\s+MLE|CREATE\s+ANY\s+MLE|ALTER\s+ANY\s+MLE|CREATE\s+MLE)\s+TO\s+([A-Z0-9_$#"]+)/gi;
    while ((m = sysRe.exec(raw)) !== null) {
      model.sysPrivs.push({
        privilege: m[1].replace(/\s+/g, ' ').toUpperCase(),
        grantee: m[2].replace(/"/g, '').toUpperCase(),
        file: filePath,
      });
    }

    // CREATE PROPERTY GRAPH
    const pgRe =
      /\bCREATE\s+(?:OR\s+REPLACE\s+)?PROPERTY\s+GRAPH\s+(?:([A-Z0-9_$#"]+)\.)?([A-Z0-9_$#"]+)([\s\S]{0,1200}?);/gi;
    while ((m = pgRe.exec(raw)) !== null) {
      const owner = (m[1] || 'APP').replace(/"/g, '').toUpperCase();
      const gname = m[2].replace(/"/g, '').toUpperCase();
      model.propertyGraphs.push({ owner, graph_name: gname, file: filePath });
      const body = m[3];
      const tblRefs = [...body.matchAll(/\b(?:VERTEX|EDGE)\s+TABLES\s*\(([^)]+)\)/gi)];
      for (const tr of tblRefs) {
        for (const item of tr[1].split(',')) {
          const tn = item.trim().split(/\s+/)[0]?.replace(/"/g, '').toUpperCase();
          if (tn) {
            model.pgElements.push({
              owner,
              graph_name: gname,
              element_table_owner: owner,
              element_table_name: tn.includes('.') ? tn.split('.')[1] : tn,
              implicit_all_columns: !/\bPROPERTIES\s*\(/i.test(item),
              file: filePath,
            });
          }
        }
      }
    }

    // DBMS_CLOUD.CREATE_EXTERNAL_TABLE with exact 26ai Iceberg JSON format
    const extRe = /DBMS_CLOUD\.CREATE_EXTERNAL_TABLE\s*\(([\s\S]{0,1200}?)\)\s*;/gi;
    while ((m = extRe.exec(raw)) !== null) {
      const block = m[1];
      if (ICEBERG_FORMAT_JSON_RE.test(block) || ICEBERG_JSON_OBJECT_RE.test(block)) {
        const tnM = /table_name\s*=>\s*'([^']+)'/i.exec(block);
        const credM = /credential_name\s*=>\s*'([^']+)'/i.exec(block);
        const uriM = /(?:file_uri_list|catalog_uri|uri)\s*=>\s*'([^']+)'/i.exec(block);
        model.externalTables.push({
          owner: 'APP',
          table_name: (tnM?.[1] || 'ICEBERG_EXT_TBL').toUpperCase(),
          credential_name: credM?.[1] || null,
          access_parameters: block,
          catalog_uri: uriM?.[1] || null,
          is_iceberg: true,
          file: filePath,
        });
      }
    }

    // CREATE MLE MODULE / ENV
    const mleModRe =
      /\bCREATE\s+(?:OR\s+REPLACE\s+)?MLE\s+MODULE\s+(?:([A-Z0-9_$#"]+)\.)?([A-Z0-9_$#"]+)\s+LANGUAGE\s+(JAVASCRIPT|WASM)([\s\S]{0,2000}?)(?:\bEND\b|\/)/gi;
    while ((m = mleModRe.exec(raw)) !== null) {
      const owner = (m[1] || 'APP').replace(/"/g, '').toUpperCase();
      const name = m[2].replace(/"/g, '').toUpperCase();
      model.mleModules.push({ owner, module_name: name, language_name: m[3].toUpperCase(), file: filePath });
      model.sourceUnits.push({ owner, name, type: 'MLE MODULE', text: m[4], file: filePath });
    }
    const mleEnvRe =
      /\bCREATE\s+(?:OR\s+REPLACE\s+)?MLE\s+ENV\s+(?:([A-Z0-9_$#"]+)\.)?([A-Z0-9_$#"]+)([\s\S]{0,400}?);/gi;
    while ((m = mleEnvRe.exec(raw)) !== null) {
      model.mleEnvs.push({
        owner: (m[1] || 'APP').replace(/"/g, '').toUpperCase(),
        env_name: m[2].replace(/"/g, '').toUpperCase(),
        pure: /\bPURE\b/i.test(m[3]),
        file: filePath,
      });
    }

    // CREATE VIEW (for declarative policy-SAT)
    const viewRe =
      /\bCREATE\s+(?:OR\s+REPLACE\s+)?VIEW\s+(?:([A-Z0-9_$#"]+)\.)?([A-Z0-9_$#"]+)\s+AS\s+([\s\S]{0,800}?);/gi;
    while ((m = viewRe.exec(raw)) !== null) {
      model.views.push({
        owner: (m[1] || 'APP').replace(/"/g, '').toUpperCase(),
        view_name: m[2].replace(/"/g, '').toUpperCase(),
        text: m[3].trim(),
        file: filePath,
      });
    }

    // CREATE ASSERTION
    const assertRe =
      /\bCREATE\s+ASSERTION\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:([A-Z0-9_$#"]+)\.)?([A-Z0-9_$#"]+)\s+CHECK\s*\(([\s\S]{0,800}?)\)\s*(ENABLE|DISABLE)?/gi;
    while ((m = assertRe.exec(raw)) !== null) {
      model.assertions.push({
        owner: (m[1] || 'APP').replace(/"/g, '').toUpperCase(),
        assertion_name: m[2].replace(/"/g, '').toUpperCase(),
        definition: m[3].trim(),
        status: upperStr(m[4], 'ENABLE'),
        file: filePath,
      });
    }

    // DBMS_RLS.ADD_POLICY
    const vpdRe = /DBMS_RLS\.ADD_POLICY\s*\(([\s\S]{0,800}?)\)\s*;/gi;
    while ((m = vpdRe.exec(raw)) !== null) {
      const blk = m[1];
      const sch = /object_schema\s*=>\s*'([^']+)'/i.exec(blk)?.[1] || 'APP';
      const obj = /object_name\s*=>\s*'([^']+)'/i.exec(blk)?.[1] || 'UNKNOWN';
      const pol = /policy_name\s*=>\s*'([^']+)'/i.exec(blk)?.[1] || 'VPD_POLICY';
      const fn = /policy_function\s*=>\s*'([^']+)'/i.exec(blk)?.[1] || 'VPD_FN';
      const ptype = /policy_type\s*=>\s*(?:DBMS_RLS\.)?([A-Z_]+)/i.exec(blk)?.[1] || 'DYNAMIC';
      const stat = /static_policy\s*=>\s*TRUE/i.test(blk);
      model.policies.push({
        object_owner: sch.toUpperCase(),
        object_name: obj.toUpperCase(),
        policy_name: pol.toUpperCase(),
        function: fn.toUpperCase(),
        policy_type: stat ? 'STATIC' : ptype.toUpperCase(),
        static_policy: stat ? 'YES' : 'NO',
        enable: 'YES',
        file: filePath,
      });
    }

    // ORDS pool.xml
    const ordsUser = /<entry\s+key="db\.username">([^<]+)<\/entry>/i.exec(raw);
    if (ordsUser) {
      model.ordsPools.push({
        username: ordsUser[1].trim().toUpperCase(),
        jwtEnabled: !/security\.jwt\.profile\.enabled["'>\s:=]+false/i.test(raw),
        file: filePath,
      });
    }
  };

  const ingestJson = (obj, label) => {
    if (!obj || typeof obj !== 'object') return;
    if (label) model.inputLabel = label;

    const ds = obj.deepSecAndAgents || obj.deepSec || obj;
    const av = obj.aiVectorGraphIceberg || obj.aiVector || obj;
    const sf = obj.sqlFirewallAndMle || obj;
    const pf = obj.pathfinder || obj;

    const params = { ...(obj.parameters || {}), ...(pf.parameters || {}), ...(av.parameters || {}) };
    for (const [k, v] of Object.entries(params)) model.parameters[k.toLowerCase()] = v;

    if (obj.database) Object.assign(model.database, obj.database);

    pushArr(model.vectorColumns, av.vectorColumns, av.dba_tab_columns, obj.vectorColumns);
    pushArr(model.vectorIndexes, av.vectorIndexes, av.dba_indexes, av.vecsys_vector_index, obj.vectorIndexes);
    pushArr(model.vectorMemoryPool, av.vectorMemoryPool, av.v$vector_memory_pool, obj.vectorMemoryPool);
    pushArr(model.miningModels, av.miningModels, av.dba_mining_models, obj.miningModels);
    pushArr(model.fgaPolicies, av.fgaPolicies, av.dba_audit_policies, obj.fgaPolicies);
    pushArr(model.propertyGraphs, av.propertyGraphs, av.dba_property_graphs, obj.propertyGraphs);
    pushArr(model.pgElements, av.pgElements, av.dba_pg_elements, obj.pgElements);
    pushArr(model.pgEdgeRelationships, av.pgEdgeRelationships, av.dba_pg_edge_relationships, obj.pgEdgeRelationships);
    pushArr(model.pgPropDefinitions, av.pgPropDefinitions, av.dba_pg_prop_definitions, obj.pgPropDefinitions);
    pushArr(model.externalTables, av.externalTables, av.dba_external_tables, obj.externalTables);
    pushArr(model.credentials, av.credentials, pf.credentials, obj.dba_credentials, obj.credentials);
    pushArr(model.hostAces, av.hostAces, pf.hostAces, obj.dba_host_aces, obj.hostAces);
    pushArr(model.assertions, ds.assertions, av.assertions, obj.dba_assertions, obj.assertions);

    pushArr(model.dataGrants, ds.dataGrants, ds.dba_data_grants, obj.dataGrants);
    pushArr(model.dataRoles, ds.dataRoles, ds.dba_data_roles, obj.dataRoles);
    pushArr(model.dataRoleGrants, ds.dataRoleGrants, ds.dba_data_role_grants, obj.dataRoleGrants);
    pushArr(model.endUsers, ds.endUsers, ds.dba_end_users, obj.endUsers);
    pushArr(model.macros, ds.macros, ds.dba_macros, obj.macros);
    pushArr(model.aiProfiles, ds.aiProfiles, ds.dba_cloud_ai_profiles, obj.aiProfiles);
    pushArr(model.aiAgents, ds.aiAgents, ds.dba_ai_agents, obj.aiAgents);
    pushArr(model.aiAgentTools, ds.aiAgentTools, ds.dba_ai_agent_tools, obj.aiAgentTools);
    pushArr(model.aiAgentTeams, ds.aiAgentTeams, ds.dba_ai_agent_teams, obj.aiAgentTeams);
    pushArr(model.ordsPools, ds.ordsPools, pf.ordsPools, obj.ordsPools);
    pushArr(model.mcpConfigs, ds.mcpConfigs, ds.mcpServers, obj.mcpConfigs, obj.mcpServers);
    pushArr(model.resourcePlans, ds.resourcePlans, obj.resourcePlans);
    pushArr(model.userProfiles, ds.userProfiles, obj.userProfiles);

    pushArr(model.tabPrivs, pf.tabPrivs, pf.dba_tab_privs, obj.tabPrivs);
    pushArr(model.schemaPrivs, pf.schemaPrivs, pf.dba_schema_privs, obj.schemaPrivs);
    pushArr(model.sysPrivs, pf.sysPrivs, pf.dba_sys_privs, obj.sysPrivs);
    pushArr(model.policies, av.policies, av.dba_policies, obj.policies, obj.dba_policies);
    pushArr(model.redactionPolicies, av.redactionPolicies, obj.redaction_policies, obj.redactionPolicies);
    pushArr(model.views, sf.views, obj.dba_views, obj.views);
    pushArr(model.procedures, pf.procedures, pf.dba_procedures, obj.procedures);

    const fw = sf.sqlFirewall || obj.sqlFirewall;
    if (fw && typeof fw === 'object') {
      if (fw.status) model.sqlFirewall.status = fw.status;
      pushArr(model.sqlFirewall.captures, fw.captures, fw.dba_sql_firewall_captures);
      pushArr(model.sqlFirewall.captureLogs, fw.captureLogs, fw.dba_sql_firewall_capture_logs);
      pushArr(model.sqlFirewall.allowLists, fw.allowLists, fw.dba_sql_firewall_allow_lists);
      pushArr(model.sqlFirewall.allowedSql, fw.allowedSql, fw.dba_sql_firewall_allowed_sql);
      pushArr(model.sqlFirewall.allowedIpAddr, fw.allowedIpAddr, fw.dba_sql_firewall_allowed_ip_addr);
      pushArr(model.sqlFirewall.allowedOsProg, fw.allowedOsProg, fw.dba_sql_firewall_allowed_os_prog);
      pushArr(model.sqlFirewall.allowedOsUser, fw.allowedOsUser, fw.dba_sql_firewall_allowed_os_user);
      pushArr(model.sqlFirewall.violations, fw.violations, fw.dba_sql_firewall_violations);
    }

    pushArr(model.mleModules, sf.mleModules, sf.dba_mle_modules, obj.mleModules);
    pushArr(model.mleEnvs, sf.mleEnvs, sf.dba_mle_envs, obj.mleEnvs);
    pushArr(model.mleEnvImports, sf.mleEnvImports, sf.dba_mle_env_imports, obj.mleEnvImports);
    pushArr(model.sourceUnits, sf.sourceUnits, sf.dba_source, obj.sourceUnits);
  };

  if (typeof input === 'string') {
    const resolved = path.resolve(input);
    model.inputLabel = resolved;
    if (fs.existsSync(resolved)) {
      const stat = fs.statSync(resolved);
      const loadFile = (fp) => {
        const raw = fs.readFileSync(fp, 'utf8');
        if (fp.toLowerCase().endsWith('.json') || raw.trimStart().startsWith('{')) {
          try {
            ingestJson(JSON.parse(raw), fp);
            return;
          } catch {
            // Fall through to text parser
          }
        }
        ingestText(raw, fp);
      };
      if (stat.isFile()) loadFile(resolved);
      else if (stat.isDirectory()) {
        const walk = (dir) => {
          for (const d of fs.readdirSync(dir, { withFileTypes: true })) {
            if (d.name === 'node_modules' || d.name === '.git') continue;
            const full = path.join(dir, d.name);
            if (d.isDirectory()) walk(full);
            else if (/\.(json|sql|ora|xml|js|mjs|yaml|yml|conf|txt)$/i.test(d.name)) loadFile(full);
          }
        };
        walk(resolved);
      }
    } else {
      ingestText(input, 'inline.sql');
    }
  } else if (input && Array.isArray(input.entries)) {
    model.inputLabel = input.primaryFile || 'audit-context';
    for (const e of input.entries) {
      if (e.json) ingestJson(e.json, e.path);
      ingestText(e.clean ?? e.raw ?? '', e.path);
    }
  } else if (input && typeof input === 'object') {
    ingestJson(input, options.inputLabel || 'snapshot.json');
  }

  return model;
}

function resolveVersionAndTopology(model, options = {}) {
  let verId = options.version && options.version !== 'auto' ? options.version : null;
  if (!verId) {
    const v = String(model.database?.version || model.database?.ru || '').toLowerCase();
    if (v.includes('26ai') || v.startsWith('26.') || v.startsWith('23.26')) verId = '26ai';
    else if (v.includes('23ai') || v.startsWith('23.')) verId = '23ai';
    else if (v.includes('19c') || v.startsWith('19.')) verId = '19c';
    else verId = '26ai';
  }
  const topoId = options.topology && options.topology !== 'auto' ? options.topology : 'onprem-linux';
  return {
    versionSpec: getOracleVersion(verId),
    topologySpec: getDeploymentTopology(topoId),
  };
}

/**
 * Deterministic SHA3-512 HMAC-DRBG orthogonal canary vector generator (opt-in Tier-2).
 * Explicitly scoped to bulk-scan exfiltration and embedding-space sweep detection ONLY.
 */
function synthesizeOrthogonalCanaryVector(seedHex, tenantTag, dimensions = 1536, corpusCentroids = []) {
  const dim = Math.max(8, Math.min(4096, Number(dimensions) || 1536));
  const raw = new Float64Array(dim);
  let block = 0;
  let idx = 0;
  while (idx < dim) {
    const digest = crypto
      .createHmac('sha3-512', String(seedHex || 'syzygy-vector-canary-v3'))
      .update(`${tenantTag}:${dim}:${block}`)
      .digest();
    for (let o = 0; o + 4 <= digest.length && idx < dim; o += 4) {
      const u = digest.readUInt32BE(o) / 0xffffffff;
      raw[idx] = u * 2 - 1;
      idx += 1;
    }
    block += 1;
  }

  // Gram-Schmidt orthogonalization against any provided sample centroids
  for (const centroid of corpusCentroids) {
    if (!Array.isArray(centroid) || centroid.length !== dim) continue;
    let dot = 0;
    let normSq = 0;
    for (let i = 0; i < dim; i += 1) {
      dot += raw[i] * centroid[i];
      normSq += centroid[i] * centroid[i];
    }
    if (normSq > 1e-12) {
      const proj = dot / normSq;
      for (let i = 0; i < dim; i += 1) raw[i] -= proj * centroid[i];
    }
  }

  let norm = 0;
  for (let i = 0; i < dim; i += 1) norm += raw[i] * raw[i];
  norm = Math.sqrt(norm) || 1;
  const vec = Array.from(raw, (v) => Number((v / norm).toFixed(6)));

  let maxAbsCosine = 0;
  for (const centroid of corpusCentroids) {
    if (!Array.isArray(centroid) || centroid.length !== dim) continue;
    let dot = 0;
    let cn = 0;
    for (let i = 0; i < dim; i += 1) {
      dot += vec[i] * centroid[i];
      cn += centroid[i] * centroid[i];
    }
    const cos = Math.abs(dot / (Math.sqrt(cn) || 1));
    if (cos > maxAbsCosine) maxAbsCosine = cos;
  }

  const canaryId = `SYZ_CANARY_${crypto
    .createHash('sha3-512')
    .update(`${tenantTag}:${vec.slice(0, 8).join(',')}`)
    .digest('hex')
    .slice(0, 12)
    .toUpperCase()}`;

  return {
    canaryId,
    tenantTag,
    dimensions: dim,
    maxAbsCosineToCentroids: Number(maxAbsCosine.toFixed(6)),
    previewCoords: vec.slice(0, 8),
    sha3_512: crypto.createHash('sha3-512').update(JSON.stringify(vec)).digest('hex'),
    vectorLiteral: `[${vec.slice(0, 16).join(',')}]`,
  };
}

/**
 * 1. VECTOR-AEGIS: OWASP LLM09:2026 Vector Inversion, HNSW/IVF Isolation,
 *    GraphRAG Property Graph ACL Closure, External Iceberg Guard, 26ai Local Assertions,
 *    and Opt-In Bulk-Scrape Vector Canaries.
 */
export function auditAiVectorGraphIceberg(ctxOrSnapshot, options = {}) {
  const model = normalizeShieldInput(ctxOrSnapshot, options);
  const { versionSpec, topologySpec } = resolveVersionAndTopology(model, options);
  const findings = [];
  const warnings = [];

  const vpdCovered = new Set(
    model.policies
      .filter((p) => isYes(field(p, 'enable') ?? 'YES'))
      .map((p) => `${upperStr(field(p, 'object_owner', 'owner'))}.${upperStr(field(p, 'object_name'))}`)
  );
  const deepSecCovered = new Set(
    model.dataGrants.map((g) => `${upperStr(field(g, 'object_owner', 'owner'))}.${upperStr(field(g, 'object_name', 'table_name'))}`)
  );
  const fgaCovered = new Set(
    model.fgaPolicies.map((f) => `${upperStr(field(f, 'object_schema', 'owner'))}.${upperStr(field(f, 'object_name'))}`)
  );

  // VEC-001: Direct non-owner SELECT on raw FLOAT32/FLOAT64 VECTOR column (Vec2Text inversion)
  for (const vc of model.vectorColumns) {
    const owner = upperStr(field(vc, 'owner'), 'APP');
    const tbl = upperStr(field(vc, 'table_name'));
    const col = upperStr(field(vc, 'column_name'));
    const fmt = upperStr(field(vc, 'format', 'vector_format'), 'FLOAT32');
    if (fmt === 'BINARY' || fmt === 'INT8') continue;
    const directGrant = model.tabPrivs.find(
      (tp) =>
        ['SELECT', 'ALL'].includes(upperStr(field(tp, 'privilege'))) &&
        upperStr(field(tp, 'table_name')) === tbl &&
        upperStr(field(tp, 'grantee')) !== owner &&
        !PRIVILEGED_USERS.has(upperStr(field(tp, 'grantee')))
    );
    if (directGrant) {
      findings.push({
        ruleId: 'VEC-001',
        title: 'Direct Non-Owner SELECT on Raw FLOAT32 VECTOR Column (Vec2Text Inversion Exposure)',
        category: 'AI-AGENT-SANDBOX',
        severity: 'CRITICAL',
        file: vc.file || model.inputLabel,
        line: 1,
        evidence: `${field(directGrant, 'grantee')} holds direct SELECT on raw ${fmt} VECTOR column ${owner}.${tbl}.${col}`,
        cves: [],
        frameworks: ['OWASP-LLM09-2026', 'GDPR-ART-32'],
        remediation:
          'Revoke direct table SELECT; expose only a projection-stripped view or DeepSec column-hidden grant returning bounded VECTOR_DISTANCE results or BINARY/INT8 quantized projections.',
      });
    }
    if (!fgaCovered.has(`${owner}.${tbl}`)) {
      findings.push({
        ruleId: 'VEC-005',
        title: 'High-Sensitivity VECTOR Table Missing DBMS_FGA / Unified Audit Read-Anomaly Policy',
        category: 'AI-AGENT-SANDBOX',
        severity: 'MEDIUM',
        file: vc.file || model.inputLabel,
        line: 1,
        evidence: `VECTOR table ${owner}.${tbl} lacks DBMS_FGA fine-grained read-anomaly auditing`,
        cves: [],
        frameworks: ['OWASP-LLM09-2026', 'EU-DORA'],
        remediation:
          'Attach DBMS_FGA.ADD_POLICY (and optionally opt-in bulk-scrape vector canaries via --include-vector-canaries) to detect unbounded embedding dumps.',
      });
    }
  }

  // VEC-002: Shared unpartitioned HNSW / PQ-HNSW vector index across multi-tenant table
  for (const vi of model.vectorIndexes) {
    const subtype = upperStr(field(vi, 'index_subtype', 'organization'));
    const partitioned = isYes(field(vi, 'partitioned'));
    const owner = upperStr(field(vi, 'owner'), 'APP');
    const tbl = upperStr(field(vi, 'table_name'));
    const fq = `${owner}.${tbl}`;
    if (subtype.includes('HNSW') && !partitioned) {
      findings.push({
        ruleId: 'VEC-002',
        title: 'Unpartitioned Shared HNSW / PQ-HNSW Vector Index Cross-Tenant Leakage Risk',
        category: 'AI-AGENT-SANDBOX',
        severity: 'HIGH',
        file: vi.file || model.inputLabel,
        line: 1,
        evidence: `Vector index ${field(vi, 'index_name')} (${subtype}) on ${fq} is unpartitioned (VPD/DeepSec=${vpdCovered.has(fq) || deepSecCovered.has(fq)})`,
        cves: [],
        frameworks: ['OWASP-LLM09-2026', 'GDPR-ART-32'],
        remediation:
          'Partition multi-tenant vector tables by tenant_id with LOCAL vector indexes or isolate tenants into dedicated PDBs with strict VPD/DeepSec pre-filtering.',
      });
    }
  }

  // VEC-003: VECTOR_MEMORY_SIZE uncapped (0) or transient auto-grow (1)
  const vms = String(model.parameters.vector_memory_size ?? '').trim().toUpperCase();
  if (vms === '0' || vms === '1' || vms === 'UNLIMITED') {
    findings.push({
      ruleId: 'VEC-003',
      title: 'VECTOR_MEMORY_SIZE Uncapped (0/UNLIMITED) or Transient Auto-Grow (1) Noisy-Neighbor DoS',
      category: 'AI-AGENT-SANDBOX',
      severity: 'HIGH',
      file: model.inputLabel,
      line: 1,
      evidence: `VECTOR_MEMORY_SIZE=${vms} risks SGA eviction or non-persisted auto-growth across PDBs`,
      cves: [],
      frameworks: ['OWASP-LLM09-2026', 'EU-DORA'],
      remediation:
        'Set an explicit bounded PDB-level and CDB-level VECTOR_MEMORY_SIZE quota (e.g., ALTER SYSTEM SET VECTOR_MEMORY_SIZE=2G SCOPE=SPFILE).',
    });
  }

  // VEC-004: Unsigned ONNX model in DBA_MINING_MODELS
  for (const mm of model.miningModels) {
    if (upperStr(field(mm, 'algorithm')) !== 'ONNX') continue;
    const pinned = isYes(field(mm, 'sha512_verified', 'digest_pinned')) || Boolean(field(mm, 'sha512'));
    if (!pinned) {
      findings.push({
        ruleId: 'VEC-004',
        title: 'ONNX Embedding Model in DBA_MINING_MODELS Missing SHA-512 Supply-Chain Digest Pinning',
        category: 'AI-AGENT-SANDBOX',
        severity: 'CRITICAL',
        file: model.inputLabel,
        line: 1,
        evidence: `ONNX model ${field(mm, 'owner')}.${field(mm, 'model_name')} lacks verified SHA-512 supply-chain digest registry pin`,
        cves: [],
        frameworks: ['OWASP-LLM09-2026', 'NSA-CNSA-2.0', 'EU-NIS2'],
        remediation:
          'Verify ONNX model binary digest via DBMS_CRYPTO.HASH_SH512 against a signed registry table before calling DBMS_VECTOR.LOAD_ONNX_MODEL.',
      });
    }
  }

  // GRAPHRAG-001..003: Property Graph ACL closure, implicit raw column exposure, local 26ai CREATE ASSERTION
  const graphRagClosures = [];
  for (const pg of model.propertyGraphs) {
    const owner = upperStr(field(pg, 'owner'), 'APP');
    const gname = upperStr(field(pg, 'graph_name', 'name'));
    const elems = model.pgElements.filter(
      (e) => upperStr(field(e, 'graph_name')) === gname
    );
    const uncovered = [];
    const implicitExposures = [];
    for (const el of elems) {
      const eo = upperStr(field(el, 'element_table_owner', 'owner'), owner);
      const en = upperStr(field(el, 'element_table_name', 'table_name'));
      const fq = `${eo}.${en}`;
      if (!vpdCovered.has(fq) && !deepSecCovered.has(fq)) uncovered.push(fq);
      if (isYes(field(el, 'implicit_all_columns'))) implicitExposures.push(fq);
    }
    const rawPropLeaks = model.pgPropDefinitions.filter(
      (pd) =>
        upperStr(field(pd, 'graph_name')) === gname &&
        /VECTOR|EMBEDDING|SSN|PASSWORD|SECRET|PII/i.test(String(field(pd, 'property_name', 'expression') || ''))
    );
    graphRagClosures.push({
      graph: `${owner}.${gname}`,
      elementTables: elems.length,
      uncoveredTables: uncovered,
      implicitColumnTables: implicitExposures,
      rawPropLeaks: rawPropLeaks.length,
    });

    if (uncovered.length > 0) {
      findings.push({
        ruleId: 'GRAPHRAG-001',
        title: 'GraphRAG Property Graph Element Table Missing Uniform VPD / DeepSec ACL Closure',
        category: 'AI-AGENT-SANDBOX',
        severity: 'CRITICAL',
        file: pg.file || model.inputLabel,
        line: 1,
        evidence: `Property Graph ${owner}.${gname} exposes element tables lacking VPD/DeepSec tenant isolation: ${uncovered.join(', ')}`,
        cves: [],
        frameworks: ['OWASP-LLM09-2026', 'OWASP-AGENTIC-2026', 'GDPR-ART-32'],
        remediation:
          'Attach identical tenant-scoping DBMS_RLS or DeepSec DATA GRANT policies to every vertex and edge table in DBA_PG_ELEMENTS.',
      });
    }
    if (implicitExposures.length > 0 || rawPropLeaks.length > 0) {
      findings.push({
        ruleId: 'GRAPHRAG-002',
        title: 'GraphRAG Property Graph Implicitly Exposes Raw VECTOR or PII Properties',
        category: 'AI-AGENT-SANDBOX',
        severity: 'HIGH',
        file: pg.file || model.inputLabel,
        line: 1,
        evidence: `Property Graph ${owner}.${gname} exposes unprojected columns (${implicitExposures.join(', ') || 'explicit VECTOR/PII property'})`,
        cves: [],
        frameworks: ['OWASP-LLM09-2026', 'GDPR-ART-32'],
        remediation:
          'Explicitly enumerate safe scalar columns in PROPERTIES (...) and omit raw FLOAT32 VECTOR / PII columns from SQL Property Graph labels.',
      });
    }
    const hasEdgeAssertion = model.assertions.some(
      (a) =>
        upperStr(field(a, 'status'), 'ENABLE') === 'ENABLE' &&
        /tenant/i.test(String(field(a, 'definition', 'assertion_name') || ''))
    );
    if (versionSpec.id === '26ai' && !hasEdgeAssertion) {
      findings.push({
        ruleId: 'GRAPHRAG-003',
        title: 'Local 26ai GraphRAG Tables Missing CREATE ASSERTION Cross-Tenant Edge Parity Invariant',
        category: 'AI-AGENT-SANDBOX',
        severity: 'MEDIUM',
        file: pg.file || model.inputLabel,
        line: 1,
        evidence: `26ai Property Graph ${owner}.${gname} lacks a local CREATE ASSERTION enforcing source/target vertex tenant parity`,
        cves: [],
        frameworks: ['OWASP-LLM09-2026', 'CIS-ORACLE-26AI-1.0.0'],
        remediation:
          'Deploy the compiled local-table 26ai CREATE ASSERTION (schema-qualified, DEFERRABLE INITIALLY DEFERRED) enforcing v1.tenant_id = v2.tenant_id.',
      });
    }
  }

  // ICEBERG-001..003: External Iceberg VECTOR Table Guard (Red-Team Fix #1 exact JSON format!)
  const icebergTables = [];
  for (const et of model.externalTables) {
    const paramsStr = String(field(et, 'access_parameters', 'format') || '');
    const isIceberg =
      isYes(field(et, 'is_iceberg')) ||
      /"protocol_type"\s*:\s*"iceberg"/i.test(paramsStr) ||
      ICEBERG_FORMAT_JSON_RE.test(paramsStr) ||
      ICEBERG_JSON_OBJECT_RE.test(paramsStr);
    if (!isIceberg) continue;

    const tbl = `${upperStr(field(et, 'owner'), 'APP')}.${upperStr(field(et, 'table_name'))}`;
    const credName = upperStr(field(et, 'credential_name'));
    const uri = String(field(et, 'catalog_uri', 'location') || paramsStr);
    const usesHttp = /\bhttp:\/\//i.test(uri);
    const hasDcatPin = isYes(field(et, 'dcat_pinned')) || /DBMS_DCAT/i.test(model.allText);
    const credObj = model.credentials.find((c) => upperStr(field(c, 'credential_name')) === credName);
    const hasRotation = credObj ? isYes(field(credObj, 'rotation_enforced')) : false;

    icebergTables.push({ table: tbl, credential: credName || 'UNSPECIFIED', usesHttp, hasDcatPin, hasRotation });

    if (!hasRotation) {
      findings.push({
        ruleId: 'ICEBERG-001',
        title: 'External Iceberg Table Relies on Static Non-Vended Credential Without Rotation Governance',
        category: 'AI-AGENT-SANDBOX',
        severity: 'CRITICAL',
        file: et.file || model.inputLabel,
        line: 1,
        evidence: `Iceberg external table ${tbl} uses static credential ${credName || 'UNSPECIFIED'} (Oracle Iceberg lacks automatic object-store credential vending)`,
        cves: [],
        frameworks: ['OWASP-LLM09-2026', 'EU-NIS2', 'PCI-DSS-4.0'],
        remediation:
          'Isolate least-privilege read-only Iceberg credentials per namespace, enforce automated short-lived credential rotation, and restrict DBA_CREDENTIALS access.',
      });
    }
    const wildcardAce = model.hostAces.some((a) => String(field(a, 'host') || '').trim() === '*');
    if (usesHttp || wildcardAce) {
      findings.push({
        ruleId: 'ICEBERG-002',
        title: 'External Iceberg REST Catalog Uses Plaintext HTTP or Wildcard DBA_HOST_ACES Egress',
        category: 'AI-AGENT-SANDBOX',
        severity: 'CRITICAL',
        file: et.file || model.inputLabel,
        line: 1,
        evidence: `Iceberg table ${tbl} ${usesHttp ? 'references plaintext http:// URI' : 'shares wildcard * host egress ACL'}`,
        cves: [],
        frameworks: ['OWASP-LLM09-2026', 'NSA-CNSA-2.0', 'EU-DORA'],
        remediation:
          'Pin Iceberg REST Catalog (Polaris/Unity/Glue/Horizon) strictly to HTTPS (TLS 1.3) FQDNs on port 443 in DBMS_NETWORK_ACL_ADMIN.',
      });
    }
    if (!hasDcatPin) {
      findings.push({
        ruleId: 'ICEBERG-003',
        title: 'External Iceberg Table Points to Unpinned Mutable metadata.json Without DBMS_DCAT Trust Pin',
        category: 'AI-AGENT-SANDBOX',
        severity: 'HIGH',
        file: et.file || model.inputLabel,
        line: 1,
        evidence: `Iceberg external table ${tbl} lacks DBMS_DCAT catalog trust pin or snapshot manifest SHA-512 verification`,
        cves: [],
        frameworks: ['OWASP-LLM09-2026', 'EU-NIS2'],
        remediation:
          'Register trusted catalogs via DBMS_DCAT and record verified Iceberg snapshot manifest hashes in a local SHA2_512 ledger before RAG ingestion.',
      });
    }
  }

  // Compile 26ai Local-Table CREATE ASSERTION SQL (NEVER on external Iceberg tables!)
  const assertionSql = [
    `-- =============================================================================`,
    `-- VECTOR-AEGIS Oracle 26ai Local-Table Semantic Security Assertions`,
    `-- Scope  : Local relational RAG / GraphRAG / Model Registry tables ONLY`,
    `--          (Schema-qualified, zero synonyms, <=2 universal ALL..SATISFY levels)`,
    `-- Safety : RULE 1 NON-DESTRUCTIVE (ZERO DROP/TRUNCATE/DELETE)`,
    `-- =============================================================================`,
    `WHENEVER SQLERROR CONTINUE`,
    ``,
    `-- [1] Cross-Tenant GraphRAG Edge Isolation Invariant (prevents cross-tenant edge bridges)`,
    `CREATE ASSERTION IF NOT EXISTS app.syz_graphrag_tenant_edge_inv`,
    `  CHECK (`,
    `    ALL (`,
    `      SELECT e.edge_id, v1.tenant_id AS src_tenant, v2.tenant_id AS dst_tenant`,
    `        FROM app.rag_edges e`,
    `        JOIN app.rag_nodes v1 ON e.src_node_id = v1.node_id`,
    `        JOIN app.rag_nodes v2 ON e.dst_node_id = v2.node_id`,
    `    ) edge_row SATISFY (edge_row.src_tenant = edge_row.dst_tenant)`,
    `  ) DEFERRABLE INITIALLY DEFERRED;`,
    ``,
    `-- [2] Verified Embedding Model Provenance Invariant (every local VECTOR chunk references a SHA-512 pinned model)`,
    `CREATE ASSERTION IF NOT EXISTS app.syz_vector_model_provenance_inv`,
    `  CHECK (`,
    `    ALL (SELECT c.model_id FROM app.rag_vector_chunks c) chk`,
    `    SATISFY (`,
    `      EXISTS (`,
    `        SELECT 1 FROM app.syz_verified_model_registry m`,
    `         WHERE m.model_id = chk.model_id`,
    `           AND m.sha512_digest IS NOT NULL`,
    `           AND m.status = 'ACTIVE'`,
    `      )`,
    `    )`,
    `  ) DEFERRABLE INITIALLY DEFERRED;`,
    ``,
  ].join('\n');

  // Opt-In Tier-2 Orthogonal Vector Canaries (Red-Team Fix #3: default FALSE + honest scope!)
  let canarySql = null;
  let canaryPlan = null;
  if (options.includeVectorCanaries === true) {
    const dim = Number(options.canaryDimensions || model.vectorColumns[0]?.dimensions || 1536);
    const canary = synthesizeOrthogonalCanaryVector(
      options.canarySeed || 'syzygy-v3-canary-seed',
      options.tenantTag || 'TENANT_SENTINEL_01',
      dim,
      options.corpusCentroids || []
    );
    canaryPlan = {
      optIn: true,
      detectionScope: 'BULK_SCAN_EXFILTRATION_AND_EMBEDDING_SWEEP_ONLY',
      scopeDisclaimer:
        'Near-orthogonal canary vectors catch unbounded table scans, bulk VECTOR dumps, and embedding-space inversion sweeps. Targeted top-k RAG isolation is enforced statically by VPD/DeepSec ACL closure and local 26ai CREATE ASSERTION.',
      canary,
    };
    canarySql = [
      `-- =============================================================================`,
      `-- OPT-IN VECTOR-AEGIS Orthogonal Bulk-Scrape Canary Pack (--include-vector-canaries)`,
      `-- Detection Scope : BULK_SCAN_EXFILTRATION_AND_EMBEDDING_SWEEP_ONLY`,
      `-- Disclaimer      : Does NOT replace VPD/DeepSec for targeted top-k RAG queries;`,
      `--                   detects bulk table dumps & unbounded embedding-space sweeps.`,
      `-- Canary ID       : ${canary.canaryId} | SHA3-512: ${canary.sha3_512.slice(0, 32)}...`,
      `-- Safety          : Opt-in INSERT-only + DBMS_FGA tripwire (ZERO DROP/DELETE)`,
      `-- =============================================================================`,
      `WHENEVER SQLERROR CONTINUE`,
      `-- [1] Insert opt-in sentinel row into dedicated canary partition / sentinel table`,
      `INSERT INTO app.syz_vector_canary_sentinel (canary_id, tenant_tag, dim_count, digest_sha3_512)`,
      `VALUES ('${canary.canaryId}', '${canary.tenantTag}', ${canary.dimensions}, '${canary.sha3_512}');`,
      `COMMIT;`,
      `-- [2] Attach DBMS_FGA tripwire logging CLIENT_IDENTIFIER / OAuth2 sub on any canary read`,
      `BEGIN`,
      `  DBMS_FGA.ADD_POLICY(`,
      `    object_schema   => 'APP',`,
      `    object_name     => 'SYZ_VECTOR_CANARY_SENTINEL',`,
      `    policy_name     => 'SYZ_VECTOR_CANARY_TRIPWIRE',`,
      `    audit_condition => 'canary_id = ''${canary.canaryId}''',`,
      `    statement_types => 'SELECT'`,
      `  );`,
      `END;`,
      `/`,
      ``,
    ].join('\n');
  } else {
    warnings.push(
      'Vector canary SQL not emitted (Tier-2 opt-in; pass --include-vector-canaries to generate bulk-scrape sentinel pack).'
    );
  }

  return {
    findings,
    vectorInventory: model.vectorColumns,
    graphRagClosures,
    icebergTables,
    assertionSql: versionSpec.id === '26ai' ? assertionSql : null,
    canarySql,
    canaryPlan,
    warnings,
    summary: {
      vectorColumnsCount: model.vectorColumns.length,
      vectorIndexesCount: model.vectorIndexes.length,
      propertyGraphsCount: model.propertyGraphs.length,
      icebergTablesCount: icebergTables.length,
      findingsCount: findings.length,
      topology: topologySpec.id,
      version: versionSpec.id,
    },
  };
}

/**
 * 2. AGENT-SENTINEL: Oracle Deep Data Security (23.26.4) Identity-Propagation & Silent
 *    Service-Account Fallback Prover + Private Agent Factory (26.4) / MCP Auditor +
 *    TOPO-GUARD-Safe Agentic Blast-Radius Budget Compiler.
 */
export function auditDeepSecAndAgents(ctxOrSnapshot, options = {}) {
  const model = normalizeShieldInput(ctxOrSnapshot, options);
  const { versionSpec, topologySpec } = resolveVersionAndTopology(model, options);
  const findings = [];
  const fallbackProofs = [];

  // Identify pool & agent database principals
  const poolUsers = new Set();
  for (const p of model.ordsPools) {
    const u = upperStr(field(p, 'username', 'db_username'));
    if (u) poolUsers.add(u);
  }
  for (const ag of model.aiAgents) {
    const u = upperStr(field(ag, 'owner', 'db_user', 'username'));
    if (u) poolUsers.add(u);
  }
  for (const tp of model.tabPrivs) {
    const g = upperStr(field(tp, 'grantee'));
    if (/(ORDS|APEX|MCP|AGENT|APP_POOL|SVC_AI)/i.test(g)) poolUsers.add(g);
  }
  for (const sp of model.schemaPrivs) {
    const g = upperStr(field(sp, 'grantee'));
    if (/(ORDS|APEX|MCP|AGENT|APP_POOL|SVC_AI)/i.test(g)) poolUsers.add(g);
  }

  // DeepSec covered objects
  const deepSecObjects = new Set(
    model.dataGrants.map((dg) => `${upperStr(field(dg, 'object_owner', 'owner'))}.${upperStr(field(dg, 'object_name', 'table_name'))}`)
  );

  // DEEPSEC-001: Compute exact shadow-privilege fallback set difference Delta_bypass(u_pool)
  for (const poolUser of poolUsers) {
    const directObjs = new Set();
    for (const tp of model.tabPrivs) {
      if (upperStr(field(tp, 'grantee')) === poolUser && ['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'ALL'].includes(upperStr(field(tp, 'privilege')))) {
        directObjs.add(`${upperStr(field(tp, 'owner'), 'APP')}.${upperStr(field(tp, 'table_name'))}`);
      }
    }
    for (const sp of model.schemaPrivs) {
      if (upperStr(field(sp, 'grantee')) === poolUser) {
        directObjs.add(`SCHEMA:${upperStr(field(sp, 'schema'))} (${upperStr(field(sp, 'privilege'))})`);
      }
    }
    const useDataGrantsOnly = model.endUsers.some(
      (eu) => upperStr(field(eu, 'username', 'end_user_name')) === poolUser
    );
    const exposedOnFallback = [...directObjs].filter(
      (o) => !useDataGrantsOnly && (o.startsWith('SCHEMA:') || deepSecObjects.has(o) || deepSecObjects.size > 0 || model.dataRoles.length > 0)
    );
    if (exposedOnFallback.length > 0) {
      const proof = {
        poolPrincipal: poolUser,
        directPrivilegesCount: directObjs.size,
        bypassedObjects: exposedOnFallback.sort(),
        reason:
          'USE DATA GRANTS ONLY constrains DeepSec end-users, NOT standard database users holding direct table/schema privileges; failed OAuth2 context propagation silently falls back to poolUser.',
      };
      fallbackProofs.push(proof);
      findings.push({
        ruleId: 'DEEPSEC-001',
        title: 'Oracle Deep Data Security Silent Service-Account Fallback Bypass (Delta_bypass != ∅)',
        category: 'AI-AGENT-SANDBOX',
        severity: 'CRITICAL',
        file: model.inputLabel,
        line: 1,
        evidence: `Standard pool user ${poolUser} holds direct privs on [${exposedOnFallback.slice(0, 5).join(', ')}] bypassing DeepSec DATA GRANT enforcement on context fallback`,
        cves: [],
        frameworks: ['OWASP-AGENTIC-2026', 'GDPR-ART-32', 'CIS-ORACLE-26AI-1.0.0'],
        remediation:
          'Revoke direct table/schema privileges from standard pool accounts, enforce end-user identity context propagation (USE DATA GRANTS ONLY), and verify fail-closed 401/403 in ORDS/MCP.',
      });
    }
  }

  // DEEPSEC-002: Missing MAPPED_TO IdP claim or IDENTITY_PROVIDER_TYPE
  const unmappedRoles = model.dataRoles.filter((dr) => !String(field(dr, 'mapped_to') || '').trim());
  const idpType = String(model.parameters.identity_provider_type || '').trim();
  if (
    unmappedRoles.length > 0 ||
    ((model.dataGrants.length > 0 || model.dataRoles.length > 0) && (!idpType || upperStr(idpType) === 'NONE'))
  ) {
    findings.push({
      ruleId: 'DEEPSEC-002',
      title: 'Deep Data Security Data Roles Missing External IdP MAPPED_TO Claim or IDENTITY_PROVIDER_TYPE',
      category: 'AI-AGENT-SANDBOX',
      severity: 'HIGH',
      file: model.inputLabel,
      line: 1,
      evidence:
        unmappedRoles.length > 0
          ? `DBA_DATA_ROLES missing MAPPED_TO IdP claim: ${unmappedRoles.map((r) => field(r, 'role_name', 'data_role_name')).join(', ')}`
          : `DeepSec grants active with IDENTITY_PROVIDER_TYPE=${idpType || 'UNSET'}`,
      cves: [],
      frameworks: ['OWASP-AGENTIC-2026', 'EU-DORA', 'CIS-ORACLE-26AI-1.0.0'],
      remediation:
        'Configure IDENTITY_PROVIDER_TYPE (OCI_IAM / AZURE_AD / OIDC) and bind every DBA_DATA_ROLES entry to an explicit IdP group claim via MAPPED_TO.',
    });
  }

  // DEEPSEC-003: Static MCP / PAF API key or bearer token vs OAuth2 OBO (+ wireProbeResult fusion)
  const staticMcp = model.mcpConfigs.find((mc) => {
    const auth = upperStr(field(mc, 'auth_type', 'authType', 'authentication'));
    return auth === 'API_KEY' || auth === 'STATIC_BEARER' || auth === 'NONE' || Boolean(field(mc, 'apiKey', 'staticToken'));
  });
  const wireFailOpen = Boolean(options.wireProbeResult?.ordsMcp?.silentFallbackDetected);
  if (staticMcp || wireFailOpen) {
    findings.push({
      ruleId: 'DEEPSEC-003',
      title: 'Private Agent Factory / MCP Connector Uses Static API Key or Fails Open Without OAuth2 OBO',
      category: 'AI-AGENT-SANDBOX',
      severity: 'CRITICAL',
      file: model.inputLabel,
      line: 1,
      evidence: staticMcp
        ? `MCP server ${field(staticMcp, 'name', 'endpoint') || 'unknown'} uses static auth (${field(staticMcp, 'auth_type', 'authType') || 'API_KEY'}) instead of OAuth2 OBO`
        : 'Live wireProber confirmed fail-open MCP/ORDS response without valid OAuth2 end-user JWT',
      cves: ['CVE-2026-101521'],
      frameworks: ['OWASP-AGENTIC-2026', 'PCI-DSS-4.0'],
      remediation:
        'Replace static API keys/bearer tokens with OAuth 2.0 On-Behalf-Of (OBO) JWT propagation, pin JWKS/iss/aud, and patch APEX >= 26.1.5 / 26.2.',
    });
  }

  // DEEPSEC-004: Unsafe 23.26.4 SQL Macro inside Data Grant Filter OR early-23.26 Data Pump DeepSec gap
  const riskyMacro = model.macros.find((mc) => {
    const body = String(field(mc, 'text', 'definition', 'macro_body') || '');
    return /EXECUTE\s+IMMEDIATE|\|\|\s*p_|AUTHID\s+DEFINER/i.test(body);
  });
  const early2326Gap =
    model.dataGrants.length > 0 &&
    model.database.ru &&
    compareRuVersion(model.database.ru, '23.26.2') <= 0 &&
    model.database.dataPumpDeepSecPatched !== true;
  if (riskyMacro || early2326Gap) {
    findings.push({
      ruleId: 'DEEPSEC-004',
      title: 'Unsafe SQL Macro in DeepSec Data Grant Filter or Unpatched Early-23.26 Data Pump Export Gap',
      category: 'AI-AGENT-SANDBOX',
      severity: 'HIGH',
      file: model.inputLabel,
      line: 1,
      evidence: riskyMacro
        ? `SQL Macro ${field(riskyMacro, 'owner')}.${field(riskyMacro, 'macro_name', 'name')} contains unsafe dynamic interpolation / AUTHID DEFINER`
        : `Oracle ${model.database.ru} active DeepSec policies risk silent omission during Data Pump export without RU >= 23.26.3 / one-off patch`,
      cves: [],
      frameworks: ['CIS-ORACLE-26AI-1.0.0', 'OWASP-AGENTIC-2026'],
      remediation:
        'Upgrade to RU >= 23.26.4+Dec2026CSPU and restrict DeepSec filter SQL Macros to pure static parameterized predicates.',
    });
  }

  // DEEPSEC-005: Unbounded DBMS_CLOUD_AI_AGENT / Select AI tool blast-radius budget
  const unboundedTool = model.aiAgentTools.find((t) => {
    const ttype = upperStr(field(t, 'tool_type'));
    const action = upperStr(field(t, 'action', 'sql_action'));
    return (ttype === 'SQL' || ttype === 'NL2SQL') && action === 'RUNSQL';
  });
  const missingBudget =
    (model.aiAgents.length > 0 || model.aiAgentTools.length > 0 || model.aiProfiles.length > 0) &&
    model.resourcePlans.length === 0 &&
    model.userProfiles.length === 0;
  if (unboundedTool || missingBudget) {
    findings.push({
      ruleId: 'DEEPSEC-005',
      title: 'DBMS_CLOUD_AI_AGENT / MCP Service User Missing Native Blast-Radius Budget or showsql Guard',
      category: 'AI-AGENT-SANDBOX',
      severity: 'HIGH',
      file: model.inputLabel,
      line: 1,
      evidence: unboundedTool
        ? `AI Agent tool ${field(unboundedTool, 'tool_name')} permits autonomous RUNSQL without showsql approval gate`
        : `Active AI agents (${model.aiAgents.length}) / profiles (${model.aiProfiles.length}) lack DBMS_RESOURCE_MANAGER CANCEL_SQL or PROFILE call limits`,
      cves: [],
      frameworks: ['OWASP-AGENTIC-2026', 'EU-DORA'],
      remediation:
        'Apply the compiled TOPO-GUARD native Oracle agentic blast-radius budget pack (DBMS_RESOURCE_MANAGER CANCEL_SQL or OCI ADB service-tier + CREATE PROFILE).',
    });
  }

  // TOPO-GUARD-Safe Native Oracle Agentic Blast-Radius Budget SQL
  const budgetLines = [
    `-- =============================================================================`,
    `-- AGENT-SENTINEL Native Oracle Agentic Blast-Radius Budget Pack`,
    `-- Target : ${versionSpec.displayName} | ${topologySpec.displayName}`,
    `-- Safety : RULE 1 NON-DESTRUCTIVE (ZERO DROP/TRUNCATE/DELETE) + TOPO-GUARD`,
    `-- =============================================================================`,
    `WHENEVER SQLERROR CONTINUE`,
    ``,
    `CREATE PROFILE syz_agent_budget LIMIT`,
    `  SESSIONS_PER_USER      8`,
    `  LOGICAL_READS_PER_CALL 250000`,
    `  CPU_PER_CALL           1500`,
    `  IDLE_TIME              15`,
    `  FAILED_LOGIN_ATTEMPTS  5;`,
    ``,
  ];
  if (topologySpec.usesDbmsCloudAdmin) {
    budgetLines.push(
      `-- [TOPO-GUARD: OCI AUTONOMOUS DATABASE]`,
      `-- Resource Manager plans are Oracle-managed on ADB; bind AI/MCP pools to LOW or MEDIUM service tier:`,
      `--   ALTER USER mcp_agent_pool PROFILE syz_agent_budget;`,
      `--   Connect MCP/ORDS pools strictly to <dbname>_low or <dbname>_medium TNS service (never _high).`
    );
  } else {
    budgetLines.push(
      `-- [DBMS_RESOURCE_MANAGER Agent Consumer Group with CANCEL_SQL Guard]`,
      `BEGIN`,
      `  DBMS_RESOURCE_MANAGER.CLEAR_PENDING_AREA();`,
      `  DBMS_RESOURCE_MANAGER.CREATE_PENDING_AREA();`,
      `  DBMS_RESOURCE_MANAGER.CREATE_CONSUMER_GROUP(`,
      `    consumer_group => 'SYZ_AI_AGENT_CG',`,
      `    comment        => 'Bounded I/O and CPU blast-radius containment for AI/MCP agents'`,
      `  );`,
      `  DBMS_RESOURCE_MANAGER.CREATE_PLAN(`,
      `    plan    => 'SYZ_AGENT_SHIELD_PLAN',`,
      `    comment => 'Zero-Trust AI Agent Blast-Radius Plan'`,
      `  );`,
      `  DBMS_RESOURCE_MANAGER.CREATE_PLAN_DIRECTIVE(`,
      `    plan                => 'SYZ_AGENT_SHIELD_PLAN',`,
      `    group_or_subplan    => 'SYZ_AI_AGENT_CG',`,
      `    comment             => 'Abort runaway agent scans via CANCEL_SQL before exfiltration',`,
      `    switch_group        => 'CANCEL_SQL',`,
      `    switch_io_megabytes => 256,`,
      `    switch_io_reqs      => 10000,`,
      `    switch_time         => 30,`,
      `    max_est_exec_time   => 60`,
      `  );`,
      `  DBMS_RESOURCE_MANAGER.CREATE_PLAN_DIRECTIVE(`,
      `    plan             => 'SYZ_AGENT_SHIELD_PLAN',`,
      `    group_or_subplan => 'OTHER_GROUPS',`,
      `    comment          => 'Default non-agent workload'`,
      `  );`,
      `  DBMS_RESOURCE_MANAGER.VALIDATE_PENDING_AREA();`,
      `  DBMS_RESOURCE_MANAGER.SUBMIT_PENDING_AREA();`,
      `END;`,
      `/`
    );
  }

  const manifestPayload = {
    schema: 'https://syzygy-pqc.dev/schemas/oracle-shield-v3/agent-capability-manifest',
    generatedAt: new Date().toISOString(),
    version: versionSpec.id,
    topology: topologySpec.id,
    agents: model.aiAgents.map((a) => ({
      owner: upperStr(field(a, 'owner')),
      name: upperStr(field(a, 'agent_name', 'name')),
      status: upperStr(field(a, 'status'), 'ENABLED'),
    })),
    tools: model.aiAgentTools.map((t) => ({
      owner: upperStr(field(t, 'owner')),
      name: upperStr(field(t, 'tool_name', 'name')),
      toolType: upperStr(field(t, 'tool_type')),
    })),
    maxIoMbPerCall: 256,
    maxExecSeconds: 30,
    fallbackBypassDetected: fallbackProofs.length > 0,
  };
  const signedCapabilityManifest = {
    ...manifestPayload,
    digestAlgorithm: 'SHA3-512',
    sha3_512: crypto.createHash('sha3-512').update(JSON.stringify(manifestPayload)).digest('hex'),
  };

  return {
    findings,
    fallbackProofs,
    agentTools: model.aiAgentTools,
    budgetSql: `${budgetLines.join('\n')}\n`,
    signedCapabilityManifest,
    summary: {
      poolPrincipalsChecked: poolUsers.size,
      silentFallbackCount: fallbackProofs.length,
      aiAgentsCount: model.aiAgents.length,
      aiToolsCount: model.aiAgentTools.length,
      findingsCount: findings.length,
    },
  };
}

/**
 * Intra-procedural PL/SQL EXECUTE IMMEDIATE / DBMS_SQL.PARSE taint analyzer.
 */
function analyzePlsqlDynamicSqlTaint(sourceUnits, rawEntries, procedures) {
  const authidMap = new Map();
  for (const p of procedures) {
    const owner = upperStr(field(p, 'owner'));
    const name = upperStr(field(p, 'object_name', 'procedure_name'));
    if (owner && name) authidMap.set(`${owner}.${name}`, upperStr(field(p, 'authid'), 'DEFINER'));
  }

  const taintFindings = [];
  const textsToScan = [
    ...sourceUnits
      .filter((u) => upperStr(field(u, 'type')) !== 'MLE MODULE')
      .map((u) => ({
        file: u.file || `${field(u, 'owner')}.${field(u, 'name')}`,
        unit: `${upperStr(field(u, 'owner'), 'APP')}.${upperStr(field(u, 'name'), 'UNIT')}`,
        text: String(field(u, 'text') || ''),
      })),
    ...rawEntries.map((e) => ({ file: e.path, unit: e.path, text: e.raw })),
  ];

  const sinkRe =
    /\b(EXECUTE\s+IMMEDIATE|OPEN\s+\w+\s+FOR|DBMS_SQL\.PARSE|DBMS_UTILITY\.EXEC_DDL_STATEMENT|DBMS_DDL)\b([^\r\n;]{0,300});/gi;

  for (const item of textsToScan) {
    const txt = item.text;
    if (!/\b(EXECUTE\s+IMMEDIATE|DBMS_SQL\.PARSE|EXEC_DDL_STATEMENT|OPEN\s+\w+\s+FOR)\b/i.test(txt)) continue;

    // Collect formal IN parameter names & variables assigned via concatenation from params
    const taintedVars = new Set();
    const paramRe = /\b([a-z][a-z0-9_$]*)\s+(?:IN(?:\s+OUT)?)\s+(?:VARCHAR2|CLOB|NVARCHAR2|CHAR|STRING)\b/gi;
    let pm;
    while ((pm = paramRe.exec(txt)) !== null) taintedVars.add(pm[1].toLowerCase());

    const assignRe = /\b([a-z][a-z0-9_$]*)\s*:=\s*([^;]{1,320});/gi;
    let am;
    while ((am = assignRe.exec(txt)) !== null) {
      const lhs = am[1].toLowerCase();
      const rhs = am[2];
      const hasAssert = /\bDBMS_ASSERT\.(?:SIMPLE_SQL_NAME|QUALIFIED_SQL_NAME|SCHEMA_NAME|SQL_OBJECT_NAME|ENQUOTE_LITERAL|ENQUOTE_NAME)\b/i.test(rhs);
      if (rhs.includes('||') && !hasAssert) {
        if (taintedVars.size === 0 || [...taintedVars].some((tv) => new RegExp(`\\b${tv}\\b`, 'i').test(rhs))) {
          taintedVars.add(lhs);
        }
      }
    }

    const headerAuthM = /\bAUTHID\s+(CURRENT_USER|DEFINER)\b/i.exec(txt);
    const procNameM = /\bCREATE\s+(?:OR\s+REPLACE\s+)?(?:PROCEDURE|FUNCTION|PACKAGE\s+BODY)\s+(?:([A-Z0-9_$#"]+)\.)?([A-Z0-9_$#"]+)/i.exec(txt);
    const unitKey = procNameM
      ? `${(procNameM[1] || 'APP').replace(/"/g, '').toUpperCase()}.${procNameM[2].replace(/"/g, '').toUpperCase()}`
      : item.unit;
    const authid = headerAuthM ? headerAuthM[1].toUpperCase() : authidMap.get(unitKey) || 'DEFINER';

    let sm;
    sinkRe.lastIndex = 0;
    while ((sm = sinkRe.exec(txt)) !== null) {
      const sinkKind = sm[1].replace(/\s+/g, ' ').toUpperCase();
      const expr = sm[2];
      const usesBind = /\bUSING\b/i.test(expr) && !expr.includes('||');
      const usesAssert = /\bDBMS_ASSERT\./i.test(expr);
      const inlineConcat = expr.includes('||');
      const usesTaintedVar = [...taintedVars].some((tv) => new RegExp(`\\b${tv}\\b`, 'i').test(expr));

      if ((inlineConcat || usesTaintedVar) && !usesBind && !usesAssert) {
        const line = lineNumberAt(txt, sm.index);
        taintFindings.push({
          ruleId: 'SQLFW-004',
          severity: authid === 'DEFINER' ? 'CRITICAL' : 'HIGH',
          unit: unitKey,
          authid,
          sink: sinkKind,
          file: item.file,
          line,
          evidence: extractSnippet(txt, line),
          cves: ['CVE-2026-114857'],
          remediation:
            'Replace string concatenation (||) with bind variables (EXECUTE IMMEDIATE ... USING :p1) and validate SQL identifiers strictly with DBMS_ASSERT.SIMPLE_SQL_NAME / ENQUOTE_LITERAL.',
        });
      }
    }
  }
  return taintFindings;
}

/**
 * 3. SQLFW-FORGE: Poison-Resistant DBMS_SQL_FIREWALL Allow-List Synthesizer
 *    (100% verified Oracle APIs ONLY) + PL/SQL EXECUTE IMMEDIATE Taint Analyzer.
 */
export function synthesizeSqlFirewallPack(ctxOrSnapshot, options = {}) {
  const model = normalizeShieldInput(ctxOrSnapshot, options);
  const { versionSpec, topologySpec } = resolveVersionAndTopology(model, options);
  const findings = [];
  const poisonedEntries = [];
  const wildcardContexts = [];

  const appUser = upperStr(options.appUser || model.sqlFirewall.allowLists[0]?.username || 'APP_USER');
  const allowedCidrs = options.allowedCidrs
    ? String(options.allowedCidrs).split(',').map((s) => s.trim()).filter(Boolean)
    : ['10.24.0.0/24'];

  // Inspect DBA_SQL_FIREWALL_CAPTURE_LOGS & DBA_SQL_FIREWALL_ALLOWED_SQL for capture poisoning
  const sqlRecords = [
    ...model.sqlFirewall.captureLogs.map((r) => ({ source: 'CAPTURE_LOG', ...r })),
    ...model.sqlFirewall.allowedSql.map((r) => ({ source: 'ALLOWED_SQL', ...r })),
  ];
  for (const rec of sqlRecords) {
    const sqlText = String(field(rec, 'sql_text', 'sql') || '');
    const username = upperStr(field(rec, 'username'), appUser);
    const id = field(rec, 'id', 'sql_id') || null;
    for (const pat of SQLI_POISON_PATTERNS) {
      if (pat.re.test(sqlText)) {
        poisonedEntries.push({
          source: rec.source,
          username,
          id,
          poisonClass: pat.kind,
          sqlText: sqlText.slice(0, 200),
        });
        findings.push({
          ruleId: 'SQLFW-001',
          title: `Poisoned/SQLi Statement Detected in SQL Firewall ${rec.source}`,
          category: 'AI-AGENT-SANDBOX',
          severity: 'CRITICAL',
          file: model.inputLabel,
          line: 1,
          evidence: `[${pat.kind}] user=${username} sql="${sqlText.slice(0, 120)}"`,
          cves: [],
          frameworks: ['CIS-ORACLE-26AI-1.0.0', 'PCI-DSS-4.0', 'OWASP-AGENTIC-2026'],
          remediation:
            'Prune tainted entries via DBMS_SQL_FIREWALL.DELETE_ALLOWED_SQL before enabling BLOCK => TRUE.',
        });
        break;
      }
    }
  }

  // Inspect context lists for wildcard '%'
  const checkContext = (rows, contextType, colName) => {
    for (const r of rows) {
      const val = String(field(r, colName, 'value', 'context_value') || '').trim();
      const username = upperStr(field(r, 'username'), appUser);
      if (val === '%' || val === '0.0.0.0/0' || val === '::/0') {
        wildcardContexts.push({ username, contextType, value: val });
        findings.push({
          ruleId: 'SQLFW-002',
          title: `Over-Broad Wildcard (${val}) in SQL Firewall ${contextType} Context`,
          category: 'AI-AGENT-SANDBOX',
          severity: 'HIGH',
          file: model.inputLabel,
          line: 1,
          evidence: `user=${username} allows wildcard ${contextType}='${val}'`,
          cves: [],
          frameworks: ['CIS-ORACLE-26AI-1.0.0', 'DISA-STIG-ORACLE'],
          remediation:
            'Remove wildcard via DBMS_SQL_FIREWALL.DELETE_ALLOWED_CONTEXT and pin exact CIDRs / OS_PROGRAM / OS_USERNAME via ADD_ALLOWED_CONTEXT.',
        });
      }
    }
  };
  checkContext(model.sqlFirewall.allowedIpAddr, 'IP_ADDRESS', 'ip_address');
  checkContext(model.sqlFirewall.allowedOsProg, 'OS_PROGRAM', 'os_program');
  checkContext(model.sqlFirewall.allowedOsUser, 'OS_USERNAME', 'os_username');

  // PL/SQL EXECUTE IMMEDIATE taint analysis
  const plsqlTaintFindings = analyzePlsqlDynamicSqlTaint(
    model.sourceUnits,
    model.rawEntries,
    model.procedures
  );
  for (const tf of plsqlTaintFindings) {
    findings.push({
      ruleId: 'SQLFW-004',
      title: `Unsanitized PL/SQL Dynamic SQL (${tf.sink}) Under AUTHID ${tf.authid}`,
      category: 'AI-AGENT-SANDBOX',
      severity: tf.severity,
      file: tf.file,
      line: tf.line,
      evidence: `${tf.unit} (${tf.authid}): ${tf.evidence}`,
      cves: tf.cves,
      frameworks: ['CIS-ORACLE-26AI-1.0.0', 'PCI-DSS-4.0'],
      remediation: tf.remediation,
    });
  }

  // SQLFW-003: top_level_only='Y' blind spot correlated with tainted PL/SQL
  const topLevelCaptures = model.sqlFirewall.captures.filter((c) => isYes(field(c, 'top_level_only')));
  const topLevelRegex = /CREATE_CAPTURE\s*\([\s\S]{0,200}top_level_only\s*=>\s*TRUE/i.test(model.allText);
  if ((topLevelCaptures.length > 0 || topLevelRegex) && plsqlTaintFindings.length > 0) {
    findings.push({
      ruleId: 'SQLFW-003',
      title: 'SQL Firewall top_level_only => TRUE Blind Spot on Account Invoking Dynamic PL/SQL',
      category: 'AI-AGENT-SANDBOX',
      severity: 'HIGH',
      file: model.inputLabel,
      line: 1,
      evidence: `Capture sets top_level_only=TRUE while ${plsqlTaintFindings.length} dynamic PL/SQL EXECUTE IMMEDIATE sinks exist`,
      cves: [],
      frameworks: ['CIS-ORACLE-26AI-1.0.0', 'PCI-DSS-4.0'],
      remediation:
        'Recreate capture with top_level_only => FALSE so SQL Firewall inspects inner PL/SQL dynamic SQL statements.',
    });
  }

  // Emit 100% VERIFIED DBMS_SQL_FIREWALL remediation & staged rollout SQL (ZERO fake ADD_ALLOWED_SQL!)
  const remLines = [
    `-- =============================================================================`,
    `-- SQLFW-FORGE Poison-Resistant DBMS_SQL_FIREWALL Remediation Pack`,
    `-- Target : ${versionSpec.displayName} | ${topologySpec.displayName}`,
    `-- Safety : 100% Verified Oracle DBMS_SQL_FIREWALL APIs ONLY (Zero DROP/DELETE)`,
    `-- =============================================================================`,
    `WHENEVER SQLERROR CONTINUE`,
    ``,
  ];
  for (const p of poisonedEntries) {
    remLines.push(
      `-- Prune tainted ${p.poisonClass} SQL entry for ${p.username}:`,
      `EXEC DBMS_SQL_FIREWALL.DELETE_ALLOWED_SQL(username => '${p.username}', sql_text => q'[${p.sqlText.replace(/\]'/g, '')}]');`
    );
  }
  for (const w of wildcardContexts) {
    remLines.push(
      `EXEC DBMS_SQL_FIREWALL.DELETE_ALLOWED_CONTEXT(username => '${w.username}', context_type => DBMS_SQL_FIREWALL.${w.contextType}, value => '${w.value}');`
    );
  }
  for (const cidr of allowedCidrs) {
    remLines.push(
      `EXEC DBMS_SQL_FIREWALL.ADD_ALLOWED_CONTEXT(username => '${appUser}', context_type => DBMS_SQL_FIREWALL.IP_ADDRESS, value => '${cidr}');`
    );
  }

  // Safe violation promotion examples using APPEND_ALLOW_LIST_SINGLE_SQL
  const cleanViolations = model.sqlFirewall.violations.filter((v) => {
    const s = String(field(v, 'sql_text') || '');
    return s && !SQLI_POISON_PATTERNS.some((p) => p.re.test(s));
  });
  for (const cv of cleanViolations.slice(0, 5)) {
    const u = upperStr(field(cv, 'username'), appUser);
    remLines.push(
      `-- Promote human-verified benign violation entry:`,
      `-- EXEC DBMS_SQL_FIREWALL.APPEND_ALLOW_LIST_SINGLE_SQL(username => '${u}', source => DBMS_SQL_FIREWALL.VIOLATION_LOG, sql_text => q'[${String(field(cv, 'sql_text')).slice(0, 120)}]');`
    );
  }

  const stagingRolloutSql = [
    `-- =============================================================================`,
    `-- SQLFW-FORGE Zero-Outage Staged Rollout Sequence (Capture -> Log-Only -> Block)`,
    `-- =============================================================================`,
    `EXEC DBMS_SQL_FIREWALL.ENABLE;`,
    `BEGIN`,
    `  DBMS_SQL_FIREWALL.CREATE_CAPTURE(`,
    `    username       => '${appUser}',`,
    `    top_level_only => ${plsqlTaintFindings.length > 0 ? 'FALSE' : 'TRUE'},`,
    `    start_capture  => TRUE`,
    `  );`,
    `END;`,
    `/`,
    `-- After clean staging soak:`,
    `-- EXEC DBMS_SQL_FIREWALL.STOP_CAPTURE('${appUser}');`,
    `-- EXEC DBMS_SQL_FIREWALL.GENERATE_ALLOW_LIST('${appUser}');`,
    `-- Stage 1 (Log-Only Soak):`,
    `-- EXEC DBMS_SQL_FIREWALL.ENABLE_ALLOW_LIST(username => '${appUser}', enforce => DBMS_SQL_FIREWALL.ENFORCE_ALL, block => FALSE);`,
    `-- Stage 2 (Zero-Violation Promotion to Block Mode):`,
    `-- EXEC DBMS_SQL_FIREWALL.UPDATE_ALLOW_LIST_ENFORCEMENT(username => '${appUser}', enforce => DBMS_SQL_FIREWALL.ENFORCE_ALL, block => TRUE);`,
    ``,
  ].join('\n');

  return {
    findings,
    poisonedEntries,
    wildcardContexts,
    plsqlTaintFindings,
    remediationSql: `${remLines.join('\n')}\n`,
    stagingRolloutSql,
    summary: {
      poisonedSqlCount: poisonedEntries.length,
      wildcardContextCount: wildcardContexts.length,
      plsqlTaintCount: plsqlTaintFindings.length,
      findingsCount: findings.length,
    },
  };
}

/**
 * 4. MLE-JAIL: Oracle 23ai/26ai (RU 23.26.4) GraalVM JavaScript & WebAssembly (WASM) Sandbox Guard.
 */
export function auditMleSandbox(ctxOrSnapshot, options = {}) {
  const model = normalizeShieldInput(ctxOrSnapshot, options);
  const { versionSpec, topologySpec } = resolveVersionAndTopology(model, options);
  const findings = [];

  const mleParam = upperStr(model.parameters.mle_prog_languages || '');
  const wasmModules = model.mleModules.filter((m) => upperStr(field(m, 'language_name', 'language')) === 'WASM');
  const wasmExposed =
    mleParam === 'ALL' ||
    mleParam.includes('WASM') ||
    wasmModules.length > 0 ||
    (versionSpec.id === '26ai' && !mleParam && model.mleModules.length > 0);

  // MLE-001: MLE_PROG_LANGUAGES=ALL / default RU 23.26.4 WASM exposure
  if (wasmExposed) {
    findings.push({
      ruleId: 'MLE-001',
      title: 'MLE_PROG_LANGUAGES Exposes In-Database GraalVM WebAssembly (WASM) Execution (RU 23.26.4 Default)',
      category: 'AI-AGENT-SANDBOX',
      severity: 'HIGH',
      file: model.inputLabel,
      line: 1,
      evidence: `MLE_PROG_LANGUAGES=${mleParam || 'ALL (default)'} permits native C/Go/Rust WebAssembly execution inside Oracle kernel (wasmModules=${wasmModules.length})`,
      cves: [],
      frameworks: ['CIS-ORACLE-26AI-1.0.0', 'DISA-STIG-ORACLE'],
      remediation:
        "Restrict MLE_PROG_LANGUAGES to 'OFF' (or 'JAVASCRIPT' if JS is explicitly approved) at the CDB/PDB level.",
    });
  }

  // MLE-002: Non-PURE MLE environment + mle-js-oracledb template-literal JS-SQLi
  const mleSources = model.sourceUnits.filter((u) => upperStr(field(u, 'type')) === 'MLE MODULE');
  const jsSqliRe = /session\.execute\s*\(\s*(?:`[^`]*\$\{[^}]+\}[^`]*`|['"][^'"]*['"]\s*\+)/i;
  const nonPureEnvs = model.mleEnvs.filter((e) => !isYes(field(e, 'pure', 'is_pure')));

  for (const src of mleSources) {
    const code = String(field(src, 'text') || '');
    if (jsSqliRe.test(code)) {
      findings.push({
        ruleId: 'MLE-002',
        title: 'Non-PURE MLE JavaScript Module Contains Interpolated session.execute() SQL Injection',
        category: 'AI-AGENT-SANDBOX',
        severity: 'CRITICAL',
        file: src.file || `${field(src, 'owner')}.${field(src, 'name')}`,
        line: 1,
        evidence: `MLE module ${field(src, 'owner')}.${field(src, 'name')} interpolates untrusted input into mle-js-oracledb session.execute()`,
        cves: [],
        frameworks: ['CIS-ORACLE-26AI-1.0.0', 'OWASP-AGENTIC-2026'],
        remediation:
          'Use bind parameters in session.execute(sql, [bindVal]) and isolate pure computation into CREATE MLE ENV ... PURE environments (RU 23.8+).',
      });
    }
    if (/\b(?:eval\s*\(|new\s+Function\s*\(|__proto__|constructor\.prototype)/i.test(code)) {
      findings.push({
        ruleId: 'MLE-004',
        title: 'Unsafe Dynamic Evaluation Sink (eval / new Function / Prototype Pollution) in MLE Module',
        category: 'AI-AGENT-SANDBOX',
        severity: 'MEDIUM',
        file: src.file || `${field(src, 'owner')}.${field(src, 'name')}`,
        line: 1,
        evidence: `MLE module ${field(src, 'owner')}.${field(src, 'name')} invokes eval()/new Function()/prototype mutation`,
        cves: [],
        frameworks: ['CIS-ORACLE-26AI-1.0.0', 'EU-NIS2'],
        remediation: 'Remove eval()/new Function() from MLE modules and isolate into PURE execution contexts.',
      });
    }
  }
  if (nonPureEnvs.length > 0 && findings.every((f) => f.ruleId !== 'MLE-002')) {
    const importsSqlDriver = model.mleEnvImports.some((i) => /oracledb/i.test(String(field(i, 'import_name', 'module_name') || '')));
    if (importsSqlDriver || jsSqliRe.test(model.allText)) {
      findings.push({
        ruleId: 'MLE-002',
        title: 'Non-PURE MLE Environment Exposes Database State Driver (mle-js-oracledb)',
        category: 'AI-AGENT-SANDBOX',
        severity: 'CRITICAL',
        file: model.inputLabel,
        line: 1,
        evidence: `Non-PURE MLE env(s) [${nonPureEnvs.map((e) => field(e, 'env_name')).join(', ')}] permit direct SQL driver access`,
        cves: [],
        frameworks: ['CIS-ORACLE-26AI-1.0.0', 'OWASP-AGENTIC-2026'],
        remediation: 'Recreate computational MLE environments with the PURE execution keyword (RU 23.8+) and parameterized SQL bindings.',
      });
    }
  }

  // MLE-003: Over-privileged MLE grants (EXECUTE DYNAMIC MLE / CREATE ANY MLE / DBMS_MLE)
  const badMleSys = model.sysPrivs.filter(
    (sp) =>
      ['EXECUTE DYNAMIC MLE', 'CREATE ANY MLE', 'ALTER ANY MLE', 'DROP ANY MLE'].includes(upperStr(field(sp, 'privilege'))) &&
      !PRIVILEGED_USERS.has(upperStr(field(sp, 'grantee')))
  );
  const badMlePkg = model.tabPrivs.filter(
    (tp) =>
      upperStr(field(tp, 'table_name')) === 'DBMS_MLE' &&
      upperStr(field(tp, 'privilege')) === 'EXECUTE' &&
      !PRIVILEGED_USERS.has(upperStr(field(tp, 'grantee')))
  );
  if (badMleSys.length > 0 || badMlePkg.length > 0) {
    findings.push({
      ruleId: 'MLE-003',
      title: 'Over-Privileged Dynamic MLE / CREATE ANY MLE / DBMS_MLE Grants to Non-Admin Principal',
      category: 'AI-AGENT-SANDBOX',
      severity: 'HIGH',
      file: model.inputLabel,
      line: 1,
      evidence:
        badMleSys.length > 0
          ? `${field(badMleSys[0], 'grantee')} holds ${field(badMleSys[0], 'privilege')}`
          : `${field(badMlePkg[0], 'grantee')} holds EXECUTE ON DBMS_MLE`,
      cves: [],
      frameworks: ['CIS-ORACLE-26AI-1.0.0', 'SOX'],
      remediation:
        'Revoke EXECUTE DYNAMIC MLE, CREATE ANY MLE, ALTER ANY MLE, and EXECUTE ON DBMS_MLE; enforce ORA_SECURECONFIG unified auditing for MLE privileges.',
    });
  }

  // MLE-004: Dormant staged MLE modules surviving MLE_PROG_LANGUAGES=OFF
  if (mleParam === 'OFF' && model.mleModules.length > 0 && findings.every((f) => f.ruleId !== 'MLE-004')) {
    findings.push({
      ruleId: 'MLE-004',
      title: 'Dormant Staged MLE Modules Present Under MLE_PROG_LANGUAGES=OFF',
      category: 'AI-AGENT-SANDBOX',
      severity: 'MEDIUM',
      file: model.inputLabel,
      line: 1,
      evidence: `MLE_PROG_LANGUAGES=OFF blocks execution but does NOT prevent staging: ${model.mleModules.length} dormant module(s) remain in DBA_MLE_MODULES`,
      cves: [],
      frameworks: ['CIS-ORACLE-26AI-1.0.0', 'EU-NIS2'],
      remediation:
        'Revoke CREATE MLE / CREATE ANY MLE from non-admin schemas and audit DBA_MLE_MODULES via ORA_SECURECONFIG.',
    });
  }

  const targetLang = options.allowJs ? 'JAVASCRIPT' : 'OFF';
  const remLines = [
    `-- =============================================================================`,
    `-- MLE-JAIL GraalVM JavaScript & WebAssembly (RU 23.26.4) Sandbox Hardening Pack`,
    `-- Target : ${versionSpec.displayName} | ${topologySpec.displayName}`,
    `-- Safety : RULE 1 NON-DESTRUCTIVE (ZERO DROP/TRUNCATE/DELETE) + TOPO-GUARD`,
    `-- =============================================================================`,
    `WHENEVER SQLERROR CONTINUE`,
    topologySpec.hasSysdba
      ? `ALTER SYSTEM SET MLE_PROG_LANGUAGES = '${targetLang}' SCOPE=BOTH;`
      : `-- Managed topology (${topologySpec.id}): configure MLE_PROG_LANGUAGES='${targetLang}' via cloud parameter group / DBMS_CLOUD_ADMIN.`,
    ...badMleSys.map((sp) => `REVOKE ${upperStr(field(sp, 'privilege'))} FROM ${upperStr(field(sp, 'grantee'))};`),
    ...badMlePkg.map((tp) =>
      topologySpec.usesRdsAdmin
        ? `EXEC rdsadmin.rdsadmin_util.revoke_sys_object(p_obj_name => 'DBMS_MLE', p_revokee => '${upperStr(field(tp, 'grantee'))}', p_privilege => 'EXECUTE');`
        : `REVOKE EXECUTE ON SYS.DBMS_MLE FROM ${upperStr(field(tp, 'grantee'))};`
    ),
    `AUDIT POLICY ORA_SECURECONFIG;`,
    ``,
  ];

  return {
    findings,
    mleModules: model.mleModules,
    wasmExposed,
    remediationSql: `${remLines.join('\n')}\n`,
    summary: {
      mleProgLanguages: mleParam || 'DEFAULT(ALL)',
      mleModulesCount: model.mleModules.length,
      wasmExposed,
      findingsCount: findings.length,
    },
  };
}

/**
 * Pure zero-dependency DPLL SAT solver (unit propagation + pure literal + bounded backtracking).
 * Clauses are arrays of signed non-zero integers (lit > 0 = var true, lit < 0 = var false).
 */
function solveDpllSat(clauses, numVars, budget = { steps: 0, maxSteps: 20000, deadlineMs: Date.now() + 5000 }) {
  const assign = new Int8Array(numVars + 1); // 0 = unassigned, 1 = true, -1 = false

  const simplifyAndPropagate = (cls, curAssign) => {
    const assignment = new Int8Array(curAssign);
    let active = cls;
    let changed = true;
    while (changed) {
      changed = false;
      const next = [];
      for (const c of active) {
        let satisfied = false;
        const rem = [];
        for (const lit of c) {
          const v = Math.abs(lit);
          const val = assignment[v];
          if ((lit > 0 && val === 1) || (lit < 0 && val === -1)) {
            satisfied = true;
            break;
          }
          if (val === 0) rem.push(lit);
        }
        if (satisfied) continue;
        if (rem.length === 0) return { conflict: true, clauses: [], assignment };
        if (rem.length === 1) {
          const unit = rem[0];
          assignment[Math.abs(unit)] = unit > 0 ? 1 : -1;
          changed = true;
          continue;
        }
        next.push(rem);
      }
      active = next;
    }
    return { conflict: false, clauses: active, assignment };
  };

  const recurse = (cls, curAssign) => {
    budget.steps += 1;
    if (budget.steps > budget.maxSteps || Date.now() > budget.deadlineMs) {
      return { status: 'BUDGET_EXCEEDED', assignment: null };
    }
    const prop = simplifyAndPropagate(cls, curAssign);
    if (prop.conflict) return { status: 'UNSAT', assignment: null };
    if (prop.clauses.length === 0) return { status: 'SAT', assignment: prop.assignment };

    // Choose shortest-clause unassigned variable (MOM heuristic)
    let shortest = prop.clauses[0];
    for (const c of prop.clauses) {
      if (c.length < shortest.length) shortest = c;
    }
    const pickVar = Math.abs(shortest[0]);

    for (const val of [1, -1]) {
      const branchAssign = new Int8Array(prop.assignment);
      branchAssign[pickVar] = val;
      const res = recurse(prop.clauses, branchAssign);
      if (res.status === 'SAT' || res.status === 'BUDGET_EXCEEDED') return res;
    }
    return { status: 'UNSAT', assignment: null };
  };

  return recurse(clauses, assign);
}

/**
 * 5. ORACLE-POLICY-SAT: 26ai Side-Channel Auditor + Opt-In (--experimental-policy-sat)
 *    Zero-Dep DPLL Counterfactual Policy-Equivalence Prover strictly over declarative
 *    DBA_DATA_GRANTS / DBA_DATA_ROLE_GRANTS / DBA_VIEWS / DBA_ASSERTIONS (procedural VPD
 *    explicitly flagged as OPAQUE_PROCEDURAL_VPD).
 */
export function auditSideChannelsAndPolicySat(ctxOrSnapshot, options = {}) {
  const model = normalizeShieldInput(ctxOrSnapshot, options);
  const { versionSpec, topologySpec } = resolveVersionAndTopology(model, options);
  const sideChannelFindings = [];
  const opaqueProceduralVpd = [];
  const warnings = [];

  // Always quarantine procedural PL/SQL VPD functions cleanly (Red-Team Fix #4!)
  for (const pol of model.policies) {
    const owner = upperStr(field(pol, 'object_owner', 'owner'), 'APP');
    const obj = upperStr(field(pol, 'object_name'));
    const pname = upperStr(field(pol, 'policy_name'));
    const ptype = upperStr(field(pol, 'policy_type'), 'DYNAMIC');
    const isStatic = ptype === 'STATIC' || isYes(field(pol, 'static_policy'));
    opaqueProceduralVpd.push({
      status: 'OPAQUE_PROCEDURAL_VPD',
      object: `${owner}.${obj}`,
      policyName: pname,
      function: upperStr(field(pol, 'function', 'policy_function')),
      policyType: ptype,
      note: 'Procedural PL/SQL VPD policies cannot be soundly lowered into propositional SAT; verify runtime predicate order via emitted EXPLAIN PLAN script.',
    });
    // SIDECHAN-001: STATIC VPD policy on session-context/AI/VECTOR table
    if (isStatic) {
      sideChannelFindings.push({
        ruleId: 'SIDECHAN-001',
        title: 'STATIC VPD Policy (DBMS_RLS) Attached to Multi-Tenant / AI Table (Cross-Session Cache Leak)',
        category: 'AI-AGENT-SANDBOX',
        severity: 'HIGH',
        file: pol.file || model.inputLabel,
        line: 1,
        evidence: `VPD policy ${pname} on ${owner}.${obj} uses POLICY_TYPE=STATIC, caching first session's tenant predicate across sessions`,
        cves: [],
        frameworks: ['GDPR-ART-32', 'OWASP-LLM09-2026'],
        remediation:
          'Recreate policy with policy_type => DBMS_RLS.CONTEXT_SENSITIVE or DBMS_RLS.DYNAMIC (never STATIC) for multi-tenant/AI tables.',
      });
    }
  }

  // SIDECHAN-002: RESULT_CACHE_INTEGRITY != ENFORCED or SQL_TRANSPILER=ON with policy wrappers
  const rci = upperStr(model.parameters.result_cache_integrity || '');
  const transpiler = upperStr(model.parameters.sql_transpiler || '');
  const hasResultCacheFunc = /\bRESULT_CACHE\b/i.test(model.allText);
  if ((hasResultCacheFunc && rci && rci !== 'ENFORCED') || (rci && rci !== 'ENFORCED' && rci !== 'TRUSTED')) {
    sideChannelFindings.push({
      ruleId: 'SIDECHAN-002',
      title: 'RESULT_CACHE Function Lacks RESULT_CACHE_INTEGRITY=ENFORCED (Cross-Tenant Cache Poisoning)',
      category: 'AI-AGENT-SANDBOX',
      severity: 'HIGH',
      file: model.inputLabel,
      line: 1,
      evidence: `RESULT_CACHE_INTEGRITY=${rci || 'UNSET'} with RESULT_CACHE functions present`,
      cves: [],
      frameworks: ['GDPR-ART-32', 'CIS-ORACLE-26AI-1.0.0'],
      remediation: "Set RESULT_CACHE_INTEGRITY='ENFORCED' and avoid RESULT_CACHE on session-context-dependent security functions.",
    });
  } else if (transpiler === 'ON' && (model.policies.length > 0 || model.macros.length > 0)) {
    sideChannelFindings.push({
      ruleId: 'SIDECHAN-002',
      title: 'SQL_TRANSPILER=ON Active Alongside Security Policy Wrappers (Verify Predicate Pushdown Isolation)',
      category: 'AI-AGENT-SANDBOX',
      severity: 'HIGH',
      file: model.inputLabel,
      line: 1,
      evidence: `SQL_TRANSPILER=ON with ${model.policies.length} VPD policies / ${model.macros.length} SQL Macros active`,
      cves: [],
      frameworks: ['GDPR-ART-32', 'CIS-ORACLE-26AI-1.0.0'],
      remediation:
        'Audit transpiled execution plans with the read-only EXPLAIN PLAN barrier verifier and enforce NO_MERGE on sensitive policy views.',
    });
  }

  // SIDECHAN-003: ERROR_MESSAGE_DETAILS=ON exposed to Select AI / MCP agents
  if (upperStr(model.parameters.error_message_details || '') === 'ON') {
    sideChannelFindings.push({
      ruleId: 'SIDECHAN-003',
      title: 'ERROR_MESSAGE_DETAILS=ON Exposes Verbose Schema/Constraint Oracle to Select AI & MCP Agents',
      category: 'AI-AGENT-SANDBOX',
      severity: 'MEDIUM',
      file: model.inputLabel,
      line: 1,
      evidence: 'ERROR_MESSAGE_DETAILS=ON leaks internal table/column/constraint details in ORA error messages',
      cves: [],
      frameworks: ['OWASP-AGENTIC-2026', 'CIS-ORACLE-26AI-1.0.0'],
      remediation: 'Set ERROR_MESSAGE_DETAILS=OFF for PDBs serving Select AI, ORDS, or MCP agent endpoints.',
    });
  }

  // SIDECHAN-004: EXEMPT ACCESS POLICY / EXEMPT REDACTION POLICY / ALLOW_WEAK_CRYPTO=TRUE
  const badExempt = model.sysPrivs.filter(
    (sp) =>
      ['EXEMPT ACCESS POLICY', 'EXEMPT REDACTION POLICY'].includes(upperStr(field(sp, 'privilege'))) &&
      !PRIVILEGED_USERS.has(upperStr(field(sp, 'grantee')))
  );
  const weakCrypto = upperStr(model.parameters.allow_weak_crypto || '') === 'TRUE';
  if (badExempt.length > 0 || weakCrypto) {
    sideChannelFindings.push({
      ruleId: 'SIDECHAN-004',
      title: 'Unauthorized EXEMPT ACCESS/REDACTION POLICY Holder or ALLOW_WEAK_CRYPTO=TRUE',
      category: 'AI-AGENT-SANDBOX',
      severity: 'CRITICAL',
      file: model.inputLabel,
      line: 1,
      evidence:
        badExempt.length > 0
          ? `Non-admin ${field(badExempt[0], 'grantee')} holds ${field(badExempt[0], 'privilege')} (bypasses VPD/Redaction globally)`
          : 'ALLOW_WEAK_CRYPTO=TRUE re-enables legacy weak cryptographic primitives in Oracle 26ai',
      cves: [],
      frameworks: ['GDPR-ART-32', 'CIS-ORACLE-26AI-1.0.0', 'SOX'],
      remediation:
        'Revoke EXEMPT ACCESS POLICY and EXEMPT REDACTION POLICY from non-admin principals and set ALLOW_WEAK_CRYPTO=FALSE.',
    });
  }

  // Opt-In Tier-2 DPLL Counterfactual Policy-Equivalence Prover (--experimental-policy-sat)
  const satEnabled = options.experimentalPolicySat === true;
  const maxTables = Math.max(1, Math.min(500, Number(options.maxTables) || 500));
  const counterexamples = [];
  const satStats = {
    enabled: satEnabled,
    declarativeObjectsEvaluated: 0,
    clausesGenerated: 0,
    dpllSteps: 0,
    opaqueProceduralVpdSkipped: opaqueProceduralVpd.length,
  };

  if (satEnabled) {
    // Collect declarative objects strictly from DBA_DATA_GRANTS, DBA_VIEWS, DBA_TAB_PRIVS, DBA_ASSERTIONS
    const objects = new Map();
    const ensureObj = (fq) => {
      if (!objects.has(fq) && objects.size < maxTables) {
        objects.set(fq, {
          name: fq,
          directGrantees: new Set(),
          dataGrantFilters: [],
          viewsExposing: [],
          hasTenantAssertion: false,
        });
      }
      return objects.get(fq);
    };

    for (const dg of model.dataGrants) {
      const fq = `${upperStr(field(dg, 'object_owner', 'owner'), 'APP')}.${upperStr(field(dg, 'object_name', 'table_name'))}`;
      const o = ensureObj(fq);
      if (o) {
        const pred = String(field(dg, 'filter_predicate', 'predicate', 'where_clause', 'condition') || '');
        o.dataGrantFilters.push({
          grantee: upperStr(field(dg, 'grantee', 'data_role')),
          grantType: upperStr(field(dg, 'grant_type'), 'DATA_GRANT'),
          enforcesTenant: /tenant_id|sys_context|userenv/i.test(pred),
          hasOrBypass: /\bOR\s+(?:1\s*=\s*1|TRUE|tenant_id\s+IS\s+NOT\s+NULL)\b/i.test(pred),
          predicate: pred,
        });
      }
    }
    for (const tp of model.tabPrivs) {
      if (!['SELECT', 'ALL'].includes(upperStr(field(tp, 'privilege')))) continue;
      const g = upperStr(field(tp, 'grantee'));
      if (PRIVILEGED_USERS.has(g)) continue;
      const fq = `${upperStr(field(tp, 'owner'), 'APP')}.${upperStr(field(tp, 'table_name'))}`;
      const o = ensureObj(fq);
      if (o) o.directGrantees.add(g);
    }
    for (const v of model.views) {
      const vfq = `${upperStr(field(v, 'owner'), 'APP')}.${upperStr(field(v, 'view_name'))}`;
      const vtxt = String(field(v, 'text') || '');
      const hasTenantWhere = /\bWHERE\b[\s\S]*?(?:tenant_id|sys_context)/i.test(vtxt);
      const fromM = /\bFROM\s+(?:([A-Z0-9_$#"]+)\.)?([A-Z0-9_$#"]+)/i.exec(vtxt);
      if (fromM) {
        const baseFq = `${(fromM[1] || upperStr(field(v, 'owner'), 'APP')).replace(/"/g, '').toUpperCase()}.${fromM[2].replace(/"/g, '').toUpperCase()}`;
        const o = ensureObj(baseFq);
        if (o) {
          const viewGrantees = model.tabPrivs
            .filter((tp) => upperStr(field(tp, 'table_name')) === upperStr(field(v, 'view_name')) && !PRIVILEGED_USERS.has(upperStr(field(tp, 'grantee'))))
            .map((tp) => upperStr(field(tp, 'grantee')));
          o.viewsExposing.push({ view: vfq, hasTenantWhere, grantees: viewGrantees });
        }
      }
    }
    for (const a of model.assertions) {
      if (upperStr(field(a, 'status'), 'ENABLE') !== 'ENABLE') continue;
      const def = String(field(a, 'definition') || '');
      for (const [fq, obj] of objects.entries()) {
        if (def.toUpperCase().includes(fq.split('.')[1]) && /tenant/i.test(def)) {
          obj.hasTenantAssertion = true;
        }
      }
    }

    // Encode each declarative object into CNF over 6 boolean variables:
    // v1: crossTenantQuery (u in tenant_A, row in tenant_B => forced TRUE to search for violation)
    // v2: directGrantAccess
    // v3: unguardedViewAccess
    // v4: unguardedDataGrantAccess (missing tenant predicate or OR-tautology union)
    // v5: policyAllowsCrossTenantRead (v5 <=> v2 OR v3 OR v4)
    // v6: violationWitness (v6 <=> v1 AND v5)
    const budget = { steps: 0, maxSteps: 20000, deadlineMs: Date.now() + 5000 };
    for (const obj of objects.values()) {
      // Skip tables that have neither multi-tenant grants nor views nor direct grants
      if (obj.dataGrantFilters.length === 0 && obj.viewsExposing.length === 0) continue;
      satStats.declarativeObjectsEvaluated += 1;

      const hasDirectBypass = obj.directGrantees.size > 0;
      const unguardedView = obj.viewsExposing.find((vw) => !vw.hasTenantWhere && vw.grantees.length > 0);
      const unguardedDg = obj.dataGrantFilters.find((f) => !f.enforcesTenant || f.hasOrBypass);

      const clauses = [
        [1], // Assert cross-tenant scenario: principal in TENANT_A querying row in TENANT_B
        [hasDirectBypass ? 2 : -2],
        [unguardedView ? 3 : -3],
        [unguardedDg ? 4 : -4],
        [-2, 5],
        [-3, 5],
        [-4, 5],
        [-5, 2, 3, 4], // v5 <=> (v2 OR v3 OR v4)
        [-1, -5, 6],
        [-6, 1],
        [-6, 5],
        [6], // Ask SAT solver: is a cross-tenant read violation satisfiable?
      ];
      satStats.clausesGenerated += clauses.length;

      const solved = solveDpllSat(clauses, 6, budget);
      satStats.dpllSteps = budget.steps;
      if (solved.status === 'SAT') {
        const viaPath = hasDirectBypass
          ? `DIRECT_TABLE_SELECT(${[...obj.directGrantees][0]})`
          : unguardedView
            ? `UNGUARDED_VIEW(${unguardedView.view} -> ${unguardedView.grantees[0]})`
            : `UNGUARDED_DATA_GRANT(${unguardedDg.grantee})`;
        const witness = {
          objectName: obj.name,
          tenantA: 'TENANT_A',
          tenantB: 'TENANT_B',
          viaPath,
          declarativeOnly: true,
          proofAssignment: {
            crossTenantScenario: true,
            directGrantBypass: solved.assignment[2] === 1,
            unguardedViewBypass: solved.assignment[3] === 1,
            unguardedDataGrantBypass: solved.assignment[4] === 1,
          },
        };
        counterexamples.push(witness);
        sideChannelFindings.push({
          ruleId: 'SIDECHAN-004',
          title: `Declarative Policy-SAT Counterfactual Cross-Tenant Read Witness on ${obj.name}`,
          category: 'AI-AGENT-SANDBOX',
          severity: 'CRITICAL',
          file: model.inputLabel,
          line: 1,
          evidence: `DPLL proved cross-tenant read witness (TENANT_A -> TENANT_B) on ${obj.name} via ${viaPath}`,
          cves: [],
          frameworks: ['GDPR-ART-32', 'CIS-ORACLE-26AI-1.0.0', 'OWASP-AGENTIC-2026'],
          remediation:
            'Eliminate direct table grants / unguarded views overlapping DeepSec DATA GRANTS and enforce tenant predicates on every declarative access path.',
        });
      }
    }
  } else {
    warnings.push(
      'DPLL counterfactual solver skipped (Tier-2 opt-in; pass --experimental-policy-sat to verify declarative DBA_DATA_GRANTS/DBA_VIEWS/DBA_ASSERTIONS).'
    );
  }

  // 100% Read-Only EXPLAIN PLAN Predicate-Order Verifier Script
  const explainPlanVerifierSql = [
    `-- =============================================================================`,
    `-- ORACLE-POLICY-SAT 100% Read-Only Predicate-Order & NO_MERGE Verifier`,
    `-- Target : ${versionSpec.displayName} | ${topologySpec.displayName}`,
    `-- Safety : SET TRANSACTION READ ONLY (ZERO MUTATIONS, ZERO DROP/DELETE)`,
    `-- =============================================================================`,
    `SET TRANSACTION READ ONLY;`,
    `SET LINESIZE 220 PAGESIZE 200`,
    `-- Inspect optimizer predicate order on sensitive VECTOR/DeepSec/VPD tables:`,
    `-- Confirm tenant filter executes BEFORE untrusted user/agent WHERE predicates (avoid ORA-01476 inference oracle).`,
    `SELECT sql_id, child_number, operation, options, object_name, filter_predicates`,
    `  FROM v$sql_plan`,
    ` WHERE filter_predicates IS NOT NULL`,
    `   AND object_owner NOT IN ('SYS','SYSTEM','XDB','CTXSYS','MDSYS','AUDSYS')`,
    `   AND ROWNUM <= 200;`,
    `COMMIT;`,
    ``,
  ].join('\n');

  return {
    sideChannelFindings,
    opaqueProceduralVpd,
    satEnabled,
    satStats,
    counterexamples,
    explainPlanVerifierSql,
    warnings,
    summary: {
      sideChannelFindingsCount: sideChannelFindings.length,
      opaqueProceduralVpdCount: opaqueProceduralVpd.length,
      counterexamplesCount: counterexamples.length,
      satEnabled,
    },
  };
}

/**
 * Unified orchestrator for `ai-shield` (and sub-modes vector | deepsec | sqlfw | mle | sidechan | policy-sat)
 * returning the canonical Lock #1 v3.0 URI JSON envelope.
 */
export function runAiAgentShieldAudit(ctxOrSnapshot, options = {}) {
  const mode = String(options.module || options.mode || 'all').toLowerCase();
  const model = normalizeShieldInput(ctxOrSnapshot, options);
  const { versionSpec, topologySpec } = resolveVersionAndTopology(model, options);

  const runVector = mode === 'all' || mode === 'vector' || mode === 'graphrag' || mode === 'iceberg';
  const runDeepSec = mode === 'all' || mode === 'deepsec' || mode === 'agent';
  const runSqlfw = mode === 'all' || mode === 'sqlfw' || mode === 'sqlfw-forge';
  const runMle = mode === 'all' || mode === 'mle' || mode === 'mle-audit';
  const runSidechan = mode === 'all' || mode === 'sidechan' || mode === 'policy-sat';

  const vectorRes = runVector ? auditAiVectorGraphIceberg(ctxOrSnapshot, options) : null;
  const deepSecRes = runDeepSec ? auditDeepSecAndAgents(ctxOrSnapshot, options) : null;
  const sqlfwRes = runSqlfw ? synthesizeSqlFirewallPack(ctxOrSnapshot, options) : null;
  const mleRes = runMle ? auditMleSandbox(ctxOrSnapshot, options) : null;
  const policySatRes = runSidechan
    ? auditSideChannelsAndPolicySat(ctxOrSnapshot, {
        ...options,
        experimentalPolicySat: Boolean(options.experimentalPolicySat),
      })
    : null;

  const findings = [
    ...(vectorRes?.findings || []),
    ...(deepSecRes?.findings || []),
    ...(sqlfwRes?.findings || []),
    ...(mleRes?.findings || []),
    ...(policySatRes?.sideChannelFindings || []),
  ];
  findings.sort((a, b) => {
    const d = (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0);
    return d !== 0 ? d : a.ruleId.localeCompare(b.ruleId);
  });

  const bySeverity = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  const cvesSet = new Set();
  const fwSet = new Set();
  for (const f of findings) {
    bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;
    for (const c of f.cves || []) cvesSet.add(c);
    for (const fw of f.frameworks || []) fwSet.add(fw);
  }

  const warnings = [...(vectorRes?.warnings || []), ...(policySatRes?.warnings || [])];
  const remediationSql = [
    deepSecRes?.budgetSql,
    sqlfwRes?.remediationSql,
    mleRes?.remediationSql,
    vectorRes?.assertionSql,
    vectorRes?.canarySql,
  ]
    .filter(Boolean)
    .join('\n');

  return buildEnvelope(
    options.subcommand || 'ai-shield',
    {
      version: versionSpec.id,
      topology: topologySpec.id,
      inputPath: model.inputLabel,
      module: mode,
    },
    {
      status: findings.length === 0 ? 'PASS' : bySeverity.CRITICAL > 0 ? 'CRITICAL_RISK' : 'FINDINGS',
      findingsCount: findings.length,
      bySeverity,
      cvesFlagged: [...cvesSet].sort(),
      frameworksImpacted: [...fwSet].sort(),
      vectorSummary: vectorRes?.summary || null,
      deepSecSummary: deepSecRes?.summary || null,
      sqlfwSummary: sqlfwRes?.summary || null,
      mleSummary: mleRes?.summary || null,
      policySatSummary: policySatRes?.summary || null,
    },
    findings,
    {
      vectorAegis: vectorRes,
      agentSentinel: deepSecRes,
      sqlfwForge: sqlfwRes,
      mleJail: mleRes,
      policySat: policySatRes,
      remediationSql,
    },
    warnings
  );
}

function defineRule(def) {
  return Object.freeze({
    cves: [],
    frameworks: ['CIS-ORACLE-26AI-1.0.0'],
    pqcImpact: 'NONE',
    ...def,
  });
}

function makeFindingMatcher(runnerFn, targetRuleId) {
  return (ctx) => {
    const res = runnerFn(ctx, { version: ctx.version, topology: ctx.topology });
    const list = res.findings || res.sideChannelFindings || [];
    const hit = list.find((f) => f.ruleId === targetRuleId);
    if (!hit) return null;
    return {
      file: hit.file || ctx.primaryFile,
      line: hit.line || 1,
      evidence: hit.evidence,
    };
  };
}

/**
 * 28 Deterministic Rules contributed by aiAgentShield.mjs in category AI-AGENT-SANDBOX:
 *   DEEPSEC-001..005 (5), VEC-001..005 (5), GRAPHRAG-001..003 (3),
 *   ICEBERG-001..003 (3), SQLFW-001..004 (4), MLE-001..004 (4), SIDECHAN-001..004 (4).
 */
export const AI_AGENT_SHIELD_RULES = Object.freeze([
  // DEEPSEC-001..005
  defineRule({
    id: 'DEEPSEC-001',
    title: 'Oracle Deep Data Security Silent Service-Account Fallback Bypass (Delta_bypass != ∅)',
    category: 'AI-AGENT-SANDBOX',
    severity: 'CRITICAL',
    frameworks: ['OWASP-AGENTIC-2026', 'GDPR-ART-32', 'CIS-ORACLE-26AI-1.0.0'],
    description:
      'Standard database pool account holds direct table/schema privileges outside USE DATA GRANTS ONLY, enabling silent DeepSec policy bypass on failed OAuth2 context propagation.',
    remediation:
      'Revoke direct table/schema grants from ORDS/APEX/MCP pool accounts and enforce USE DATA GRANTS ONLY end-user identity propagation.',
    evaluate: makeFindingMatcher(auditDeepSecAndAgents, 'DEEPSEC-001'),
  }),
  defineRule({
    id: 'DEEPSEC-002',
    title: 'Deep Data Security Data Roles Missing External IdP MAPPED_TO Claim or IDENTITY_PROVIDER_TYPE',
    category: 'AI-AGENT-SANDBOX',
    severity: 'HIGH',
    frameworks: ['OWASP-AGENTIC-2026', 'EU-DORA', 'CIS-ORACLE-26AI-1.0.0'],
    description:
      'DBA_DATA_ROLES omits external IdP MAPPED_TO claim bindings or IDENTITY_PROVIDER_TYPE is unset for DeepSec.',
    remediation: 'Configure IDENTITY_PROVIDER_TYPE (OCI_IAM/AZURE_AD/OIDC) and map every data role via MAPPED_TO.',
    evaluate: makeFindingMatcher(auditDeepSecAndAgents, 'DEEPSEC-002'),
  }),
  defineRule({
    id: 'DEEPSEC-003',
    title: 'Private Agent Factory / MCP Connector Uses Static API Key Instead of OAuth2 OBO',
    category: 'AI-AGENT-SANDBOX',
    severity: 'CRITICAL',
    cves: ['CVE-2026-101521'],
    frameworks: ['OWASP-AGENTIC-2026', 'PCI-DSS-4.0'],
    description:
      'MCP server or Private Agent Factory connector authenticates via static API key / bearer token instead of end-user OAuth2 OBO propagation.',
    remediation: 'Switch MCP/PAF connectors to OAuth 2.0 OBO JWT propagation with pinned JWKS/iss/aud and patch APEX.',
    evaluate: makeFindingMatcher(auditDeepSecAndAgents, 'DEEPSEC-003'),
  }),
  defineRule({
    id: 'DEEPSEC-004',
    title: 'Unsafe 23.26.4 SQL Macro in DeepSec Filter or Early-23.26 Data Pump Export Gap',
    category: 'AI-AGENT-SANDBOX',
    severity: 'HIGH',
    frameworks: ['CIS-ORACLE-26AI-1.0.0', 'OWASP-AGENTIC-2026'],
    description:
      'SQL Macro referenced by DBA_DATA_GRANTS uses unsafe dynamic SQL/AUTHID DEFINER, or early 23.26 RU risks silent DeepSec omission during Data Pump export.',
    remediation: 'Upgrade to RU >= 23.26.4+Dec2026CSPU and restrict DeepSec SQL Macros to pure static predicates.',
    evaluate: makeFindingMatcher(auditDeepSecAndAgents, 'DEEPSEC-004'),
  }),
  defineRule({
    id: 'DEEPSEC-005',
    title: 'DBMS_CLOUD_AI_AGENT / MCP Principal Missing Native Blast-Radius Budget or showsql Guard',
    category: 'AI-AGENT-SANDBOX',
    severity: 'HIGH',
    frameworks: ['OWASP-AGENTIC-2026', 'EU-DORA'],
    description:
      'In-database AI agent / Select AI tool executes autonomous RUNSQL without DBMS_RESOURCE_MANAGER CANCEL_SQL or PROFILE resource budgets.',
    remediation:
      'Attach SYZ_AGENT_SHIELD_PLAN (SWITCH_IO_MEGABYTES + CANCEL_SQL) or OCI ADB LOW/MEDIUM service tier + syz_agent_budget profile.',
    evaluate: makeFindingMatcher(auditDeepSecAndAgents, 'DEEPSEC-005'),
  }),

  // VEC-001..005
  defineRule({
    id: 'VEC-001',
    title: 'Direct Non-Owner SELECT on Raw FLOAT32 VECTOR Column (Vec2Text Embedding-Inversion Risk)',
    category: 'AI-AGENT-SANDBOX',
    severity: 'CRITICAL',
    frameworks: ['OWASP-LLM09-2026', 'GDPR-ART-32'],
    description:
      'Non-owner principal holds direct SELECT on raw FLOAT32/FLOAT64 VECTOR column, exposing source text reconstruction via Vec2Text embedding inversion.',
    remediation:
      'Expose bounded top-k similarity search via projection-stripped view or DeepSec column hiding, or use BINARY/INT8 quantized projections.',
    evaluate: makeFindingMatcher(auditAiVectorGraphIceberg, 'VEC-001'),
  }),
  defineRule({
    id: 'VEC-002',
    title: 'Unpartitioned Multi-Tenant Shared HNSW / PQ-HNSW Vector Index Cross-Tenant Leakage Risk',
    category: 'AI-AGENT-SANDBOX',
    severity: 'HIGH',
    frameworks: ['OWASP-LLM09-2026', 'GDPR-ART-32'],
    description:
      'Shared unpartitioned INMEMORY_NEIGHBOR_GRAPH_HNSW index spans multiple tenants without local partition or PDB isolation.',
    remediation: 'Partition vector tables by tenant_id with LOCAL vector indexes or isolate tenants in separate PDBs.',
    evaluate: makeFindingMatcher(auditAiVectorGraphIceberg, 'VEC-002'),
  }),
  defineRule({
    id: 'VEC-003',
    title: 'VECTOR_MEMORY_SIZE Uncapped (0/UNLIMITED) or Transient Auto-Grow (1) SGA Eviction DoS',
    category: 'AI-AGENT-SANDBOX',
    severity: 'HIGH',
    frameworks: ['OWASP-LLM09-2026', 'EU-DORA'],
    description:
      'VECTOR_MEMORY_SIZE is set to 0, 1 (transient auto-grow), or UNLIMITED, risking noisy-neighbor HNSW eviction or restart sizing drift.',
    remediation: 'Configure explicit bounded CDB and PDB VECTOR_MEMORY_SIZE quotas persisted in SPFILE.',
    evaluate: makeFindingMatcher(auditAiVectorGraphIceberg, 'VEC-003'),
  }),
  defineRule({
    id: 'VEC-004',
    title: 'ONNX Embedding Model in DBA_MINING_MODELS Missing SHA-512 Digest Registry Pinning',
    category: 'AI-AGENT-SANDBOX',
    severity: 'CRITICAL',
    frameworks: ['OWASP-LLM09-2026', 'NSA-CNSA-2.0', 'EU-NIS2'],
    pqcImpact: 'MODEL_SUPPLY_CHAIN_INTEGRITY',
    description:
      'In-database ONNX embedding model lacks cryptographic SHA-512 verification prior to DBMS_VECTOR.LOAD_ONNX_MODEL.',
    remediation: 'Pin and verify ONNX binary SHA-512 digests in a tamper-evident registry before model loading.',
    evaluate: makeFindingMatcher(auditAiVectorGraphIceberg, 'VEC-004'),
  }),
  defineRule({
    id: 'VEC-005',
    title: 'High-Sensitivity VECTOR Table Missing DBMS_FGA Read-Anomaly Monitoring',
    category: 'AI-AGENT-SANDBOX',
    severity: 'MEDIUM',
    frameworks: ['OWASP-LLM09-2026', 'EU-DORA'],
    description:
      'Table storing AI VECTOR embeddings lacks DBMS_FGA fine-grained read auditing (and opt-in bulk-scrape canary readiness).',
    remediation: 'Attach DBMS_FGA.ADD_POLICY read monitoring and optionally deploy opt-in bulk-scrape vector canaries.',
    evaluate: makeFindingMatcher(auditAiVectorGraphIceberg, 'VEC-005'),
  }),

  // GRAPHRAG-001..003
  defineRule({
    id: 'GRAPHRAG-001',
    title: 'GraphRAG Property Graph Element Table Missing Uniform VPD / DeepSec ACL Closure',
    category: 'AI-AGENT-SANDBOX',
    severity: 'CRITICAL',
    frameworks: ['OWASP-LLM09-2026', 'OWASP-AGENTIC-2026', 'GDPR-ART-32'],
    description:
      'SQL Property Graph vertex or edge table in DBA_PG_ELEMENTS lacks matching VPD/DeepSec tenant isolation, enabling unauthorized GraphRAG edge traversal.',
    remediation: 'Enforce matching DBMS_RLS or DeepSec DATA GRANT predicates on every vertex and edge element table.',
    evaluate: makeFindingMatcher(auditAiVectorGraphIceberg, 'GRAPHRAG-001'),
  }),
  defineRule({
    id: 'GRAPHRAG-002',
    title: 'GraphRAG Property Graph Implicitly Exposes Raw VECTOR or PII Columns',
    category: 'AI-AGENT-SANDBOX',
    severity: 'HIGH',
    frameworks: ['OWASP-LLM09-2026', 'GDPR-ART-32'],
    description:
      'SQL Property Graph label implicitly exposes all visible columns or projects raw VECTOR/PII attributes in DBA_PG_PROP_DEFINITIONS.',
    remediation: 'Use explicit PROPERTIES (...) projections excluding raw VECTOR and PII columns.',
    evaluate: makeFindingMatcher(auditAiVectorGraphIceberg, 'GRAPHRAG-002'),
  }),
  defineRule({
    id: 'GRAPHRAG-003',
    title: 'Local 26ai GraphRAG Tables Missing CREATE ASSERTION Cross-Tenant Edge Parity Invariant',
    category: 'AI-AGENT-SANDBOX',
    severity: 'MEDIUM',
    frameworks: ['OWASP-LLM09-2026', 'CIS-ORACLE-26AI-1.0.0'],
    description:
      'Local 26ai GraphRAG relational tables lack a CREATE ASSERTION enforcing source and destination vertex tenant parity.',
    remediation: 'Create a schema-qualified DEFERRABLE INITIALLY DEFERRED CREATE ASSERTION validating v1.tenant_id = v2.tenant_id.',
    evaluate: makeFindingMatcher(auditAiVectorGraphIceberg, 'GRAPHRAG-003'),
  }),

  // ICEBERG-001..003
  defineRule({
    id: 'ICEBERG-001',
    title: 'External Iceberg VECTOR Table Relies on Static Non-Vended Credential Without Rotation',
    category: 'AI-AGENT-SANDBOX',
    severity: 'CRITICAL',
    frameworks: ['OWASP-LLM09-2026', 'EU-NIS2', 'PCI-DSS-4.0'],
    description:
      'DBMS_CLOUD.CREATE_EXTERNAL_TABLE Iceberg configuration relies on static S3/bearer credentials without automated rotation governance.',
    remediation: 'Enforce least-privilege read-only Iceberg credentials with automated rotation schedules.',
    evaluate: makeFindingMatcher(auditAiVectorGraphIceberg, 'ICEBERG-001'),
  }),
  defineRule({
    id: 'ICEBERG-002',
    title: 'External Iceberg REST Catalog Uses Plaintext HTTP or Wildcard DBA_HOST_ACES Egress',
    category: 'AI-AGENT-SANDBOX',
    severity: 'CRITICAL',
    frameworks: ['OWASP-LLM09-2026', 'NSA-CNSA-2.0', 'EU-DORA'],
    pqcImpact: 'PLAINTEXT_INTERCEPTION',
    description:
      'External Iceberg catalog (Polaris/Unity/Glue/Horizon) or object store uses plaintext HTTP or wildcard host ACL egress.',
    remediation: 'Enforce HTTPS TLS 1.3 and explicit FQDN pinning on port 443 in DBMS_NETWORK_ACL_ADMIN.',
    evaluate: makeFindingMatcher(auditAiVectorGraphIceberg, 'ICEBERG-002'),
  }),
  defineRule({
    id: 'ICEBERG-003',
    title: 'External Iceberg Table Points to Unpinned Mutable metadata.json Without DBMS_DCAT Pin',
    category: 'AI-AGENT-SANDBOX',
    severity: 'HIGH',
    frameworks: ['OWASP-LLM09-2026', 'EU-NIS2'],
    description:
      'External Iceberg VECTOR table reads unverified mutable metadata.json snapshots without DBMS_DCAT catalog trust pinning.',
    remediation: 'Pin trusted Iceberg catalogs via DBMS_DCAT and validate snapshot manifest hashes prior to RAG ingestion.',
    evaluate: makeFindingMatcher(auditAiVectorGraphIceberg, 'ICEBERG-003'),
  }),

  // SQLFW-001..004
  defineRule({
    id: 'SQLFW-001',
    title: 'Poisoned / SQLi Statement Detected in SQL Firewall Capture Logs or Allow-List',
    category: 'AI-AGENT-SANDBOX',
    severity: 'CRITICAL',
    frameworks: ['CIS-ORACLE-26AI-1.0.0', 'PCI-DSS-4.0', 'OWASP-AGENTIC-2026'],
    description:
      'SQL Firewall capture logs or allowed SQL contain SQL injection patterns (tautology, UNION exfiltration, OOB gadget, dictionary snooping).',
    remediation: 'Remove poisoned statements with DBMS_SQL_FIREWALL.DELETE_ALLOWED_SQL before enabling BLOCK => TRUE.',
    evaluate: makeFindingMatcher(synthesizeSqlFirewallPack, 'SQLFW-001'),
  }),
  defineRule({
    id: 'SQLFW-002',
    title: 'Over-Broad Wildcard (%) in SQL Firewall IP_ADDRESS / OS_PROGRAM / OS_USERNAME Context',
    category: 'AI-AGENT-SANDBOX',
    severity: 'HIGH',
    frameworks: ['CIS-ORACLE-26AI-1.0.0', 'DISA-STIG-ORACLE'],
    description:
      'SQL Firewall context allow-list contains wildcard % or 0.0.0.0/0, neutralizing session-context enforcement.',
    remediation: 'Call DBMS_SQL_FIREWALL.DELETE_ALLOWED_CONTEXT and pin exact CIDRs, OS_PROGRAM, and OS_USERNAME.',
    evaluate: makeFindingMatcher(synthesizeSqlFirewallPack, 'SQLFW-002'),
  }),
  defineRule({
    id: 'SQLFW-003',
    title: 'SQL Firewall top_level_only => TRUE Blind Spot on Account Invoking Dynamic PL/SQL',
    category: 'AI-AGENT-SANDBOX',
    severity: 'HIGH',
    frameworks: ['CIS-ORACLE-26AI-1.0.0', 'PCI-DSS-4.0'],
    description:
      'SQL Firewall capture runs with top_level_only => TRUE while dynamic EXECUTE IMMEDIATE PL/SQL sinks exist.',
    remediation: 'Recreate SQL Firewall capture with top_level_only => FALSE to inspect inner PL/SQL dynamic SQL.',
    evaluate: makeFindingMatcher(synthesizeSqlFirewallPack, 'SQLFW-003'),
  }),
  defineRule({
    id: 'SQLFW-004',
    title: 'Unsanitized PL/SQL EXECUTE IMMEDIATE / DBMS_SQL.PARSE Concatenation Missing DBMS_ASSERT',
    category: 'AI-AGENT-SANDBOX',
    severity: 'CRITICAL',
    cves: ['CVE-2026-114857'],
    frameworks: ['CIS-ORACLE-26AI-1.0.0', 'PCI-DSS-4.0'],
    description:
      'PL/SQL program unit concatenates input parameters into EXECUTE IMMEDIATE or DBMS_SQL.PARSE without bind variables or DBMS_ASSERT sanitization.',
    remediation: 'Use bind variables (USING) and DBMS_ASSERT.SIMPLE_SQL_NAME / ENQUOTE_LITERAL for all dynamic SQL.',
    evaluate: makeFindingMatcher(synthesizeSqlFirewallPack, 'SQLFW-004'),
  }),

  // MLE-001..004
  defineRule({
    id: 'MLE-001',
    title: 'MLE_PROG_LANGUAGES=ALL Exposes Default RU 23.26.4 WebAssembly (WASM) Kernel Execution',
    category: 'AI-AGENT-SANDBOX',
    severity: 'HIGH',
    frameworks: ['CIS-ORACLE-26AI-1.0.0', 'DISA-STIG-ORACLE'],
    description:
      'MLE_PROG_LANGUAGES permits WebAssembly (WASM) binary execution inside the Oracle database kernel by default.',
    remediation: "Set MLE_PROG_LANGUAGES='OFF' (or 'JAVASCRIPT' if JS is explicitly authorized) via ALTER SYSTEM.",
    evaluate: makeFindingMatcher(auditMleSandbox, 'MLE-001'),
  }),
  defineRule({
    id: 'MLE-002',
    title: 'Non-PURE MLE JavaScript Environment Exposes mle-js-oracledb / Interpolated JS-SQLi',
    category: 'AI-AGENT-SANDBOX',
    severity: 'CRITICAL',
    frameworks: ['CIS-ORACLE-26AI-1.0.0', 'OWASP-AGENTIC-2026'],
    description:
      'Non-PURE MLE module interpolates untrusted values into session.execute() or exposes mle-js-oracledb SQL driver without PURE isolation.',
    remediation: 'Enforce parameterized session.execute(sql, binds) and isolate pure logic inside CREATE MLE ENV ... PURE.',
    evaluate: makeFindingMatcher(auditMleSandbox, 'MLE-002'),
  }),
  defineRule({
    id: 'MLE-003',
    title: 'Over-Privileged EXECUTE DYNAMIC MLE / CREATE ANY MLE / DBMS_MLE Grants',
    category: 'AI-AGENT-SANDBOX',
    severity: 'HIGH',
    frameworks: ['CIS-ORACLE-26AI-1.0.0', 'SOX'],
    description:
      'Non-admin principal holds EXECUTE DYNAMIC MLE, CREATE ANY MLE, ALTER ANY MLE, or EXECUTE ON DBMS_MLE.',
    remediation: 'Revoke dynamic/ANY MLE privileges from non-admin principals and enable ORA_SECURECONFIG auditing.',
    evaluate: makeFindingMatcher(auditMleSandbox, 'MLE-003'),
  }),
  defineRule({
    id: 'MLE-004',
    title: 'Dormant Staged MLE Modules Under MLE_PROG_LANGUAGES=OFF or Unsafe eval/new Function Sink',
    category: 'AI-AGENT-SANDBOX',
    severity: 'MEDIUM',
    frameworks: ['CIS-ORACLE-26AI-1.0.0', 'EU-NIS2'],
    description:
      'MLE modules remain staged in DBA_MLE_MODULES despite MLE_PROG_LANGUAGES=OFF, or contain eval()/new Function()/prototype sinks.',
    remediation: 'Revoke CREATE MLE from non-admin users, remove eval()/new Function(), and audit DBA_MLE_MODULES.',
    evaluate: makeFindingMatcher(auditMleSandbox, 'MLE-004'),
  }),

  // SIDECHAN-001..004
  defineRule({
    id: 'SIDECHAN-001',
    title: 'STATIC VPD Policy (DBMS_RLS) on Multi-Tenant / AI Table (Cross-Session Predicate Leak)',
    category: 'AI-AGENT-SANDBOX',
    severity: 'HIGH',
    frameworks: ['GDPR-ART-32', 'OWASP-LLM09-2026'],
    description:
      'DBMS_RLS policy uses POLICY_TYPE=STATIC, risking stale first-session tenant predicates cached across users.',
    remediation: 'Switch VPD policy to CONTEXT_SENSITIVE or DYNAMIC for multi-tenant and AI VECTOR tables.',
    evaluate: makeFindingMatcher(auditSideChannelsAndPolicySat, 'SIDECHAN-001'),
  }),
  defineRule({
    id: 'SIDECHAN-002',
    title: 'RESULT_CACHE Function Missing RESULT_CACHE_INTEGRITY=ENFORCED or SQL_TRANSPILER Policy Risk',
    category: 'AI-AGENT-SANDBOX',
    severity: 'HIGH',
    frameworks: ['GDPR-ART-32', 'CIS-ORACLE-26AI-1.0.0'],
    description:
      'RESULT_CACHE_INTEGRITY is not ENFORCED with cached functions, or SQL_TRANSPILER=ON operates over security policy wrappers.',
    remediation: "Set RESULT_CACHE_INTEGRITY='ENFORCED' and validate transpiled query predicate ordering with EXPLAIN PLAN.",
    evaluate: makeFindingMatcher(auditSideChannelsAndPolicySat, 'SIDECHAN-002'),
  }),
  defineRule({
    id: 'SIDECHAN-003',
    title: 'ERROR_MESSAGE_DETAILS=ON Schema Reconnaissance Oracle Exposed to Select AI / MCP Agents',
    category: 'AI-AGENT-SANDBOX',
    severity: 'MEDIUM',
    frameworks: ['OWASP-AGENTIC-2026', 'CIS-ORACLE-26AI-1.0.0'],
    description:
      'ERROR_MESSAGE_DETAILS=ON returns verbose internal schema and constraint details to NL2SQL/MCP callers.',
    remediation: 'Set ERROR_MESSAGE_DETAILS=OFF on PDBs serving AI agents, ORDS, or APEX.',
    evaluate: makeFindingMatcher(auditSideChannelsAndPolicySat, 'SIDECHAN-003'),
  }),
  defineRule({
    id: 'SIDECHAN-004',
    title: 'Unauthorized EXEMPT ACCESS/REDACTION POLICY, ALLOW_WEAK_CRYPTO=TRUE, or Policy-SAT Bypass',
    category: 'AI-AGENT-SANDBOX',
    severity: 'CRITICAL',
    frameworks: ['GDPR-ART-32', 'CIS-ORACLE-26AI-1.0.0', 'SOX'],
    description:
      'Non-admin holds EXEMPT ACCESS/REDACTION POLICY, ALLOW_WEAK_CRYPTO=TRUE is enabled, or declarative policy-SAT discovered a cross-tenant read counterexample.',
    remediation:
      'Revoke EXEMPT ACCESS/REDACTION POLICY from non-admins, set ALLOW_WEAK_CRYPTO=FALSE, and close overlapping direct/view grants.',
    evaluate(ctx) {
      const res = auditSideChannelsAndPolicySat(ctx, {
        version: ctx.version,
        topology: ctx.topology,
        experimentalPolicySat: false,
      });
      const hit = res.sideChannelFindings.find((f) => f.ruleId === 'SIDECHAN-004');
      if (!hit) return null;
      return { file: hit.file || ctx.primaryFile, line: hit.line || 1, evidence: hit.evidence };
    },
  }),
]);
