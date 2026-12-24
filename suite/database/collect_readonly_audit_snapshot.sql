-- ==============================================================================
-- SPDX-License-Identifier: Apache-2.0
-- Oracle Read-Only Security Posture Collector (JSON Snapshot Emitter)
-- Compatible Clients: SQL*Plus & Oracle SQLcl (Oracle 12.2 / 18c / 19c / 21c / 23ai / 26ai)
-- Maintainers: Syzygy Holdings B.V. (Standalone EU Entity)
--              Syzygy Defense, Inc. (Standalone US Entity)
-- ==============================================================================
-- STRICT ZERO-MUTATION GUARANTEE:
--   This script executes 100% READ-ONLY SELECT queries against Oracle data
--   dictionary views. It performs ZERO DDL mutations and ZERO DML mutations.
--   Feed the resulting oracle_posture_snapshot.json into the
--   @syzygy-pqc/oracle-hardening CLI for offline CIS / PQC / CVE compliance scoring.
-- ==============================================================================

SET ECHO OFF
SET FEEDBACK OFF
SET HEADING OFF
SET PAGESIZE 0
SET LINESIZE 32767
SET LONG 1048576
SET LONGCHUNKSIZE 32767
SET TRIMSPOOL ON
SET VERIFY OFF
SET TERMOUT ON

SPOOL oracle_posture_snapshot.json

SELECT JSON_SERIALIZE(
  JSON_OBJECT(
    'schema_version' VALUE '2.0.0',
    'collector'      VALUE 'syzygy-oracle-readonly-snapshot',
    'license'        VALUE 'Apache-2.0',
    'collected_at'   VALUE TO_CHAR(SYSTIMESTAMP AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
    'database' VALUE (
      SELECT JSON_OBJECT(
        'db_name'         VALUE d.name,
        'db_unique_name'  VALUE d.db_unique_name,
        'cdb'             VALUE d.cdb,
        'database_role'   VALUE d.database_role,
        'protection_mode' VALUE d.protection_mode,
        'log_mode'        VALUE d.log_mode,
        'flashback_on'    VALUE d.flashback_on,
        'instance_name'   VALUE i.instance_name,
        'version'         VALUE i.version,
        'host_name'       VALUE i.host_name
      )
      FROM v$database d CROSS JOIN v$instance i
    ),
    'security_parameters' VALUE (
      SELECT JSON_ARRAYAGG(
        JSON_OBJECT(
          'name'       VALUE name,
          'value'      VALUE value,
          'isdefault'  VALUE isdefault
        )
        RETURNING CLOB
      )
      FROM v$parameter
      WHERE name IN (
        'sec_case_sensitive_logon',
        'sec_max_failed_login_attempts',
        'sec_protocol_error_further_action',
        'remote_login_passwordfile',
        'remote_os_authent',
        'o7_dictionary_accessibility',
        'sql92_security',
        'audit_trail',
        'audit_sys_operations',
        'encrypt_new_tablespaces',
        'pdb_lockdown',
        'wallet_root',
        'tde_configuration',
        'dbfips_140',
        'vector_memory_size',
        'local_listener',
        'remote_listener'
      )
    ),
    'password_hygiene' VALUE (
      SELECT JSON_OBJECT(
        'total_users'               VALUE COUNT(*),
        'open_accounts'             VALUE SUM(CASE WHEN account_status = 'OPEN' THEN 1 ELSE 0 END),
        'weak_10g_hash_accounts'    VALUE SUM(CASE WHEN password_versions LIKE '%10G%' THEN 1 ELSE 0 END),
        'missing_12c_hash_accounts' VALUE SUM(CASE WHEN authentication_type = 'PASSWORD' AND (password_versions IS NULL OR password_versions NOT LIKE '%12C%') THEN 1 ELSE 0 END),
        'open_sample_accounts'      VALUE SUM(CASE WHEN username IN ('SCOTT','HR','SH','OE','PM','IX','BI','ANONYMOUS','APEX_PUBLIC_USER') AND account_status NOT LIKE '%LOCKED%' THEN 1 ELSE 0 END)
      )
      FROM dba_users
    ),
    'dangerous_public_grants' VALUE (
      SELECT JSON_OBJECT(
        'count'    VALUE COUNT(*),
        'packages' VALUE JSON_ARRAYAGG(table_name RETURNING CLOB)
      )
      FROM dba_tab_privs
      WHERE grantee = 'PUBLIC'
        AND privilege = 'EXECUTE'
        AND table_name IN (
          'UTL_FILE', 'UTL_HTTP', 'UTL_TCP', 'UTL_SMTP', 'UTL_INADDR', 'UTL_MAIL',
          'DBMS_JAVA', 'DBMS_JAVA_TEST', 'DBMS_SYS_SQL', 'DBMS_BACKUP_RESTORE',
          'DBMS_EXPORT_EXTENSION', 'DBMS_SCHEDULER', 'DBMS_JOB', 'DBMS_OBFUSCATION_TOOLKIT'
        )
    ),
    'unified_auditing' VALUE (
      SELECT JSON_OBJECT(
        'pure_unified_auditing_enabled' VALUE (
          SELECT value FROM v$option WHERE parameter = 'Unified Auditing'
        ),
        'enabled_policy_count' VALUE (
          SELECT COUNT(DISTINCT policy_name) FROM audit_unified_enabled_policies
        )
      )
      FROM dual
    ),
    'tde_encryption' VALUE (
      SELECT JSON_OBJECT(
        'wallet_summary' VALUE (
          SELECT JSON_ARRAYAGG(
            JSON_OBJECT(
              'con_id'        VALUE con_id,
              'wrl_type'      VALUE wrl_type,
              'status'        VALUE status,
              'wallet_type'   VALUE wallet_type
            )
            RETURNING CLOB
          )
          FROM v$encryption_wallet
        ),
        'unencrypted_user_tablespaces' VALUE (
          SELECT COUNT(*)
            FROM dba_tablespaces
           WHERE contents = 'PERMANENT'
             AND tablespace_name NOT IN ('SYSTEM', 'SYSAUX')
             AND encrypted = 'NO'
        )
      )
      FROM dual
    ),
    'network_acl_cve_2026_71100' VALUE (
      SELECT JSON_OBJECT(
        'risky_wildcard_or_public_aces' VALUE COUNT(*)
      )
      FROM dba_host_aces
      WHERE (host = '*' OR UPPER(principal) = 'PUBLIC')
        AND UPPER(grant_type) = 'GRANT'
    ),
    'transport_posture' VALUE (
      SELECT JSON_OBJECT(
        'active_session_protocol' VALUE SYS_CONTEXT('USERENV', 'NETWORK_PROTOCOL'),
        'authentication_method'   VALUE SYS_CONTEXT('USERENV', 'AUTHENTICATION_METHOD')
      )
      FROM dual
    )
    RETURNING CLOB
  )
  PRETTY
) AS security_posture_json
FROM dual;

SPOOL OFF
SET FEEDBACK ON
SET HEADING ON
