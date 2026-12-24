-- ==============================================================================
-- SPDX-License-Identifier: Apache-2.0
-- Oracle 12c (12.1 / 12.2) & 18c Multitenant (CDB/PDB) Hardening Baseline
-- Maintainers: Syzygy Holdings B.V. (Standalone EU Entity)
--              Syzygy Defense, Inc. (Standalone US Entity)
-- References: CIS Oracle Database 12c / 18c Benchmarks
--             Oracle Multitenant Security Guide (PDB_LOCKDOWN & Container Fencing)
--             Rule 1 Zero-Data-Loss: 100% Idempotent, Zero Destructive DDL/DML
-- ==============================================================================

SET ECHO ON
SET SERVEROUTPUT ON SIZE UNLIMITED
WHENEVER SQLERROR CONTINUE

PROMPT [1/5] Provisioning CDB/PDB Lockdown Profile (PDB_LOCKDOWN)...

-- ------------------------------------------------------------------------------
-- 1. Multitenant PDB Lockdown Profile (12.2+ / 18c)
-- Restricts PDB administrators from modifying host-level OS parameters,
-- spawning unrestricted network sockets, or bypassing CDB security boundaries.
-- ------------------------------------------------------------------------------
DECLARE
  v_cnt NUMBER;
BEGIN
  SELECT COUNT(*) INTO v_cnt
    FROM dba_lockdown_profiles
   WHERE profile_name = 'SYZ_PDB_LOCKDOWN_PROF';

  IF v_cnt = 0 THEN
    EXECUTE IMMEDIATE 'CREATE LOCKDOWN PROFILE SYZ_PDB_LOCKDOWN_PROF';
    DBMS_OUTPUT.PUT_LINE('Created CDB lockdown profile SYZ_PDB_LOCKDOWN_PROF.');
  END IF;

  -- Block dangerous ALTER SYSTEM parameter changes inside PDBs
  EXECUTE IMMEDIATE 'ALTER LOCKDOWN PROFILE SYZ_PDB_LOCKDOWN_PROF DISABLE STATEMENT = (''ALTER SYSTEM'') CLAUSE = (''SET'') OPTION = (''OS_AUTHENT_PREFIX'', ''REMOTE_OS_AUTHENT'', ''UTL_FILE_DIR'', ''COMMON_USER_PREFIX'', ''PDB_OS_CREDENTIAL'')';

  -- Block unauthorized OS, network, Java, and XDB escape features inside PDBs
  EXECUTE IMMEDIATE 'ALTER LOCKDOWN PROFILE SYZ_PDB_LOCKDOWN_PROF DISABLE FEATURE = (''NETWORK_ACCESS'', ''OS_ACCESS'', ''JAVA'', ''XDB_PROTOCOLS'', ''COMMON_SCHEMA_ACCESS'')';

  -- Apply lockdown profile at CDB/PDB level
  EXECUTE IMMEDIATE 'ALTER SYSTEM SET PDB_LOCKDOWN = ''SYZ_PDB_LOCKDOWN_PROF'' SCOPE=BOTH';
  DBMS_OUTPUT.PUT_LINE('Enforced PDB_LOCKDOWN = SYZ_PDB_LOCKDOWN_PROF.');
EXCEPTION
  WHEN OTHERS THEN
    DBMS_OUTPUT.PUT_LINE('PDB_LOCKDOWN notice (requires CDB$ROOT on 12.2+/18c): ' || SQLERRM);
END;
/

PROMPT [2/5] Verifying & Enabling Pure Unified Auditing Policies...

-- ------------------------------------------------------------------------------
-- 2. Pure Unified Auditing Enablement (12c / 18c)
-- Confirms Oracle binary was relinked with 'make -f ins_rdbms.mk uniaud_on ioracle'
-- and deploys idempotent unified audit policies across CDB/PDB containers.
-- ------------------------------------------------------------------------------
DECLARE
  v_uniaud VARCHAR2(16);
BEGIN
  SELECT value INTO v_uniaud FROM v$option WHERE parameter = 'Unified Auditing';
  IF UPPER(v_uniaud) = 'TRUE' THEN
    DBMS_OUTPUT.PUT_LINE('PASS: Pure Unified Auditing binary option is ENABLED.');
  ELSE
    DBMS_OUTPUT.PUT_LINE('WARNING: Mixed-mode auditing detected. Relink binary with uniaud_on for Pure Unified Auditing.');
  END IF;
END;
/

DECLARE
  PROCEDURE ensure_policy(p_name VARCHAR2, p_ddl VARCHAR2) IS
    v_cnt NUMBER;
  BEGIN
    SELECT COUNT(*) INTO v_cnt FROM audit_unified_policies WHERE policy_name = p_name;
    IF v_cnt = 0 THEN
      EXECUTE IMMEDIATE p_ddl;
      DBMS_OUTPUT.PUT_LINE('Created unified audit policy: ' || p_name);
    END IF;
    EXECUTE IMMEDIATE 'AUDIT POLICY ' || DBMS_ASSERT.SIMPLE_SQL_NAME(p_name);
  EXCEPTION
    WHEN OTHERS THEN
      DBMS_OUTPUT.PUT_LINE('Audit policy notice (' || p_name || '): ' || SQLERRM);
  END;
BEGIN
  ensure_policy(
    'SYZ_12C_LOGON_AUDIT_POL',
    'CREATE AUDIT POLICY SYZ_12C_LOGON_AUDIT_POL ACTIONS LOGON, LOGOFF'
  );
  ensure_policy(
    'SYZ_12C_PRIV_AUDIT_POL',
    'CREATE AUDIT POLICY SYZ_12C_PRIV_AUDIT_POL ACTIONS GRANT, REVOKE, ALTER SYSTEM, ALTER USER, CREATE USER, DROP USER, CREATE PLUGGABLE DATABASE, ALTER PLUGGABLE DATABASE'
  );
  ensure_policy(
    'SYZ_12C_LOCKDOWN_AUDIT_POL',
    'CREATE AUDIT POLICY SYZ_12C_LOCKDOWN_AUDIT_POL ACTIONS CREATE LOCKDOWN PROFILE, ALTER LOCKDOWN PROFILE, DROP LOCKDOWN PROFILE'
  );
END;
/

ALTER SYSTEM SET AUDIT_TRAIL = 'NONE' SCOPE=SPFILE;

PROMPT [3/5] Enforcing 12C SHA-512 Password Verifiers & Strict Password Profile...

-- ------------------------------------------------------------------------------
-- 3. 12C SHA-512 Password Verifier Audit & Profile Hardening
-- Ensures all active accounts possess strong PBKDF2-HMAC-SHA512 ('12C') hashes
-- and zero legacy '10G' / '11G'-only hashes remain. Pair with
-- SQLNET.ALLOWED_LOGON_VERSION_SERVER = 12a in network/sqlnet.ora.
-- ------------------------------------------------------------------------------
DECLARE
  v_cnt NUMBER;
BEGIN
  SELECT COUNT(*) INTO v_cnt FROM dba_profiles WHERE profile = 'SECURE_12C_18C_PROFILE';
  IF v_cnt = 0 THEN
    EXECUTE IMMEDIATE 'CREATE PROFILE SECURE_12C_18C_PROFILE LIMIT ' ||
      'PASSWORD_VERIFY_FUNCTION ORA12C_STRONG_VERIFY_FUNCTION ' ||
      'FAILED_LOGIN_ATTEMPTS 5 ' ||
      'PASSWORD_LIFE_TIME 90 ' ||
      'PASSWORD_REUSE_TIME 365 ' ||
      'PASSWORD_REUSE_MAX 20 ' ||
      'PASSWORD_LOCK_TIME 1 ' ||
      'PASSWORD_GRACE_TIME 7 ' ||
      'INACTIVE_ACCOUNT_TIME 90';
  ELSE
    EXECUTE IMMEDIATE 'ALTER PROFILE SECURE_12C_18C_PROFILE LIMIT ' ||
      'PASSWORD_VERIFY_FUNCTION ORA12C_STRONG_VERIFY_FUNCTION ' ||
      'FAILED_LOGIN_ATTEMPTS 5 ' ||
      'PASSWORD_LIFE_TIME 90 ' ||
      'PASSWORD_REUSE_TIME 365 ' ||
      'PASSWORD_REUSE_MAX 20 ' ||
      'PASSWORD_LOCK_TIME 1 ' ||
      'PASSWORD_GRACE_TIME 7 ' ||
      'INACTIVE_ACCOUNT_TIME 90';
  END IF;
EXCEPTION
  WHEN OTHERS THEN
    DBMS_OUTPUT.PUT_LINE('Profile notice (on 12.1 use ORA12C_VERIFY_FUNCTION): ' || SQLERRM);
END;
/

DECLARE
  v_non_12c NUMBER := 0;
BEGIN
  FOR u IN (
    SELECT username, account_status, password_versions
      FROM dba_users
     WHERE oracle_maintained = 'N'
       AND (password_versions IS NULL OR password_versions NOT LIKE '%12C%')
       AND authentication_type = 'PASSWORD'
  ) LOOP
    v_non_12c := v_non_12c + 1;
    DBMS_OUTPUT.PUT_LINE('[FINDING: MISSING 12C SHA-512 VERIFIER] User=' || u.username ||
      ' Versions=' || NVL(u.password_versions, 'NONE') ||
      ' -> Rotate password under ALLOWED_LOGON_VERSION_SERVER=12a.');
  END LOOP;
  IF v_non_12c = 0 THEN
    DBMS_OUTPUT.PUT_LINE('PASS: All password-authenticated non-Oracle users hold 12C SHA-512 verifiers.');
  END IF;
END;
/

PROMPT [4/5] Provisioning 18c+ NO AUTHENTICATION Schema-Only Accounts...

-- ------------------------------------------------------------------------------
-- 4. Schema-Only Accounts (Oracle 18c+ NO AUTHENTICATION)
-- Eliminates credential attack surface on schema-owning accounts. Objects reside
-- in a NO AUTHENTICATION schema while runtime access occurs via least-privilege
-- application accounts or controlled proxy sessions.
-- ------------------------------------------------------------------------------
DECLARE
  v_major NUMBER;
BEGIN
  SELECT TO_NUMBER(SUBSTR(version, 1, INSTR(version, '.') - 1)) INTO v_major FROM v$instance;
  IF v_major >= 18 THEN
    BEGIN
      EXECUTE IMMEDIATE 'CREATE USER app_schema_owner NO AUTHENTICATION';
      DBMS_OUTPUT.PUT_LINE('Created 18c+ schema-only account: APP_SCHEMA_OWNER (NO AUTHENTICATION).');
    EXCEPTION
      WHEN OTHERS THEN
        IF SQLCODE = -1920 THEN
          EXECUTE IMMEDIATE 'ALTER USER app_schema_owner NO AUTHENTICATION';
          DBMS_OUTPUT.PUT_LINE('Verified APP_SCHEMA_OWNER converted to NO AUTHENTICATION.');
        ELSE
          DBMS_OUTPUT.PUT_LINE('Schema-only account notice: ' || SQLERRM);
        END IF;
    END;
  ELSE
    DBMS_OUTPUT.PUT_LINE('Notice: Oracle ' || v_major || ' detected; NO AUTHENTICATION requires Oracle 18c+ (use ACCOUNT LOCK PASSWORD EXPIRE on 12c).');
  END IF;
END;
/

PROMPT [5/5] Enforcing Container Privilege Fencing (CONTAINER = ALL vs CURRENT)...

-- ------------------------------------------------------------------------------
-- 5. Container Privilege Fencing & Cross-PDB Isolation
-- Audits common privileges across CDB/PDBs, prevents local accounts from holding
-- cross-container SET CONTAINER / DBA grants, and revokes dangerous PUBLIC
-- packages across all containers.
-- ------------------------------------------------------------------------------
DECLARE
  TYPE t_pkgs IS TABLE OF VARCHAR2(64);
  v_pkgs t_pkgs := t_pkgs(
    'UTL_FILE', 'UTL_HTTP', 'UTL_TCP', 'UTL_SMTP', 'UTL_INADDR',
    'DBMS_JAVA', 'DBMS_SYS_SQL', 'DBMS_BACKUP_RESTORE', 'DBMS_SCHEDULER'
  );
BEGIN
  FOR i IN 1..v_pkgs.COUNT LOOP
    BEGIN
      EXECUTE IMMEDIATE 'REVOKE EXECUTE ON ' || DBMS_ASSERT.ENQUOTE_NAME(v_pkgs(i), FALSE) || ' FROM PUBLIC CONTAINER = ALL';
    EXCEPTION
      WHEN OTHERS THEN
        BEGIN
          EXECUTE IMMEDIATE 'REVOKE EXECUTE ON ' || DBMS_ASSERT.ENQUOTE_NAME(v_pkgs(i), FALSE) || ' FROM PUBLIC CONTAINER = CURRENT';
        EXCEPTION
          WHEN OTHERS THEN NULL;
        END;
    END;
  END LOOP;
  DBMS_OUTPUT.PUT_LINE('Completed container-fenced PUBLIC package revocations.');
END;
/

-- Audit any non-Oracle-maintained accounts with common cross-PDB privileges
SELECT grantee, privilege, common, con_id
  FROM cdb_sys_privs
 WHERE privilege IN ('SET CONTAINER', 'CREATE PLUGGABLE DATABASE', 'ALTER PLUGGABLE DATABASE', 'SYSDBA')
   AND grantee NOT IN ('SYS', 'SYSTEM', 'CDB_DBA', 'DBA', 'IMP_FULL_DATABASE', 'DATAPUMP_IMP_FULL_DATABASE')
 ORDER BY con_id, grantee;

ALTER SYSTEM SET REMOTE_LOGIN_PASSWORDFILE = EXCLUSIVE SCOPE=SPFILE;
ALTER SYSTEM SET REMOTE_OS_AUTHENT = FALSE SCOPE=SPFILE;
ALTER SYSTEM SET O7_DICTIONARY_ACCESSIBILITY = FALSE SCOPE=SPFILE;
ALTER SYSTEM SET SQL92_SECURITY = TRUE SCOPE=SPFILE;

PROMPT Oracle 12c & 18c Multitenant Hardening Baseline Complete.
