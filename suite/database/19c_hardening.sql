-- ==============================================================================
-- SPDX-License-Identifier: Apache-2.0
-- Oracle 19c Enterprise Hardening & Defense Baseline
-- Production Security Standard: Oracle Database 19c (Long-Term Support / 19.32+)
-- Maintainers: Syzygy Holdings B.V. (Standalone EU Entity)
--              Syzygy Defense, Inc. (Standalone US Entity)
-- References: CIS Oracle Database 19c Benchmark v2.0.0
--             DISA Oracle 19c Database Security Technical Implementation Guide (STIG)
--             Oracle 19.32 Next-Gen Cryptographic Provider (FIPS 140-3 / PQC TLS 1.3)
--             CVE-2026-71100 Network Access Control Audit
-- ==============================================================================

SET ECHO ON
SET SERVEROUTPUT ON SIZE UNLIMITED
WHENEVER SQLERROR CONTINUE

PROMPT [1/8] Configuring Strict Password Verification Profile...

-- ------------------------------------------------------------------------------
-- 1. Strict Password Verification Profile (CIS Sec 2.1 - 2.6)
-- Enforces ORA12C_STRICT_VERIFY_FUNCTION complexity, 90-day expiration,
-- lockouts after 5 consecutive failures, and strict history reuse rules.
-- ------------------------------------------------------------------------------
DECLARE
  v_profile_exists NUMBER;
BEGIN
  SELECT COUNT(*) INTO v_profile_exists FROM dba_profiles WHERE profile = 'SECURE_APP_PROFILE';
  IF v_profile_exists > 0 THEN
    EXECUTE IMMEDIATE 'DROP PROFILE SECURE_APP_PROFILE CASCADE';
  END IF;
END;
/

CREATE PROFILE SECURE_APP_PROFILE LIMIT
  PASSWORD_VERIFY_FUNCTION         ORA12C_STRICT_VERIFY_FUNCTION
  FAILED_LOGIN_ATTEMPTS            5
  PASSWORD_LIFE_TIME               90
  PASSWORD_REUSE_TIME              365
  PASSWORD_REUSE_MAX               20
  PASSWORD_LOCK_TIME               1
  PASSWORD_GRACE_TIME              7
  INACTIVE_ACCOUNT_TIME            90
  SESSIONS_PER_USER                10
  IDLE_TIME                        15
  CONNECT_TIME                     480;

-- Apply password verification to DEFAULT profile
ALTER PROFILE DEFAULT LIMIT
  PASSWORD_VERIFY_FUNCTION         ORA12C_STRICT_VERIFY_FUNCTION
  FAILED_LOGIN_ATTEMPTS            5
  PASSWORD_LIFE_TIME               90
  PASSWORD_REUSE_TIME              365
  PASSWORD_REUSE_MAX               20
  PASSWORD_LOCK_TIME               1
  PASSWORD_GRACE_TIME              7
  INACTIVE_ACCOUNT_TIME            90;

PROMPT [2/6] Locking Dormant and Default Sample Schemas...

-- ------------------------------------------------------------------------------
-- 2. Lock and Expire Default Sample & Dormant Administrative Accounts (CIS Sec 1.1)
-- Prevents credential guessing on pre-seeded accounts.
-- ------------------------------------------------------------------------------
DECLARE
  TYPE t_usernames IS TABLE OF VARCHAR2(64);
  v_default_users t_usernames := t_usernames(
    'SCOTT', 'HR', 'SH', 'OE', 'PM', 'IX', 'BI',
    'APEX_PUBLIC_USER', 'APEX_INSTANCE_ADMIN_USER',
    'ORACLE_OCM', 'ANONYMOUS', 'XDB', 'XS$NULL',
    'OUTLN', 'MDDATA', 'SPATIAL_CSW_ADMIN_USR', 'SPATIAL_WFS_ADMIN_USR',
    'CTXSYS', 'ORDDATA', 'ORDPLUGINS', 'SI_INFORMTN_SCHEMA',
    'MDSYS', 'OLAPSYS', 'WMSYS', 'DIP', 'REMOTE_SCHEDULER_AGENT',
    'GSMCATUSER', 'GSMUSER', 'GSMROOTUSER', 'OJVMSYS'
  );
  v_user_count NUMBER;
BEGIN
  FOR i IN 1..v_default_users.COUNT LOOP
    SELECT COUNT(*) INTO v_user_count FROM dba_users 
     WHERE username = v_default_users(i) AND account_status NOT LIKE '%LOCKED%';
    IF v_user_count > 0 THEN
      BEGIN
        EXECUTE IMMEDIATE 'ALTER USER ' || DBMS_ASSERT.ENQUOTE_NAME(v_default_users(i), FALSE) || ' ACCOUNT LOCK PASSWORD EXPIRE';
        DBMS_OUTPUT.PUT_LINE('Locked and expired default account: ' || v_default_users(i));
      EXCEPTION
        WHEN OTHERS THEN
          DBMS_OUTPUT.PUT_LINE('Error locking ' || v_default_users(i) || ': ' || SQLERRM);
      END;
    END IF;
  END LOOP;
END;
/

PROMPT [3/6] Bulk Revoking Dangerous Network, File, and Java Packages from PUBLIC...

-- ------------------------------------------------------------------------------
-- 3. Revoke Dangerous Package Execution from PUBLIC (CIS Sec 5.1.1 - 5.1.18)
-- Prevents unprivileged users from initiating out-of-band network exfiltration,
-- OS file operations, or executing JVM arbitrary bytecode.
-- ------------------------------------------------------------------------------
DECLARE
  TYPE t_dangerous_packages IS TABLE OF VARCHAR2(64);
  v_packages t_dangerous_packages := t_dangerous_packages(
    'UTL_FILE',
    'UTL_HTTP',
    'UTL_TCP',
    'UTL_SMTP',
    'UTL_INADDR',
    'UTL_MAIL',
    'DBMS_JAVA',
    'DBMS_JAVA_TEST',
    'DBMS_JAVA_COMPILER',
    'DBMS_JOB',
    'DBMS_SCHEDULER',
    'DBMS_LOB',
    'DBMS_XMLGEN',
    'DBMS_XMLQUERY',
    'DBMS_OBFUSCATION_TOOLKIT',
    'DBMS_RANDOM',
    'DBMS_SQL',
    'DBMS_BACKUP_RESTORE',
    'DBMS_SYS_SQL',
    'DBMS_REPCAT_SQL_UTL'
  );
BEGIN
  FOR i IN 1..v_packages.COUNT LOOP
    BEGIN
      EXECUTE IMMEDIATE 'REVOKE EXECUTE ON ' || DBMS_ASSERT.ENQUOTE_NAME(v_packages(i), FALSE) || ' FROM PUBLIC';
      DBMS_OUTPUT.PUT_LINE('Successfully revoked execute on ' || v_packages(i) || ' from PUBLIC');
    EXCEPTION
      WHEN OTHERS THEN
        -- ORA-01927: cannot REVOKE privileges you did not grant / not granted
        IF SQLCODE IN (-1927, -4042) THEN
          DBMS_OUTPUT.PUT_LINE('Package ' || v_packages(i) || ' already revoked or not found in catalog.');
        ELSE
          DBMS_OUTPUT.PUT_LINE('Warning on ' || v_packages(i) || ': ' || SQLERRM);
        END IF;
    END;
  END LOOP;
END;
/

PROMPT [4/6] Initializing Pure Unified Auditing Policies...

-- ------------------------------------------------------------------------------
-- 4. Pure Unified Auditing Architecture (CIS Sec 3.1 - 3.8)
-- Replaces legacy AUD$ tables with high-performance memory-buffered Unified Auditing.
-- ------------------------------------------------------------------------------

-- Ensure audit policies are re-created idempotently
DECLARE
  PROCEDURE drop_policy_if_exists(p_pol VARCHAR2) IS
    v_cnt NUMBER;
  BEGIN
    SELECT COUNT(*) INTO v_cnt FROM audit_unified_policies WHERE policy_name = p_pol;
    IF v_cnt > 0 THEN
      EXECUTE IMMEDIATE 'NOAUDIT POLICY ' || p_pol;
      EXECUTE IMMEDIATE 'DROP AUDIT POLICY ' || p_pol;
    END IF;
  EXCEPTION
    WHEN OTHERS THEN NULL;
  END;
BEGIN
  drop_policy_if_exists('SEC_LOGON_AUDIT_POLICY');
  drop_policy_if_exists('SEC_PRIVILEGE_AUDIT_POLICY');
  drop_policy_if_exists('SEC_DATA_DICT_AUDIT_POLICY');
  drop_policy_if_exists('SEC_SCHEMA_DEF_AUDIT_POLICY');
END;
/

-- Policy 1: Logon and Authentication Auditing
CREATE AUDIT POLICY SEC_LOGON_AUDIT_POLICY
  ACTIONS LOGON, LOGOFF;

-- Policy 2: User, Role, and Privilege Management Auditing
CREATE AUDIT POLICY SEC_PRIVILEGE_AUDIT_POLICY
  ACTIONS GRANT, REVOKE, ALTER SYSTEM, ALTER USER, CREATE USER, DROP USER, CREATE ROLE, DROP ROLE;

-- Policy 3: Data Dictionary Access Auditing
CREATE AUDIT POLICY SEC_DATA_DICT_AUDIT_POLICY
  ACTIONS 
    SELECT ON sys.user$,
    SELECT ON sys.user_history$,
    SELECT ON sys.link$;

-- Policy 4: Schema Definition & Code Tampering Auditing
CREATE AUDIT POLICY SEC_SCHEMA_DEF_AUDIT_POLICY
  ACTIONS 
    CREATE TABLE, ALTER TABLE, DROP TABLE,
    CREATE TRIGGER, ALTER TRIGGER, DROP TRIGGER,
    CREATE PROCEDURE, ALTER PROCEDURE, DROP PROCEDURE;

-- Enable Policies Globally
AUDIT POLICY SEC_LOGON_AUDIT_POLICY;
AUDIT POLICY SEC_PRIVILEGE_AUDIT_POLICY;
AUDIT POLICY SEC_DATA_DICT_AUDIT_POLICY;
AUDIT POLICY SEC_SCHEMA_DEF_AUDIT_POLICY;

-- Initialize Unified Audit Trail Retention and Purge Configuration (365-day retention)
BEGIN
  DBMS_AUDIT_MGMT.INIT_CLEANUP(
    audit_trail_type         => DBMS_AUDIT_MGMT.AUDIT_TRAIL_UNIFIED,
    default_cleanup_interval => 24
  );
  DBMS_AUDIT_MGMT.SET_AUDIT_TRAIL_RETENTION_VALUE(
    audit_trail_type  => DBMS_AUDIT_MGMT.AUDIT_TRAIL_UNIFIED,
    retention_value   => 365
  );
EXCEPTION
  WHEN OTHERS THEN
    DBMS_OUTPUT.PUT_LINE('Unified audit cleanup init notice: ' || SQLERRM);
END;
/

PROMPT [5/8] Enforcing Core Database Initialization Hardening Parameters...

-- ------------------------------------------------------------------------------
-- 5. SPFILE Parameter Hardening (CIS Oracle 19c v2.0.0 Sec 1.2, 1.3, 1.4, 1.8)
-- ------------------------------------------------------------------------------
ALTER SYSTEM SET REMOTE_LOGIN_PASSWORDFILE = EXCLUSIVE SCOPE=SPFILE;
ALTER SYSTEM SET REMOTE_OS_AUTHENT = FALSE SCOPE=SPFILE;
ALTER SYSTEM SET O7_DICTIONARY_ACCESSIBILITY = FALSE SCOPE=SPFILE;
ALTER SYSTEM SET SEC_CASE_SENSITIVE_LOGON = TRUE SCOPE=SPFILE;
ALTER SYSTEM SET SEC_MAX_FAILED_LOGIN_ATTEMPTS = 5 SCOPE=SPFILE;
ALTER SYSTEM SET SEC_PROTOCOL_ERROR_FURTHER_ACTION = 'DROP,10' SCOPE=SPFILE;
ALTER SYSTEM SET SQL92_SECURITY = TRUE SCOPE=SPFILE;
ALTER SYSTEM SET AUDIT_TRAIL = 'NONE' SCOPE=SPFILE;

PROMPT [6/8] Verifying Oracle 19.32 Next-Gen Cryptographic Provider & FIPS 140-3 Readiness...

-- ------------------------------------------------------------------------------
-- 6. Oracle 19.32 Next-Gen Cryptographic Provider & FIPS 140-3 Readiness
-- Oracle 19c Release Update 19.32+ integrates the Next-Gen Cryptographic Provider
-- supporting FIPS 140-3 validation and native PQC TLS 1.3 (ML-KEM hybrid groups).
-- Enforce mandatory tablespace encryption, modern WALLET_ROOT hierarchy, and
-- audit patch level + DBFIPS_140 readiness.
-- ------------------------------------------------------------------------------
ALTER SYSTEM SET ENCRYPT_NEW_TABLESPACES = ALWAYS SCOPE=BOTH;
ALTER SYSTEM SET DBFIPS_140 = TRUE SCOPE=SPFILE;

DECLARE
  v_version      VARCHAR2(64);
  v_wallet_root  VARCHAR2(512);
  v_tde_config   VARCHAR2(512);
  v_fips         VARCHAR2(64);
BEGIN
  SELECT version_full INTO v_version FROM v$instance;
  SELECT value INTO v_wallet_root FROM v$parameter WHERE name = 'wallet_root';
  SELECT value INTO v_tde_config FROM v$parameter WHERE name = 'tde_configuration';
  SELECT value INTO v_fips FROM v$parameter WHERE name = 'dbfips_140';

  DBMS_OUTPUT.PUT_LINE('Oracle 19c Full Version (19.32+ required for Next-Gen Crypto Provider): ' || v_version);
  DBMS_OUTPUT.PUT_LINE('WALLET_ROOT       : ' || NVL(v_wallet_root, 'NOT SET - configure WALLET_ROOT instead of deprecated ENCRYPTION_WALLET_LOCATION'));
  DBMS_OUTPUT.PUT_LINE('TDE_CONFIGURATION : ' || NVL(v_tde_config, 'NOT SET'));
  DBMS_OUTPUT.PUT_LINE('DBFIPS_140        : ' || NVL(v_fips, 'FALSE'));
  DBMS_OUTPUT.PUT_LINE('NOTE: In RAC clusters, perform a rolling instance + SCAN listener restart after activating 19.32 Next-Gen Cryptographic Provider (see cloud-topologies/rac-dataguard-hybrid-scif.md).');
EXCEPTION
  WHEN OTHERS THEN
    DBMS_OUTPUT.PUT_LINE('19.32 cryptographic readiness probe notice: ' || SQLERRM);
END;
/

SELECT patch_id, patch_type, action, status, description
  FROM dba_registry_sqlpatch
 WHERE status = 'SUCCESS'
 ORDER BY action_time DESC
 FETCH FIRST 5 ROWS ONLY;

PROMPT [7/8] Executing CVE-2026-71100 Network Access & Host ACL Audit Block...

-- ------------------------------------------------------------------------------
-- 7. CVE-2026-71100 Network Access Control & Wildcard ACL Audit Block
-- Audits DBA_HOST_ACES, DBA_WALLET_ACES, and listener/dispatcher parameters to
-- identify overly permissive network egress ACLs (wildcard '*' hosts or PUBLIC
-- grants) and unauthenticated network entry surfaces implicated in CVE-2026-71100.
-- ------------------------------------------------------------------------------
DECLARE
  v_risky_aces NUMBER := 0;
BEGIN
  DBMS_OUTPUT.PUT_LINE('--- CVE-2026-71100 Audit: Scanning DBA_HOST_ACES for wildcard or PUBLIC grants ---');
  FOR r IN (
    SELECT host, lower_port, upper_port, principal, privilege, grant_type
      FROM dba_host_aces
     WHERE (host = '*' OR UPPER(principal) = 'PUBLIC')
       AND UPPER(grant_type) = 'GRANT'
  ) LOOP
    v_risky_aces := v_risky_aces + 1;
    DBMS_OUTPUT.PUT_LINE(
      '[CVE-2026-71100 FINDING] Risky Host ACE: HOST=' || r.host ||
      ' PORTS=' || NVL(TO_CHAR(r.lower_port), '*') || '-' || NVL(TO_CHAR(r.upper_port), '*') ||
      ' PRINCIPAL=' || r.principal || ' PRIV=' || r.privilege ||
      ' -> Remediate via DBMS_NETWORK_ACL_ADMIN.REMOVE_HOST_ACE.'
    );
  END LOOP;

  IF v_risky_aces = 0 THEN
    DBMS_OUTPUT.PUT_LINE('PASS: Zero wildcard (*) or PUBLIC outbound host ACEs detected.');
  ELSE
    DBMS_OUTPUT.PUT_LINE('ACTION REQUIRED: ' || v_risky_aces || ' overly permissive network ACEs flagged under CVE-2026-71100 audit.');
  END IF;
EXCEPTION
  WHEN OTHERS THEN
    DBMS_OUTPUT.PUT_LINE('CVE-2026-71100 ACL audit notice: ' || SQLERRM);
END;
/

SELECT name, value
  FROM v$parameter
 WHERE name IN ('local_listener', 'remote_listener', 'dispatchers', 'shared_servers')
 ORDER BY name;

PROMPT [8/8] Oracle 19c Hardening Baseline (CIS v2.0.0 + 19.32 PQC/FIPS + CVE-2026-71100) Complete.
