-- ==============================================================================
-- SPDX-License-Identifier: Apache-2.0
-- Oracle 11g Release 2 (11.2.0.4) Legacy Airbag Compensating Controls
-- Maintainers: Syzygy Holdings B.V. (Standalone EU Entity)
--              Syzygy Defense, Inc. (Standalone US Entity)
-- References: CIS Oracle Database 11g R2 Benchmark
--             CVE-2012-1675 (TNS Listener Poisoning - COST Mitigation)
--             Rule 1 Zero-Data-Loss: 100% Idempotent, Zero Destructive DDL/DML
-- ==============================================================================
-- ARCHITECTURAL SAFETY NOTICE:
--   Oracle 11g R2 is in Sustaining Support and lacks Pure Unified Auditing,
--   12C SHA-512 verifiers, native SQL Firewall, and TLS 1.3 ML-KEM PQC.
--   This script deploys compensating controls ("Legacy Airbag") while planning
--   migration to Oracle 19c (19.32+) or Oracle AI Database 26ai.
--   Pair with network/sqlnet_11g_12c_compat.ora (COST + TLS 1.3 ML-KEM proxy).
-- ==============================================================================

SET ECHO ON
SET SERVEROUTPUT ON SIZE UNLIMITED
WHENEVER SQLERROR CONTINUE

PROMPT [1/6] Enforcing 11g R2 Case-Sensitive Logon & Core SPFILE Parameters...

-- ------------------------------------------------------------------------------
-- 1. Core 11g R2 Initialization Parameter Hardening
-- Forces case-sensitive passwords (SEC_CASE_SENSITIVE_LOGON=TRUE) and disables
-- legacy remote OS authentication and O7 dictionary backdoors.
-- ------------------------------------------------------------------------------
ALTER SYSTEM SET SEC_CASE_SENSITIVE_LOGON = TRUE SCOPE=BOTH;
ALTER SYSTEM SET SEC_MAX_FAILED_LOGIN_ATTEMPTS = 5 SCOPE=SPFILE;
ALTER SYSTEM SET SEC_PROTOCOL_ERROR_FURTHER_ACTION = 'DROP,10' SCOPE=SPFILE;
ALTER SYSTEM SET REMOTE_LOGIN_PASSWORDFILE = EXCLUSIVE SCOPE=SPFILE;
ALTER SYSTEM SET REMOTE_OS_AUTHENT = FALSE SCOPE=SPFILE;
ALTER SYSTEM SET O7_DICTIONARY_ACCESSIBILITY = FALSE SCOPE=SPFILE;
ALTER SYSTEM SET SQL92_SECURITY = TRUE SCOPE=SPFILE;
ALTER SYSTEM SET AUDIT_TRAIL = 'DB,EXTENDED' SCOPE=SPFILE;
ALTER SYSTEM SET AUDIT_SYS_OPERATIONS = TRUE SCOPE=SPFILE;

PROMPT [2/6] Configuring Legacy 11g Strict Password Verification Profile...

-- ------------------------------------------------------------------------------
-- 2. Strict 11g Password Profile (Idempotent - Zero Destructive Drops)
-- Enforces VERIFY_FUNCTION_11G, lockout after 5 failures, and 90-day expiry.
-- ------------------------------------------------------------------------------
DECLARE
  v_cnt NUMBER;
BEGIN
  SELECT COUNT(*) INTO v_cnt FROM dba_profiles WHERE profile = 'LEGACY_11G_AIRBAG_PROFILE';
  IF v_cnt = 0 THEN
    EXECUTE IMMEDIATE 'CREATE PROFILE LEGACY_11G_AIRBAG_PROFILE LIMIT ' ||
      'PASSWORD_VERIFY_FUNCTION VERIFY_FUNCTION_11G ' ||
      'FAILED_LOGIN_ATTEMPTS 5 ' ||
      'PASSWORD_LIFE_TIME 90 ' ||
      'PASSWORD_REUSE_TIME 365 ' ||
      'PASSWORD_REUSE_MAX 20 ' ||
      'PASSWORD_LOCK_TIME 1 ' ||
      'PASSWORD_GRACE_TIME 7 ' ||
      'SESSIONS_PER_USER 10 ' ||
      'IDLE_TIME 15';
    DBMS_OUTPUT.PUT_LINE('Created LEGACY_11G_AIRBAG_PROFILE.');
  ELSE
    EXECUTE IMMEDIATE 'ALTER PROFILE LEGACY_11G_AIRBAG_PROFILE LIMIT ' ||
      'PASSWORD_VERIFY_FUNCTION VERIFY_FUNCTION_11G ' ||
      'FAILED_LOGIN_ATTEMPTS 5 ' ||
      'PASSWORD_LIFE_TIME 90 ' ||
      'PASSWORD_REUSE_TIME 365 ' ||
      'PASSWORD_REUSE_MAX 20 ' ||
      'PASSWORD_LOCK_TIME 1 ' ||
      'PASSWORD_GRACE_TIME 7 ' ||
      'SESSIONS_PER_USER 10 ' ||
      'IDLE_TIME 15';
    DBMS_OUTPUT.PUT_LINE('Updated LEGACY_11G_AIRBAG_PROFILE.');
  END IF;
EXCEPTION
  WHEN OTHERS THEN
    DBMS_OUTPUT.PUT_LINE('Notice configuring LEGACY_11G_AIRBAG_PROFILE (ensure utlpwdmg.sql ran): ' || SQLERRM);
END;
/

ALTER PROFILE DEFAULT LIMIT
  FAILED_LOGIN_ATTEMPTS            5
  PASSWORD_LIFE_TIME               90
  PASSWORD_REUSE_TIME              365
  PASSWORD_REUSE_MAX               20
  PASSWORD_LOCK_TIME               1
  PASSWORD_GRACE_TIME              7;

PROMPT [3/6] Detecting Legacy Weak 10G DES Password Hashes & Remediation Plan...

-- ------------------------------------------------------------------------------
-- 3. Weak 10G Password Hash Detection & Remediation
-- Accounts containing '10G' in DBA_USERS.PASSWORD_VERSIONS retain case-insensitive
-- DES hashes vulnerable to offline GPU cracking. Flag every affected user and
-- print non-destructive password rotation commands.
-- ------------------------------------------------------------------------------
DECLARE
  v_weak_count NUMBER := 0;
BEGIN
  DBMS_OUTPUT.PUT_LINE('--- Scanning DBA_USERS for weak 10G DES password verifiers ---');
  FOR u IN (
    SELECT username, account_status, password_versions
      FROM dba_users
     WHERE password_versions LIKE '%10G%'
     ORDER BY username
  ) LOOP
    v_weak_count := v_weak_count + 1;
    DBMS_OUTPUT.PUT_LINE(
      '[FINDING: 10G HASH] User=' || u.username ||
      ' Status=' || u.account_status ||
      ' Versions=' || u.password_versions ||
      ' -> Remediation: Set SQLNET.ALLOWED_LOGON_VERSION=11 in sqlnet.ora and run: ' ||
      'ALTER USER ' || DBMS_ASSERT.ENQUOTE_NAME(u.username, FALSE) || ' PASSWORD EXPIRE;'
    );
  END LOOP;

  IF v_weak_count = 0 THEN
    DBMS_OUTPUT.PUT_LINE('PASS: Zero accounts contain weak 10G password verifiers.');
  ELSE
    DBMS_OUTPUT.PUT_LINE('ACTION REQUIRED: ' || v_weak_count || ' accounts retain 10G hashes. Rotate passwords immediately after raising SQLNET.ALLOWED_LOGON_VERSION.');
  END IF;
END;
/

PROMPT [4/6] Enabling 11g R2 Traditional AUDIT Compensating Statements...

-- ------------------------------------------------------------------------------
-- 4. Traditional AUDIT Statements (Compensating for absence of Unified Auditing)
-- Captures authentication events, privilege escalations, DDL changes, DB links,
-- and failed access attempts into SYS.AUD$ (AUDIT_TRAIL='DB,EXTENDED').
-- ------------------------------------------------------------------------------
AUDIT SESSION WHENEVER NOT SUCCESSFUL;
AUDIT SESSION WHENEVER SUCCESSFUL;
AUDIT SYSTEM GRANT BY ACCESS;
AUDIT ROLE BY ACCESS;
AUDIT USER BY ACCESS;
AUDIT ALTER SYSTEM BY ACCESS;
AUDIT PROFILE BY ACCESS;
AUDIT DATABASE LINK BY ACCESS;
AUDIT PUBLIC SYNONYM BY ACCESS;
AUDIT PUBLIC DATABASE LINK BY ACCESS;
AUDIT AUDIT SYSTEM BY ACCESS;
AUDIT SYSTEM AUDIT BY ACCESS;
AUDIT CREATE ANY TRIGGER BY ACCESS;
AUDIT ALTER ANY TRIGGER BY ACCESS;
AUDIT DROP ANY TRIGGER BY ACCESS;
AUDIT ALTER ANY TABLE BY ACCESS;
AUDIT GRANT ANY PRIVILEGE BY ACCESS;
AUDIT GRANT ANY ROLE BY ACCESS;
AUDIT SELECT ANY DICTIONARY BY ACCESS;

PROMPT [5/6] Bulk Revoking Dangerous Packages from PUBLIC & Locking Dormant Accounts...

-- ------------------------------------------------------------------------------
-- 5A. Revoke Dangerous Package Execution from PUBLIC
-- Eliminates 11g privilege escalation & out-of-band exfiltration vectors
-- including UTL_FILE, UTL_HTTP, UTL_TCP, UTL_SMTP, DBMS_JAVA, DBMS_EXPORT_EXTENSION.
-- ------------------------------------------------------------------------------
DECLARE
  TYPE t_pkg_list IS TABLE OF VARCHAR2(64);
  v_pkgs t_pkg_list := t_pkg_list(
    'UTL_FILE',
    'UTL_HTTP',
    'UTL_TCP',
    'UTL_SMTP',
    'UTL_INADDR',
    'UTL_MAIL',
    'DBMS_JAVA',
    'DBMS_JAVA_TEST',
    'DBMS_JOB',
    'DBMS_SCHEDULER',
    'DBMS_LOB',
    'DBMS_RANDOM',
    'DBMS_OBFUSCATION_TOOLKIT',
    'DBMS_SQL',
    'DBMS_SYS_SQL',
    'DBMS_BACKUP_RESTORE',
    'DBMS_XMLGEN',
    'DBMS_XMLQUERY',
    'DBMS_ADVISOR',
    'DBMS_EXPORT_EXTENSION'
  );
BEGIN
  FOR i IN 1..v_pkgs.COUNT LOOP
    BEGIN
      EXECUTE IMMEDIATE 'REVOKE EXECUTE ON ' || DBMS_ASSERT.ENQUOTE_NAME(v_pkgs(i), FALSE) || ' FROM PUBLIC';
      DBMS_OUTPUT.PUT_LINE('Revoked EXECUTE on ' || v_pkgs(i) || ' from PUBLIC.');
    EXCEPTION
      WHEN OTHERS THEN
        IF SQLCODE IN (-1927, -4042) THEN
          DBMS_OUTPUT.PUT_LINE('Package ' || v_pkgs(i) || ' already revoked or absent.');
        ELSE
          DBMS_OUTPUT.PUT_LINE('Notice revoking ' || v_pkgs(i) || ': ' || SQLERRM);
        END IF;
    END;
  END LOOP;
END;
/

-- ------------------------------------------------------------------------------
-- 5B. Lock and Expire Dormant & Pre-Seeded Sample Accounts
-- ------------------------------------------------------------------------------
DECLARE
  TYPE t_user_list IS TABLE OF VARCHAR2(64);
  v_users t_user_list := t_user_list(
    'SCOTT', 'HR', 'SH', 'OE', 'PM', 'IX', 'BI',
    'OUTLN', 'DIP', 'ORACLE_OCM', 'ANONYMOUS', 'XDB', 'XS$NULL',
    'CTXSYS', 'MDSYS', 'ORDDATA', 'ORDPLUGINS', 'SI_INFORMTN_SCHEMA',
    'OLAPSYS', 'WMSYS', 'MDDATA', 'SPATIAL_CSW_ADMIN_USR', 'SPATIAL_WFS_ADMIN_USR',
    'APEX_PUBLIC_USER', 'FLOWS_FILES', 'EXFSYS', 'OWBSYS', 'MGMT_VIEW', 'DBSNMP'
  );
  v_open NUMBER;
BEGIN
  FOR i IN 1..v_users.COUNT LOOP
    SELECT COUNT(*) INTO v_open FROM dba_users
     WHERE username = v_users(i) AND account_status NOT LIKE '%LOCKED%';
    IF v_open > 0 THEN
      BEGIN
        EXECUTE IMMEDIATE 'ALTER USER ' || DBMS_ASSERT.ENQUOTE_NAME(v_users(i), FALSE) || ' ACCOUNT LOCK PASSWORD EXPIRE';
        DBMS_OUTPUT.PUT_LINE('Locked dormant/sample account: ' || v_users(i));
      EXCEPTION
        WHEN OTHERS THEN
          DBMS_OUTPUT.PUT_LINE('Notice locking ' || v_users(i) || ': ' || SQLERRM);
      END;
    END IF;
  END LOOP;
END;
/

PROMPT [6/6] Verifying CVE-2012-1675 (TNS Poisoning) COST Registration Posture...

-- ------------------------------------------------------------------------------
-- 6. CVE-2012-1675 (TNS Listener Poisoning) Class of Secure Transport (COST) Notes
-- Because Oracle 11g R2 predates native 12c VNCR defaults, DBAs MUST enforce
-- COST in listener.ora (see network/sqlnet_11g_12c_compat.ora):
--   SECURE_REGISTER_LISTENER = (IPC)
--   SECURE_CONTROL_LISTENER  = (IPC)
--   ADMIN_RESTRICTIONS_LISTENER = ON
-- And configure LOCAL_LISTENER strictly to the local IPC/loopback endpoint:
--   ALTER SYSTEM SET LOCAL_LISTENER='(ADDRESS=(PROTOCOL=IPC)(KEY=EXTPROC1521))' SCOPE=BOTH;
-- Additionally, terminate external PQC TLS 1.3 (ML-KEM) at a perimeter reverse
-- proxy forwarding strictly over loopback to isolate 11g R2 from WAN exposure.
-- ------------------------------------------------------------------------------
SELECT name, value
  FROM v$parameter
 WHERE name IN ('local_listener', 'remote_listener', 'sec_case_sensitive_logon', 'audit_trail')
 ORDER BY name;

PROMPT Oracle 11g R2 Legacy Airbag Compensating Hardening Complete.
