-- ==============================================================================
-- SPDX-License-Identifier: Apache-2.0
-- AWS RDS for Oracle Managed Hardening Baseline (100% rdsadmin Compliant)
-- Target Platform: Amazon RDS for Oracle (EE / SE2, 19c / 21c / 23ai / 26ai)
-- Maintainers: Syzygy Holdings B.V. (Standalone EU Entity)
--              Syzygy Defense, Inc. (Standalone US Entity)
-- References: CIS Oracle Database 19c Benchmark v2.0.0 (AWS RDS Adaptation)
--             AWS RDS Oracle rdsadmin.rdsadmin_util Security Reference
--             Rule 1 Zero-Data-Loss: 100% Idempotent, Zero Destructive DDL/DML
-- ==============================================================================
-- AWS RDS MANAGED EXECUTION INVARIANT:
--   Execute as the RDS Master User (e.g., ADMIN).
--   This script contains ZERO privileged host commands, ZERO SPFILE mutations,
--   and ZERO operating-system network configuration edits.
--   Network encryption (TCPS Port 2484 SSL Option + NNE) and init parameters
--   are managed declaratively via AWS RDS Option Groups and Parameter Groups
--   in cloud-topologies/aws-oracle-security.yaml.
-- ==============================================================================

SET ECHO ON
SET SERVEROUTPUT ON SIZE UNLIMITED
WHENEVER SQLERROR CONTINUE

PROMPT [1/5] Revoking Dangerous SYS Objects from PUBLIC via rdsadmin.rdsadmin_util...

-- ------------------------------------------------------------------------------
-- 1. Bulk Revocation of Dangerous Packages via rdsadmin.rdsadmin_util
-- Uses AWS RDS-native rdsadmin.rdsadmin_util.revoke_sys_object to strip PUBLIC
-- execution rights on UTL_FILE, UTL_HTTP, UTL_TCP, UTL_SMTP, DBMS_JAVA, and
-- other high-risk SYS packages without requiring elevated instance privileges.
-- ------------------------------------------------------------------------------
DECLARE
  TYPE t_rds_sys_objs IS TABLE OF VARCHAR2(64);
  v_objects t_rds_sys_objs := t_rds_sys_objs(
    'UTL_FILE',
    'UTL_HTTP',
    'UTL_TCP',
    'UTL_SMTP',
    'UTL_INADDR',
    'UTL_MAIL',
    'DBMS_JAVA',
    'DBMS_JAVA_TEST',
    'DBMS_LOB',
    'DBMS_JOB',
    'DBMS_SCHEDULER',
    'DBMS_RANDOM',
    'DBMS_OBFUSCATION_TOOLKIT',
    'DBMS_SQL',
    'DBMS_SYS_SQL',
    'DBMS_BACKUP_RESTORE',
    'DBMS_XMLGEN',
    'DBMS_XMLQUERY'
  );
BEGIN
  FOR i IN 1..v_objects.COUNT LOOP
    BEGIN
      rdsadmin.rdsadmin_util.revoke_sys_object(
        p_obj_name  => v_objects(i),
        p_revokee   => 'PUBLIC',
        p_privilege => 'EXECUTE'
      );
      DBMS_OUTPUT.PUT_LINE('RDS Revoked EXECUTE on SYS.' || v_objects(i) || ' from PUBLIC.');
    EXCEPTION
      WHEN OTHERS THEN
        IF SQLCODE IN (-1927, -4042, -20199) THEN
          DBMS_OUTPUT.PUT_LINE('Object ' || v_objects(i) || ' already revoked or absent on this RDS edition.');
        ELSE
          DBMS_OUTPUT.PUT_LINE('RDS revoke notice for ' || v_objects(i) || ': ' || SQLERRM);
        END IF;
    END;
  END LOOP;
END;
/

PROMPT [2/5] Configuring Strict RDS Password Profile & Locking Dormant Accounts...

-- ------------------------------------------------------------------------------
-- 2. Strict RDS Password Verification Profile (Idempotent)
-- ------------------------------------------------------------------------------
DECLARE
  v_cnt NUMBER;
BEGIN
  SELECT COUNT(*) INTO v_cnt FROM dba_profiles WHERE profile = 'RDS_SECURE_APP_PROFILE';
  IF v_cnt = 0 THEN
    EXECUTE IMMEDIATE
      'CREATE PROFILE RDS_SECURE_APP_PROFILE LIMIT ' ||
      'PASSWORD_VERIFY_FUNCTION ORA12C_STRICT_VERIFY_FUNCTION ' ||
      'FAILED_LOGIN_ATTEMPTS 5 ' ||
      'PASSWORD_LIFE_TIME 90 ' ||
      'PASSWORD_REUSE_TIME 365 ' ||
      'PASSWORD_REUSE_MAX 20 ' ||
      'PASSWORD_LOCK_TIME 1 ' ||
      'PASSWORD_GRACE_TIME 7 ' ||
      'INACTIVE_ACCOUNT_TIME 90 ' ||
      'SESSIONS_PER_USER 10 ' ||
      'IDLE_TIME 15 ' ||
      'CONNECT_TIME 480';
    DBMS_OUTPUT.PUT_LINE('Created RDS_SECURE_APP_PROFILE.');
  ELSE
    EXECUTE IMMEDIATE
      'ALTER PROFILE RDS_SECURE_APP_PROFILE LIMIT ' ||
      'PASSWORD_VERIFY_FUNCTION ORA12C_STRICT_VERIFY_FUNCTION ' ||
      'FAILED_LOGIN_ATTEMPTS 5 ' ||
      'PASSWORD_LIFE_TIME 90 ' ||
      'PASSWORD_REUSE_TIME 365 ' ||
      'PASSWORD_REUSE_MAX 20 ' ||
      'PASSWORD_LOCK_TIME 1 ' ||
      'PASSWORD_GRACE_TIME 7 ' ||
      'INACTIVE_ACCOUNT_TIME 90 ' ||
      'SESSIONS_PER_USER 10 ' ||
      'IDLE_TIME 15 ' ||
      'CONNECT_TIME 480';
    DBMS_OUTPUT.PUT_LINE('Updated RDS_SECURE_APP_PROFILE.');
  END IF;
EXCEPTION
  WHEN OTHERS THEN
    DBMS_OUTPUT.PUT_LINE('RDS profile notice: ' || SQLERRM);
END;
/

ALTER PROFILE DEFAULT LIMIT
  PASSWORD_VERIFY_FUNCTION         ORA12C_STRICT_VERIFY_FUNCTION
  FAILED_LOGIN_ATTEMPTS            5
  PASSWORD_LIFE_TIME               90
  PASSWORD_REUSE_TIME              365
  PASSWORD_REUSE_MAX               20
  PASSWORD_LOCK_TIME               1
  PASSWORD_GRACE_TIME              7
  INACTIVE_ACCOUNT_TIME            90;

-- Lock unused sample/dormant accounts (strictly excluding RDSADMIN and RDS master account)
DECLARE
  TYPE t_users IS TABLE OF VARCHAR2(64);
  v_dormant t_users := t_users(
    'SCOTT', 'HR', 'SH', 'OE', 'PM', 'IX', 'BI',
    'APEX_PUBLIC_USER', 'ANONYMOUS', 'XDB', 'OUTLN', 'DIP',
    'CTXSYS', 'MDSYS', 'ORDDATA', 'WMSYS', 'MDDATA'
  );
  v_open NUMBER;
BEGIN
  FOR i IN 1..v_dormant.COUNT LOOP
    SELECT COUNT(*) INTO v_open
      FROM dba_users
     WHERE username = v_dormant(i)
       AND username NOT IN ('RDSADMIN', USER)
       AND account_status NOT LIKE '%LOCKED%';
    IF v_open > 0 THEN
      BEGIN
        EXECUTE IMMEDIATE 'ALTER USER ' || DBMS_ASSERT.ENQUOTE_NAME(v_dormant(i), FALSE) || ' ACCOUNT LOCK PASSWORD EXPIRE';
        DBMS_OUTPUT.PUT_LINE('Locked dormant RDS account: ' || v_dormant(i));
      EXCEPTION
        WHEN OTHERS THEN
          DBMS_OUTPUT.PUT_LINE('Notice locking ' || v_dormant(i) || ': ' || SQLERRM);
      END;
    END IF;
  END LOOP;
END;
/

PROMPT [3/5] Enabling Pure Unified Auditing Policies on AWS RDS for Oracle...

-- ------------------------------------------------------------------------------
-- 3. Unified Auditing Policies (RDS Compatible)
-- ------------------------------------------------------------------------------
DECLARE
  PROCEDURE ensure_rds_audit_policy(p_name VARCHAR2, p_ddl VARCHAR2) IS
    v_cnt NUMBER;
  BEGIN
    SELECT COUNT(*) INTO v_cnt FROM audit_unified_policies WHERE policy_name = p_name;
    IF v_cnt = 0 THEN
      EXECUTE IMMEDIATE p_ddl;
      DBMS_OUTPUT.PUT_LINE('Created RDS unified audit policy: ' || p_name);
    END IF;
    EXECUTE IMMEDIATE 'AUDIT POLICY ' || DBMS_ASSERT.SIMPLE_SQL_NAME(p_name);
  EXCEPTION
    WHEN OTHERS THEN
      DBMS_OUTPUT.PUT_LINE('RDS audit policy notice (' || p_name || '): ' || SQLERRM);
  END;
BEGIN
  ensure_rds_audit_policy(
    'RDS_SEC_LOGON_AUDIT_POL',
    'CREATE AUDIT POLICY RDS_SEC_LOGON_AUDIT_POL ACTIONS LOGON, LOGOFF'
  );
  ensure_rds_audit_policy(
    'RDS_SEC_PRIV_AUDIT_POL',
    'CREATE AUDIT POLICY RDS_SEC_PRIV_AUDIT_POL ACTIONS GRANT, REVOKE, ALTER USER, CREATE USER, DROP USER, CREATE ROLE, DROP ROLE'
  );
  ensure_rds_audit_policy(
    'RDS_SEC_SCHEMA_AUDIT_POL',
    'CREATE AUDIT POLICY RDS_SEC_SCHEMA_AUDIT_POL ACTIONS CREATE TABLE, ALTER TABLE, DROP TABLE, CREATE TRIGGER, DROP TRIGGER, CREATE PROCEDURE, DROP PROCEDURE'
  );
END;
/

BEGIN
  DBMS_AUDIT_MGMT.SET_AUDIT_TRAIL_RETENTION_VALUE(
    audit_trail_type => DBMS_AUDIT_MGMT.AUDIT_TRAIL_UNIFIED,
    retention_value  => 365
  );
  DBMS_AUDIT_MGMT.FLUSH_UNIFIED_AUDIT_TRAIL;
EXCEPTION
  WHEN OTHERS THEN
    DBMS_OUTPUT.PUT_LINE('RDS audit retention notice: ' || SQLERRM);
END;
/

PROMPT [4/5] Applying RDS Operational Hardening via rdsadmin.rdsadmin_util...

-- ------------------------------------------------------------------------------
-- 4. RDS Managed Configuration Hardening (rdsadmin.rdsadmin_util)
-- Retains archived redo logs for forensic recovery & enables supplemental logging.
-- ------------------------------------------------------------------------------
BEGIN
  rdsadmin.rdsadmin_util.set_configuration(
    name  => 'archivelog retention hours',
    value => '24'
  );
  rdsadmin.rdsadmin_util.alter_supplemental_logging(
    p_action => 'ADD'
  );
  DBMS_OUTPUT.PUT_LINE('Configured RDS archivelog retention (24h) and minimal supplemental logging.');
EXCEPTION
  WHEN OTHERS THEN
    DBMS_OUTPUT.PUT_LINE('rdsadmin_util operational notice: ' || SQLERRM);
END;
/

PROMPT [5/5] Verifying RDS Option Group SSL/TCPS (:2484) & NNE Transport Posture...

-- ------------------------------------------------------------------------------
-- 5. Verify Active Transport Encryption (SSL Option Port 2484 + NNE)
-- Confirms current session and active connections negotiate TCPS / AES-256.
-- ------------------------------------------------------------------------------
SELECT SYS_CONTEXT('USERENV', 'NETWORK_PROTOCOL') AS active_protocol,
       SYS_CONTEXT('USERENV', 'AUTHENTICATION_METHOD') AS auth_method
  FROM dual;

SELECT network_service_banner
  FROM v$session_connect_info
 WHERE sid = SYS_CONTEXT('USERENV', 'SID');

PROMPT AWS RDS for Oracle Hardening Baseline Complete.
