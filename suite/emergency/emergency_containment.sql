-- ==============================================================================
-- SPDX-License-Identifier: Apache-2.0
-- Oracle Emergency Phase 1 Containment Script (Hostile Takeover & Ransomware)
-- Topologies: Single Instance, Oracle RAC (GV$SESSION / INST_ID),
--             AWS RDS for Oracle (rdsadmin.rdsadmin_util.kill),
--             OCI Autonomous AI Database (ADB-S / ADB-D ADMIN Safe Mode)
-- Maintainers: Syzygy Holdings B.V. (Standalone EU Entity)
--              Syzygy Defense, Inc. (Standalone US Entity)
-- Execution Window: Immediate (< 15 Minutes from Alert)
-- Target: Halts all unauthorized execution, terminates rogue sessions,
--         and locks the TDE keystore to prevent ransomware encryption.
-- ==============================================================================

SET ECHO ON
SET SERVEROUTPUT ON SIZE UNLIMITED
WHENEVER SQLERROR CONTINUE

PROMPT =========================================================================
PROMPT [ALERT] INITIATING EMERGENCY PHASE 1 CONTAINMENT PROTOCOL
PROMPT =========================================================================

-- ------------------------------------------------------------------------------
-- Step 1: Topology Detection & Restrict Database Access (Quiesce Database)
-- Puts self-managed databases into restricted quiesce mode. On AWS RDS uses
-- rdsadmin.rdsadmin_util.restricted_session; on OCI ADB skips unsupported SYSDBA
-- quiesce and proceeds directly to ADMIN-safe session eviction + SQL Firewall.
-- ------------------------------------------------------------------------------
PROMPT [Step 1/5] Detecting topology & enabling RESTRICTED SESSION / Quiesce...
DECLARE
  v_is_rds NUMBER := 0;
  v_is_adb NUMBER := 0;
BEGIN
  SELECT COUNT(*) INTO v_is_rds FROM dba_users WHERE username = 'RDSADMIN';
  SELECT COUNT(*) INTO v_is_adb FROM dba_objects WHERE object_name = 'DBMS_CLOUD_ADMIN' AND object_type = 'PACKAGE';

  IF v_is_rds > 0 THEN
    DBMS_OUTPUT.PUT_LINE('[TOPOLOGY: AWS RDS FOR ORACLE] Engaging RDS restricted session mode...');
    BEGIN
      EXECUTE IMMEDIATE 'BEGIN rdsadmin.rdsadmin_util.restricted_session(p_enable => TRUE); END;';
      DBMS_OUTPUT.PUT_LINE('RDS restricted session enabled via rdsadmin.rdsadmin_util.');
    EXCEPTION WHEN OTHERS THEN
      DBMS_OUTPUT.PUT_LINE('RDS restricted session notice: ' || SQLERRM);
    END;
  ELSIF v_is_adb > 0 THEN
    DBMS_OUTPUT.PUT_LINE('[TOPOLOGY: OCI AUTONOMOUS DB (ADMIN)] Proceeding with ADMIN-safe containment (SYSDBA quiesce skipped by design).');
  ELSE
    -- Self-managed Single Instance / RAC / Exadata
    BEGIN
      EXECUTE IMMEDIATE 'ALTER SYSTEM ENABLE RESTRICTED SESSION';
      DBMS_OUTPUT.PUT_LINE('Restricted session mode enabled.');
    EXCEPTION WHEN OTHERS THEN
      DBMS_OUTPUT.PUT_LINE('Notice enabling restricted session: ' || SQLERRM);
    END;

    -- Ensure Resource Manager is enabled so QUIESCE RESTRICTED succeeds
    BEGIN
      EXECUTE IMMEDIATE 'ALTER SYSTEM SET RESOURCE_MANAGER_PLAN = ''DEFAULT_PLAN''';
    EXCEPTION WHEN OTHERS THEN NULL;
    END;

    -- Attempt database quiesce
    BEGIN
      EXECUTE IMMEDIATE 'ALTER SYSTEM QUIESCE RESTRICTED';
      DBMS_OUTPUT.PUT_LINE('Database successfully QUIESCED in RESTRICTED mode.');
    EXCEPTION WHEN OTHERS THEN
      DBMS_OUTPUT.PUT_LINE('Quiesce notice (proceeding under restricted session): ' || SQLERRM);
    END;
  END IF;
END;
/

-- ------------------------------------------------------------------------------
-- Step 2: Topology-Aware Rogue Session Terminator Loop
--   - Branch A (AWS RDS): Uses rdsadmin.rdsadmin_util.kill(sid, serial#, IMMEDIATE)
--   - Branch B (OCI ADB): ADMIN-safe kill excluding ADMIN and responder SID
--   - Branch C (Oracle RAC): Iterates GV$SESSION across all INST_IDs protecting
--     the active responder's (SID, INST_ID) pair via USERENV('SID') & INSTANCE
--   - Branch D (Single Instance): Iterates v$session protecting sid != v_my_sid
-- ------------------------------------------------------------------------------
PROMPT [Step 2/5] Terminating non-core / rogue sessions (RAC / RDS / ADB / Standalone)...
DECLARE
  v_kill_count NUMBER := 0;
  v_err_count  NUMBER := 0;
  v_my_sid     NUMBER;
  v_my_inst    NUMBER;
  v_is_rds     NUMBER := 0;
  v_is_adb     NUMBER := 0;
  v_is_rac     VARCHAR2(16) := 'FALSE';
BEGIN
  v_my_sid  := TO_NUMBER(SYS_CONTEXT('USERENV', 'SID'));
  v_my_inst := TO_NUMBER(SYS_CONTEXT('USERENV', 'INSTANCE'));

  SELECT COUNT(*) INTO v_is_rds FROM dba_users WHERE username = 'RDSADMIN';
  SELECT COUNT(*) INTO v_is_adb FROM dba_objects WHERE object_name = 'DBMS_CLOUD_ADMIN' AND object_type = 'PACKAGE';
  BEGIN
    SELECT UPPER(value) INTO v_is_rac FROM v$parameter WHERE name = 'cluster_database';
  EXCEPTION WHEN OTHERS THEN
    v_is_rac := 'FALSE';
  END;

  IF v_is_rds > 0 THEN
    -- Branch A: AWS RDS for Oracle Safe Containment via rdsadmin.rdsadmin_util.kill
    DBMS_OUTPUT.PUT_LINE('[BRANCH: AWS RDS] Terminating sessions via rdsadmin.rdsadmin_util.kill...');
    FOR s IN (
      SELECT sid, serial#, username, machine, program
        FROM v$session
       WHERE username IS NOT NULL
         AND username NOT IN ('SYS', 'RDSADMIN', USER)
         AND sid != v_my_sid
         AND type != 'BACKGROUND'
    ) LOOP
      BEGIN
        EXECUTE IMMEDIATE
          'BEGIN rdsadmin.rdsadmin_util.kill(sid => :1, serial => :2, method => ''IMMEDIATE''); END;'
          USING s.sid, s.serial#;
        v_kill_count := v_kill_count + 1;
        DBMS_OUTPUT.PUT_LINE('RDS KILLED: SID=' || s.sid || ', USER=' || s.username || ', HOST=' || s.machine);
      EXCEPTION WHEN OTHERS THEN
        v_err_count := v_err_count + 1;
        DBMS_OUTPUT.PUT_LINE('RDS kill notice on SID ' || s.sid || ': ' || SQLERRM);
      END;
    END LOOP;

  ELSIF v_is_adb > 0 THEN
    -- Branch B: OCI Autonomous Database (ADB-S / ADB-D) ADMIN-Safe Containment
    DBMS_OUTPUT.PUT_LINE('[BRANCH: OCI ADB ADMIN] Terminating non-ADMIN sessions & engaging SQL Firewall block...');
    FOR s IN (
      SELECT sid, serial#, inst_id, username, machine, program
        FROM gv$session
       WHERE username IS NOT NULL
         AND username NOT IN ('SYS', 'ADMIN', 'C##CLOUD$SERVICE', USER)
         AND NOT (sid = v_my_sid AND inst_id = v_my_inst)
         AND type != 'BACKGROUND'
    ) LOOP
      BEGIN
        EXECUTE IMMEDIATE 'ALTER SYSTEM KILL SESSION ''' || s.sid || ',' || s.serial# || ',@' || s.inst_id || ''' IMMEDIATE';
        v_kill_count := v_kill_count + 1;
        DBMS_OUTPUT.PUT_LINE('ADB KILLED: INST=' || s.inst_id || ', SID=' || s.sid || ', USER=' || s.username);
      EXCEPTION WHEN OTHERS THEN
        v_err_count := v_err_count + 1;
        DBMS_OUTPUT.PUT_LINE('ADB kill notice on SID ' || s.sid || ': ' || SQLERRM);
      END;
    END LOOP;

  ELSIF v_is_rac = 'TRUE' THEN
    -- Branch C: Oracle RAC Cluster-Wide Containment via GV$SESSION & INST_ID
    DBMS_OUTPUT.PUT_LINE('[BRANCH: ORACLE RAC] Terminating rogue sessions across all GV$SESSION instances...');
    FOR s IN (
      SELECT inst_id, sid, serial#, username, status, machine, program
        FROM gv$session
       WHERE username IS NOT NULL
         AND username NOT IN ('SYS')
         AND NOT (sid = v_my_sid AND inst_id = v_my_inst)
         AND type != 'BACKGROUND'
    ) LOOP
      BEGIN
        EXECUTE IMMEDIATE
          'ALTER SYSTEM KILL SESSION ''' || s.sid || ',' || s.serial# || ',@' || s.inst_id || ''' IMMEDIATE';
        v_kill_count := v_kill_count + 1;
        DBMS_OUTPUT.PUT_LINE('RAC KILLED: INST_ID=' || s.inst_id || ', SID=' || s.sid || ', USER=' || s.username || ', HOST=' || s.machine);
      EXCEPTION
        WHEN OTHERS THEN
          v_err_count := v_err_count + 1;
          IF SQLCODE = -31 THEN
            DBMS_OUTPUT.PUT_LINE('RAC Session ' || s.sid || '@inst' || s.inst_id || ' already marked for termination.');
          ELSE
            DBMS_OUTPUT.PUT_LINE('RAC Warning on SID ' || s.sid || '@inst' || s.inst_id || ': ' || SQLERRM);
          END IF;
      END;
    END LOOP;

  ELSE
    -- Branch D: Standalone Single-Instance Containment via v$session
    FOR s IN (
      SELECT sid, serial#, username, status, machine, program, osuser
        FROM v$session
       WHERE username IS NOT NULL
         AND username NOT IN ('SYS')
         AND sid != v_my_sid
         AND type != 'BACKGROUND'
    ) LOOP
      BEGIN
        EXECUTE IMMEDIATE 'ALTER SYSTEM KILL SESSION ''' || s.sid || ',' || s.serial# || ''' IMMEDIATE';
        v_kill_count := v_kill_count + 1;
        DBMS_OUTPUT.PUT_LINE('KILLED: SID=' || s.sid || ', USER=' || s.username || ', HOST=' || s.machine || ', PROG=' || s.program);
      EXCEPTION
        WHEN OTHERS THEN
          v_err_count := v_err_count + 1;
          -- ORA-00031: session marked for kill (already being reclaimed)
          IF SQLCODE = -31 THEN
            DBMS_OUTPUT.PUT_LINE('Session ' || s.sid || ' already marked for termination.');
          ELSE
            DBMS_OUTPUT.PUT_LINE('Warning on SID ' || s.sid || ': ' || SQLERRM);
          END IF;
      END;
    END LOOP;
  END IF;

  DBMS_OUTPUT.PUT_LINE('Phase 1 Session Kill Summary: ' || v_kill_count || ' sessions terminated, ' || v_err_count || ' warnings.');
END;
/

-- ------------------------------------------------------------------------------
-- Step 3: Emergency Transparent Data Encryption (TDE) Keystore Closure
-- Unloads the master encryption key (MEK) from the System Global Area (SGA).
-- All encrypted tablespaces become instantly unreadable and unwritable.
-- Managed Cloud Note: On AWS RDS / OCI ADB, operator revokes Cloud KMS / OCI
-- Vault HSM key grants or detaches NSGs via emergency_isolation.sh / .ps1.
-- ------------------------------------------------------------------------------
PROMPT [Step 3/5] Emergency TDE Keystore Lock (Unloading MEK from memory)...
DECLARE
  v_is_rds NUMBER := 0;
  v_is_adb NUMBER := 0;
BEGIN
  SELECT COUNT(*) INTO v_is_rds FROM dba_users WHERE username = 'RDSADMIN';
  SELECT COUNT(*) INTO v_is_adb FROM dba_objects WHERE object_name = 'DBMS_CLOUD_ADMIN' AND object_type = 'PACKAGE';

  IF v_is_rds > 0 OR v_is_adb > 0 THEN
    DBMS_OUTPUT.PUT_LINE('Managed Cloud DB detected (RDS/ADB): OS TDE keystore close is cloud-managed. Sever network SGs/NSGs immediately via emergency_isolation.sh/.ps1 and suspend Cloud KMS/Vault CMK.');
  ELSE
    BEGIN
      EXECUTE IMMEDIATE 'ADMINISTER KEY MANAGEMENT SET KEYSTORE CLOSE CONTAINER = ALL';
      DBMS_OUTPUT.PUT_LINE('SUCCESS: TDE Keystore closed for ALL containers.');
    EXCEPTION
      WHEN OTHERS THEN
        -- Fallback for non-CDB or single instance
        EXECUTE IMMEDIATE 'ADMINISTER KEY MANAGEMENT SET KEYSTORE CLOSE';
        DBMS_OUTPUT.PUT_LINE('SUCCESS: TDE Keystore closed for current instance.');
    END;
  END IF;
EXCEPTION
  WHEN OTHERS THEN
    DBMS_OUTPUT.PUT_LINE('TDE Keystore close result/notice: ' || SQLERRM);
END;
/

-- ------------------------------------------------------------------------------
-- Step 4: Flush In-Memory Unified Audit Logs to Persistent Storage
-- Ensures in-flight audit trails are committed to disk before hostile actors
-- can crash the instance or overwrite SGA memory.
-- ------------------------------------------------------------------------------
PROMPT [Step 4/5] Flushing in-memory audit logs for forensic preservation...
BEGIN
  DBMS_AUDIT_MGMT.FLUSH_UNIFIED_AUDIT_TRAIL;
  DBMS_OUTPUT.PUT_LINE('SUCCESS: Unified audit trail flushed to persistent catalog.');
EXCEPTION
  WHEN OTHERS THEN
    DBMS_OUTPUT.PUT_LINE('Audit flush notice: ' || SQLERRM);
END;
/

-- ------------------------------------------------------------------------------
-- Step 5: Lock Potentially Compromised Administrative & Service Accounts
-- Invalidate passwords for SYSTEM and ancillary privileged accounts (never
-- locking the active responder's ADMIN / RDSADMIN recovery session).
-- ------------------------------------------------------------------------------
PROMPT [Step 5/5] Locking standard administrative accounts...
BEGIN
  IF USER NOT IN ('SYSTEM') THEN
    BEGIN
      EXECUTE IMMEDIATE 'ALTER USER SYSTEM ACCOUNT LOCK PASSWORD EXPIRE';
      DBMS_OUTPUT.PUT_LINE('LOCKED: SYSTEM account locked and expired.');
    EXCEPTION WHEN OTHERS THEN NULL; END;

    BEGIN
      EXECUTE IMMEDIATE 'REVOKE DBA FROM SYSTEM';
    EXCEPTION WHEN OTHERS THEN NULL; END;
  END IF;
END;
/

PROMPT =========================================================================
PROMPT [CONTAINED] PHASE 1 IMMEDIATE CONTAINMENT ACTIONS EXECUTED.
PROMPT Proceed to Network Isolation (emergency_isolation.ps1 / .sh).
PROMPT =========================================================================
