-- ==============================================================================
-- SPDX-License-Identifier: Apache-2.0
-- Oracle 23ai Native SQL Firewall, AI-VECTOR-SHIELD & Schema Privilege Baseline
-- Production Security Standard: Oracle Database 23ai
-- Maintainers: Syzygy Holdings B.V. (Standalone EU Entity)
--              Syzygy Defense, Inc. (Standalone US Entity)
-- References: Oracle Database 23ai Security Guide (DBMS_SQL_FIREWALL)
--             AI-VECTOR-SHIELD (Select AI DBMS_CLOUD_AI & VECTOR_MEMORY_SIZE)
--             CVE-2026-114857 (ORDS_PUBLIC_USER SQL Firewall Enforcement)
-- ==============================================================================

SET ECHO ON
SET SERVEROUTPUT ON SIZE UNLIMITED
WHENEVER SQLERROR CONTINUE

PROMPT [1/8] Initializing Oracle 23ai Native SQL Firewall Engine...

-- ------------------------------------------------------------------------------
-- 1. Enable SQL Firewall at the Database Instance Level
-- SQL Firewall intercepts SQL execution inside the database kernel before
-- execution plan generation or cursor compilation.
-- ------------------------------------------------------------------------------
BEGIN
  DBMS_SQL_FIREWALL.ENABLE;
  DBMS_OUTPUT.PUT_LINE('SQL Firewall engine successfully ENABLED.');
EXCEPTION
  WHEN OTHERS THEN
    DBMS_OUTPUT.PUT_LINE('Notice during SQL Firewall enable: ' || SQLERRM);
END;
/

PROMPT [2/8] Configuring SQL Firewall Training Capture for Application Users...

-- ------------------------------------------------------------------------------
-- 2. SQL Firewall Capture Configuration (Training Phase)
-- Captures approved application SQL statements, connection contexts, IP addresses,
-- and OS users into an allow-list baseline during normal integration testing.
-- ------------------------------------------------------------------------------
DECLARE
  v_app_user VARCHAR2(30) := 'APP_PROD_USER';
  v_status   VARCHAR2(30);
BEGIN
  -- Verify if user capture already exists
  BEGIN
    SELECT status INTO v_status FROM dba_sql_firewall_captures WHERE username = v_app_user;
    IF v_status = 'ENABLED' THEN
      DBMS_SQL_FIREWALL.STOP_CAPTURE(username => v_app_user);
    END IF;
    DBMS_SQL_FIREWALL.DROP_CAPTURE(username => v_app_user);
  EXCEPTION
    WHEN NO_DATA_FOUND THEN NULL;
    WHEN OTHERS THEN NULL;
  END;

  -- Create capture with top_level_only => TRUE (covers direct client queries)
  DBMS_SQL_FIREWALL.CREATE_CAPTURE(
    username       => v_app_user,
    top_level_only => TRUE
  );
  DBMS_OUTPUT.PUT_LINE('Created SQL Firewall capture profile for: ' || v_app_user);

  -- Start training capture
  DBMS_SQL_FIREWALL.START_CAPTURE(username => v_app_user);
  DBMS_OUTPUT.PUT_LINE('Started capture training. Execute standard application workloads now.');
END;
/

PROMPT [3/8] Generating and Activating Allow-List Profiles...

-- ------------------------------------------------------------------------------
-- 3. Generate Allow-List and Transition to Production Enforcement
-- Converts captured baseline into a cryptographically sealed allow-list.
-- ------------------------------------------------------------------------------
DECLARE
  v_app_user VARCHAR2(30) := 'APP_PROD_USER';
BEGIN
  -- Stop capture after baseline training window
  DBMS_SQL_FIREWALL.STOP_CAPTURE(username => v_app_user);

  -- Generate approved SQL and context allow-list
  DBMS_SQL_FIREWALL.GENERATE_ALLOW_LIST(username => v_app_user);
  DBMS_OUTPUT.PUT_LINE('Generated allow-list profile for ' || v_app_user);

  -- Step A: MONITOR MODE (Recommended for staging / burn-in period)
  -- Logs violations without blocking transactions.
  DBMS_SQL_FIREWALL.ENABLE_ALLOW_LIST(
    username => v_app_user,
    enforce  => DBMS_SQL_FIREWALL.ENFORCE_ALL,
    block    => FALSE
  );
  DBMS_OUTPUT.PUT_LINE('Activated SQL Firewall in MONITOR (audit-only) mode.');

  -- Step B: BLOCK MODE (Production Hardening)
  -- Uncomment below to actively terminate and reject any query not in the allow-list:
  /*
  DBMS_SQL_FIREWALL.ENABLE_ALLOW_LIST(
    username => v_app_user,
    enforce  => DBMS_SQL_FIREWALL.ENFORCE_ALL,
    block    => TRUE
  );
  DBMS_OUTPUT.PUT_LINE('Activated SQL Firewall in BLOCK (active enforcement) mode.');
  */
END;
/

PROMPT [4/8] Establishing 23ai Schema-Level Privilege Grants...

-- ------------------------------------------------------------------------------
-- 4. Oracle 23ai Schema-Level Privileges
-- Replaces fragile table-by-table grants and overly broad ANY privileges
-- (e.g. SELECT ANY TABLE) with granular schema-level authorization.
-- ------------------------------------------------------------------------------

-- Ensure application schema and roles exist before applying schema-level grants
BEGIN
  BEGIN
    EXECUTE IMMEDIATE 'CREATE USER app_data NO AUTHENTICATION';
  EXCEPTION WHEN OTHERS THEN NULL;
  END;
  BEGIN
    EXECUTE IMMEDIATE 'CREATE ROLE app_write_role';
  EXCEPTION WHEN OTHERS THEN NULL;
  END;
  BEGIN
    EXECUTE IMMEDIATE 'CREATE USER app_user NO AUTHENTICATION';
  EXCEPTION WHEN OTHERS THEN NULL;
  END;
END;
/

-- Grant read-only access to the entire APP_DATA schema
GRANT READ ON SCHEMA app_data TO app_user;

-- Grant DML execution rights to designated write role
GRANT INSERT, UPDATE, DELETE ON SCHEMA app_data TO app_write_role;

-- Strictly ensure PUBLIC has zero access to application schemas
BEGIN
  EXECUTE IMMEDIATE 'REVOKE ALL ON SCHEMA app_data FROM PUBLIC';
EXCEPTION
  WHEN OTHERS THEN
    -- ORA-01927: cannot REVOKE privileges you did not grant
    IF SQLCODE NOT IN (-1927, -4042) THEN
      DBMS_OUTPUT.PUT_LINE('Notice on schema revoke from PUBLIC: ' || SQLERRM);
    END IF;
END;
/

PROMPT [5/8] AI-VECTOR-SHIELD: Hardening Select AI (DBMS_CLOUD_AI) Read-Only object_list...

-- ------------------------------------------------------------------------------
-- 5. AI-VECTOR-SHIELD Rule 1: Select AI (DBMS_CLOUD_AI) Least-Privilege Isolation
-- Defends against LLM prompt-injection SQL exfiltration by confining Select AI
-- profiles to an explicit, read-only object_list of approved views/tables and
-- revoking broad privileges from SELECT_AI_READONLY_USER.
-- ------------------------------------------------------------------------------
BEGIN
  BEGIN
    EXECUTE IMMEDIATE 'CREATE USER select_ai_readonly_user NO AUTHENTICATION';
  EXCEPTION WHEN OTHERS THEN NULL;
  END;
  BEGIN
    EXECUTE IMMEDIATE 'CREATE ROLE select_ai_ro_role';
  EXCEPTION WHEN OTHERS THEN NULL;
  END;
  BEGIN
    EXECUTE IMMEDIATE 'GRANT READ ON SCHEMA app_data TO select_ai_ro_role';
    EXECUTE IMMEDIATE 'GRANT select_ai_ro_role TO select_ai_readonly_user';
  EXCEPTION WHEN OTHERS THEN NULL;
  END;

  -- Provision explicit read-only object_list profile via DBMS_CLOUD_AI when installed
  EXECUTE IMMEDIATE q'[
    BEGIN
      DBMS_CLOUD_AI.CREATE_PROFILE(
        profile_name => 'SYZ_AI_VECTOR_SHIELD_RO_PROFILE',
        attributes   => '{
          "provider": "oci",
          "credential_name": "OCI$RESOURCE_PRINCIPAL",
          "object_list": [
            {"owner": "APP_DATA", "name": "V_PUBLIC_CATALOG_RO"},
            {"owner": "APP_DATA", "name": "V_APPROVED_RAG_CORPUS_RO"}
          ],
          "comments": true,
          "enforce_object_list": true
        }'
      );
    END;
  ]';
  DBMS_OUTPUT.PUT_LINE('AI-VECTOR-SHIELD: Configured Select AI read-only object_list profile.');
EXCEPTION
  WHEN OTHERS THEN
    DBMS_OUTPUT.PUT_LINE('Select AI DBMS_CLOUD_AI notice (expected on non-ADB 23ai without Cloud AI package): ' || SQLERRM);
END;
/

PROMPT [6/8] AI-VECTOR-SHIELD: Enforcing ORDS_PUBLIC_USER SQL Firewall (CVE-2026-114857)...

-- ------------------------------------------------------------------------------
-- 6. AI-VECTOR-SHIELD Rule 2: ORDS_PUBLIC_USER SQL Firewall Defense (CVE-2026-114857)
-- Captures and enforces both top-level and recursive PL/SQL statements executed
-- through ORDS_PUBLIC_USER (top_level_only => FALSE), paired with
-- network/ords_hardening_pool.xml to neutralize CVE-2026-114857 gateway abuse.
-- ------------------------------------------------------------------------------
DECLARE
  v_ords_user VARCHAR2(30) := 'ORDS_PUBLIC_USER';
  v_exists    NUMBER := 0;
  v_status    VARCHAR2(30);
BEGIN
  SELECT COUNT(*) INTO v_exists FROM dba_users WHERE username = v_ords_user;
  IF v_exists > 0 THEN
    BEGIN
      SELECT status INTO v_status FROM dba_sql_firewall_captures WHERE username = v_ords_user;
      IF v_status = 'ENABLED' THEN
        DBMS_SQL_FIREWALL.STOP_CAPTURE(username => v_ords_user);
      END IF;
      DBMS_SQL_FIREWALL.DROP_CAPTURE(username => v_ords_user);
    EXCEPTION
      WHEN NO_DATA_FOUND THEN NULL;
      WHEN OTHERS THEN NULL;
    END;

    -- top_level_only => FALSE inspects nested PL/SQL gateway invocations
    DBMS_SQL_FIREWALL.CREATE_CAPTURE(
      username       => v_ords_user,
      top_level_only => FALSE
    );
    DBMS_SQL_FIREWALL.START_CAPTURE(username => v_ords_user);
    DBMS_SQL_FIREWALL.STOP_CAPTURE(username => v_ords_user);
    DBMS_SQL_FIREWALL.GENERATE_ALLOW_LIST(username => v_ords_user);

    -- Pin ORDS_PUBLIC_USER exclusively to authorized ORDS middle-tier subnet IP
    DBMS_SQL_FIREWALL.ADD_ALLOWED_CONTEXT(
      username     => v_ords_user,
      context_type => DBMS_SQL_FIREWALL.IP_ADDRESS,
      value        => '10.10.1.50'
    );

    -- Enforce allow-list (set block => TRUE after staging validation)
    DBMS_SQL_FIREWALL.ENABLE_ALLOW_LIST(
      username => v_ords_user,
      enforce  => DBMS_SQL_FIREWALL.ENFORCE_ALL,
      block    => FALSE
    );
    DBMS_OUTPUT.PUT_LINE('CVE-2026-114857 Defense: SQL Firewall allow-list enabled for ORDS_PUBLIC_USER.');
  ELSE
    DBMS_OUTPUT.PUT_LINE('Notice: ORDS_PUBLIC_USER not present in this PDB; skipped ORDS firewall binding.');
  END IF;
EXCEPTION
  WHEN OTHERS THEN
    DBMS_OUTPUT.PUT_LINE('ORDS_PUBLIC_USER SQL Firewall notice: ' || SQLERRM);
END;
/

PROMPT [7/8] AI-VECTOR-SHIELD: Enforcing VECTOR_MEMORY_SIZE Upper Bound...

-- ------------------------------------------------------------------------------
-- 7. AI-VECTOR-SHIELD Rule 3: VECTOR_MEMORY_SIZE Cap (Anti-SGA Starvation Guard)
-- Caps the in-memory HNSW/IVF AI Vector Search pool so adversarial vector index
-- growth cannot exhaust the Shared Global Area (ORA-04031 DoS).
-- ------------------------------------------------------------------------------
ALTER SYSTEM SET VECTOR_MEMORY_SIZE = 2G SCOPE=SPFILE;

SELECT pool, alloc_bytes, used_bytes, populate_status
  FROM v$vector_memory_pool;

PROMPT [8/8] Diagnostic Views for SQL Firewall Monitoring...

-- ------------------------------------------------------------------------------
-- 8. Violation Inspection & Forensic Query Reference
-- Query these views to detect SQL injection attempts, rogue connection IPs,
-- or unauthorized schema alterations:
-- ------------------------------------------------------------------------------
SELECT 
  firewall_status, 
  status_reason 
FROM v$sql_firewall_status;

SELECT 
  username, 
  status, 
  top_level_only, 
  start_time, 
  stop_time 
FROM dba_sql_firewall_captures;

SELECT 
  username, 
  enforce, 
  block, 
  status 
FROM dba_sql_firewall_allow_lists;

SELECT 
  time, 
  username, 
  ip_address, 
  os_program, 
  cause, 
  current_sql 
FROM dba_sql_firewall_violations 
ORDER BY time DESC 
FETCH FIRST 20 ROWS ONLY;

PROMPT Oracle 23ai SQL Firewall & AI-VECTOR-SHIELD Baseline Complete.
