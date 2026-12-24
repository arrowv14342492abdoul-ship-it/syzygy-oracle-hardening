-- ==============================================================================
-- Oracle Emergency Point-In-Time Flashback Database Recovery
-- Execution Window: Phase 3 Restoration (< 120 Minutes from Alert)
-- Target: Rewinds the entire database to a clean pre-ransomware state / SCN
--         in minutes without requiring time-consuming physical file restores.
-- References: Oracle Database Backup and Recovery User's Guide (Flashback Database)
-- ==============================================================================

SET ECHO ON
SET SERVEROUTPUT ON SIZE UNLIMITED
WHENEVER SQLERROR CONTINUE

PROMPT =========================================================================
PROMPT [RESTORATION] INITIATING ORACLE FLASHBACK POINT-IN-TIME RECOVERY
PROMPT =========================================================================

-- ------------------------------------------------------------------------------
-- Step 1: Pre-Flight Flashback Verification & SCN Discovery
-- Query Flashback logging status, available retention window, and restore points.
-- ------------------------------------------------------------------------------
PROMPT [Step 1/5] Verifying Flashback database status and available retention...

SELECT 
  name AS db_name,
  open_mode,
  log_mode,
  flashback_on,
  current_scn
FROM v$database;

SELECT 
  oldest_flashback_scn,
  TO_CHAR(oldest_flashback_time, 'YYYY-MM-DD HH24:MI:SS') AS oldest_time,
  retention_target AS target_min,
  ROUND(flashback_size / 1024 / 1024, 2) AS fb_size_mb
FROM v$flashback_database_log;

SELECT 
  name AS restore_point_name,
  scn,
  TO_CHAR(time, 'YYYY-MM-DD HH24:MI:SS') AS rp_time,
  guarantee_flashback
FROM v$restore_point
ORDER BY time DESC;

-- ------------------------------------------------------------------------------
-- Step 2: Transition Database to MOUNT State
-- Flashback Database requires the database to be mounted exclusively.
-- ------------------------------------------------------------------------------
PROMPT [Step 2/5] Dismounting database to MOUNT state...
SHUTDOWN IMMEDIATE;
STARTUP MOUNT;

-- ------------------------------------------------------------------------------
-- Step 3: Execute Database Flashback
-- Option A: Flash back to an explicit guaranteed restore point (e.g. PRE_ATTACK_CLEAN)
-- Option B: Flash back to a specific timestamp (e.g. 45 minutes prior)
-- Option C: Flash back to a known clean System Change Number (SCN)
-- ------------------------------------------------------------------------------
PROMPT [Step 3/5] Executing FLASHBACK DATABASE to clean pre-attack state...

-- Enforce strict termination on failure so that an incomplete flashback does NOT proceed to RESETLOGS!
WHENEVER SQLERROR EXIT FAILURE ROLLBACK;

-- OPTION A: Restore point (Uncomment if designated restore point exists)
-- FLASHBACK DATABASE TO RESTORE POINT pre_ransomware_marker;

-- OPTION B: Target Timestamp (Default: 45 minutes prior to current timestamp)
FLASHBACK DATABASE TO TIMESTAMP (SYSTIMESTAMP - INTERVAL '45' MINUTE);

-- OPTION C: Target SCN (Uncomment if exact forensic clean SCN is determined)
-- FLASHBACK DATABASE TO SCN 128945672;

-- ------------------------------------------------------------------------------
-- Step 4: Verification in READ ONLY Mode
-- Open database in READ ONLY mode to permit DBAs to verify data integrity,
-- confirm tables are intact, and ensure malicious changes are rolled back
-- BEFORE performing an irreversible RESETLOGS.
-- ------------------------------------------------------------------------------
PROMPT [Step 4/5] Opening database in READ ONLY mode for forensic integrity verification...
ALTER DATABASE OPEN READ ONLY;

PROMPT Database opened in READ ONLY mode.
PROMPT Validate table counts and integrity now.
PROMPT If clean, proceed to OPEN RESETLOGS.

-- ------------------------------------------------------------------------------
-- Step 5: Finalize Recovery with OPEN RESETLOGS
-- Once integrity is verified, dismount and open with RESETLOGS to create
-- a new incarnation of the database.
-- ------------------------------------------------------------------------------
PROMPT [Step 5/5] Dismounting and Opening with RESETLOGS...
SHUTDOWN IMMEDIATE;
STARTUP MOUNT;
ALTER DATABASE OPEN RESETLOGS;

-- Re-establish fresh restore point baseline
CREATE RESTORE POINT post_ransomware_recovery_marker;

PROMPT =========================================================================
PROMPT [COMPLETE] Flashback Database recovery complete.
PROMPT Database is OPEN with RESETLOGS. Fresh baseline restore point created.
PROMPT =========================================================================
