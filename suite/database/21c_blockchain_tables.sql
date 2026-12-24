-- ==============================================================================
-- Oracle 21c Cryptographic Immutable & Blockchain Tables Architecture
-- Production Security Standard: Oracle Database 21c / 23ai Innovation Release
-- References: Oracle Database Security Guide 21c (Blockchain Tables)
--             NIST SP 800-88 Rev. 1 & WORM Compliance (SEC Rule 17a-4(f))
-- ==============================================================================

SET ECHO ON
SET SERVEROUTPUT ON SIZE UNLIMITED
WHENEVER SQLERROR CONTINUE

PROMPT [1/4] Provisioning Cryptographic Operations Audit Ledger...

-- ------------------------------------------------------------------------------
-- 1. Operations Security Audit Ledger (WORM Immutable Table)
-- Implements row-level cryptographic chaining where each new row embeds the
-- SHA2-512 cryptographic hash of the previous row's contents and internal metadata.
-- 
-- Retention & Lockdown Constraints:
--  - NO DROP UNTIL 365 DAYS IDLE: Table cannot be dropped unless no new rows
--    have been inserted for at least 365 days.
--  - NO DELETE LOCKED: Prohibits ALL row deletes. Even SYSDBA / SYS cannot
--    delete rows; this clause cannot be relaxed once set to LOCKED.
--  - HASHING USING "SHA2_512" VERSION "v1": Military-grade cryptographic hash chain.
-- ------------------------------------------------------------------------------
CREATE BLOCKCHAIN TABLE secure_ops_audit_ledger (
  entry_id            NUMBER GENERATED ALWAYS AS IDENTITY,
  event_timestamp     TIMESTAMP WITH TIME ZONE DEFAULT SYSTIMESTAMP NOT NULL,
  actor_identity      VARCHAR2(128) DEFAULT SYS_CONTEXT('USERENV', 'SESSION_USER') NOT NULL,
  client_ip           VARCHAR2(45)  DEFAULT SYS_CONTEXT('USERENV', 'IP_ADDRESS'),
  authenticated_role  VARCHAR2(64)  DEFAULT SYS_CONTEXT('USERENV', 'CURRENT_ROLE'),
  action_type         VARCHAR2(64)  NOT NULL,
  target_resource     VARCHAR2(128) NOT NULL,
  status_code         VARCHAR2(32)  NOT NULL,
  security_context    VARCHAR2(512),
  payload_digest      RAW(64)       NOT NULL,  -- SHA2-512 digest of input payload
  CONSTRAINT pk_secure_ops_ledger PRIMARY KEY (entry_id)
)
NO DROP UNTIL 365 DAYS IDLE
NO DELETE LOCKED
HASHING USING "SHA2_512" VERSION "v1";

PROMPT [2/4] Provisioning PQC Quantum Key Exchange & Migration Ledger...

-- ------------------------------------------------------------------------------
-- 2. Post-Quantum Cryptography (PQC) Migration Audit Ledger
-- Cryptographically logs all KEM key exchanges (ML-KEM/Kyber-768, ML-KEM-1024),
-- digital signature verifications (ML-DSA/Dilithium, Falcon), and quantum transition states.
-- ------------------------------------------------------------------------------
CREATE BLOCKCHAIN TABLE pqc_kem_migration_ledger (
  exchange_id         NUMBER GENERATED ALWAYS AS IDENTITY,
  event_time          TIMESTAMP WITH TIME ZONE DEFAULT SYSTIMESTAMP NOT NULL,
  session_id          VARCHAR2(64)  NOT NULL,
  source_avionics_id  VARCHAR2(64)  NOT NULL, -- e.g., F22-RAPTOR-AV-01, F35-LIGHTNING-03
  destination_node    VARCHAR2(64)  NOT NULL, -- Ground station or cloud endpoint
  kem_algorithm       VARCHAR2(64)  NOT NULL, -- ML-KEM-768, ML-KEM-1024, FrodoKEM
  kem_shared_secret_h RAW(64)       NOT NULL, -- SHA2-512 commitment of negotiated secret
  handshake_lat_ms    NUMBER(8,3)   NOT NULL, -- Round-trip latency in milliseconds
  verification_status VARCHAR2(32)  NOT NULL, -- VERIFIED, TAMPER_DETECTED, REKEY_REQUIRED
  pac_auth_flag       NUMBER(1)     DEFAULT 1, -- 1 = Protected with ARM64e PAC hardware
  CONSTRAINT pk_pqc_kem_ledger PRIMARY KEY (exchange_id)
)
NO DROP UNTIL 730 DAYS IDLE
NO DELETE LOCKED
HASHING USING "SHA2_512" VERSION "v1";

PROMPT [3/4] Creating Cryptographic Integrity Verification Routine...

-- ------------------------------------------------------------------------------
-- 3. Cryptographic Verification Procedure using DBMS_BLOCKCHAIN_TABLE
-- Verifies the validity of the SHA2-512 cryptographic hash chain from genesis
-- to the latest inserted row. Raises an exception if any block or row bit was flipped.
-- ------------------------------------------------------------------------------
CREATE OR REPLACE PROCEDURE verify_blockchain_ledger_integrity(
  p_table_name IN VARCHAR2,
  p_schema_name IN VARCHAR2 DEFAULT USER
) AS
  v_rows_verified NUMBER := 0;
BEGIN
  DBMS_OUTPUT.PUT_LINE('Beginning cryptographic hash-chain verification on ' || p_schema_name || '.' || p_table_name || '...');
  
  DBMS_BLOCKCHAIN_TABLE.VERIFY_ROWS(
    schema_name         => p_schema_name,
    table_name          => p_table_name,
    number_of_rows_verified => v_rows_verified
  );
  
  DBMS_OUTPUT.PUT_LINE('VERIFICATION SUCCESSFUL: ' || v_rows_verified || ' rows verified with valid SHA2-512 hash chain.');
EXCEPTION
  WHEN OTHERS THEN
    DBMS_OUTPUT.PUT_LINE('CRITICAL: Cryptographic integrity verification FAILED for ' || p_table_name);
    DBMS_OUTPUT.PUT_LINE('Error: ' || SQLERRM);
    RAISE;
END;
/

PROMPT [4/4] Demonstrating Kernel Protection Guarantees...

-- ------------------------------------------------------------------------------
-- 4. Kernel Enforcement Validation
-- The Oracle kernel prohibits updates, deletes, and drops on locked blockchain tables.
-- The following examples demonstrate expected kernel errors:
--   UPDATE secure_ops_audit_ledger SET action_type = 'TAMPERED';
--   -> ORA-05715: operation not allowed on the blockchain table
--
--   DELETE FROM secure_ops_audit_ledger;
--   -> ORA-05715: operation not allowed on the blockchain table
--
--   DROP TABLE secure_ops_audit_ledger;
--   -> ORA-05723: drop blockchain table not allowed
-- ------------------------------------------------------------------------------
PROMPT Oracle 21c Blockchain Table Architecture Initialized and Locked.
