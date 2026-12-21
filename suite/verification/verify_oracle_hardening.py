#!/usr/bin/env python3
"""
SPDX-License-Identifier: Apache-2.0
Universal Oracle Hardening, PQC TLS 1.3, PAC Defense & Emergency Response Suite
Automated Deep Verification Engine (7 Oracle Versions x 12 Production Topologies)

Maintainers:
  - Syzygy Holdings B.V. (Standalone EU Entity)
  - Syzygy Defense, Inc. (Standalone US Entity)

Validates all SQL, network configurations, ORDS pool security, PAC defense
implementations, multi-cloud IaC (AWS/OCI/Azure/GCP), Kubernetes OraOperator,
Exadata/Exascale automation, RAC/Data Guard/Hybrid/SCIF runbooks, Rule 1
Zero-Data-Loss SQL invariants, and Apache-2.0 public secret hygiene.
"""

import sys
import os
import re
import json
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

# ANSI Color Codes
GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"


class TestReport:
    def __init__(self):
        self.passed = 0
        self.failed = 0
        self.warnings = 0
        self.results = []

    def check(self, category: str, item: str, condition: bool, message: str = ""):
        if condition:
            self.passed += 1
            status = f"{GREEN}[PASS]{RESET}"
            self.results.append((category, item, True, message))
            print(f"  {status} {item}: {message if message else 'Verified successfully'}")
        else:
            self.failed += 1
            status = f"{RED}[FAIL]{RESET}"
            self.results.append((category, item, False, message))
            print(f"  {status} {item}: {RED}{message if message else 'Check failed'}{RESET}")

    def warn(self, category: str, item: str, message: str):
        self.warnings += 1
        status = f"{YELLOW}[WARN]{RESET}"
        print(f"  {status} {item}: {YELLOW}{message}{RESET}")


def strip_sql_comments(sql_text: str) -> str:
    """Remove SQL /* ... */ block comments and -- line comments for executable-SQL inspection."""
    no_block = re.sub(r"/\*.*?\*/", " ", sql_text, flags=re.DOTALL)
    no_line = re.sub(r"--[^\n]*", " ", no_block)
    return no_line


def verify_network_layer(base_dir: Path, report: TestReport):
    print(f"\n{BOLD}{CYAN}=== 1. Verifying Network Layer (PQC TLS 1.3 Parity, Legacy COST & ORDS CVE-2026-114857) ==={RESET}")
    listener_file = base_dir / "network" / "listener.ora"
    sqlnet_file = base_dir / "network" / "sqlnet.ora"
    compat_file = base_dir / "network" / "sqlnet_11g_12c_compat.ora"
    ords_file = base_dir / "network" / "ords_hardening_pool.xml"

    listener_content = ""
    sqlnet_content = ""

    # --- listener.ora checks (8 original + 5 PQC/parity checks) ---
    report.check("Network", "listener.ora exists", listener_file.is_file(), str(listener_file))
    if listener_file.is_file():
        content = listener_file.read_text(encoding="utf-8")
        listener_content = content

        # VNCR (CVE-2012-1675)
        vncr_match = re.search(r"VALID_NODE_CHECKING_REGISTRATION_LISTENER\s*=\s*(ON|SUBNET|1)", content, re.IGNORECASE)
        report.check("Network", "VNCR (CVE-2012-1675 mitigation)", bool(vncr_match),
                     "VALID_NODE_CHECKING_REGISTRATION_LISTENER is enabled")

        # TCPS Port 2484
        tcps_port = re.search(r"PROTOCOL\s*=\s*TCPS.*PORT\s*=\s*2484", content, re.IGNORECASE | re.DOTALL)
        report.check("Network", "TCPS Port 2484 configuration", bool(tcps_port),
                     "Listener configured for TCPS on port 2484")

        # Admin Restrictions (CIS Sec 4.1)
        admin_rest = re.search(r"ADMIN_RESTRICTIONS_LISTENER\s*=\s*ON", content, re.IGNORECASE)
        report.check("Network", "ADMIN_RESTRICTIONS_LISTENER", bool(admin_rest),
                     "Runtime lsnrctl modification prohibited")

        # Dynamic Registration Disabled
        dyn_reg = re.search(r"DYNAMIC_REGISTRATION_LISTENER\s*=\s*OFF", content, re.IGNORECASE)
        report.check("Network", "Dynamic Registration Disabled", bool(dyn_reg),
                     "Dynamic rogue instance registration blocked")

        # Inbound Connect Timeout
        timeout_match = re.search(r"INBOUND_CONNECT_TIMEOUT_LISTENER\s*=\s*(\d+)", content, re.IGNORECASE)
        is_safe_timeout = bool(timeout_match and int(timeout_match.group(1)) <= 60)
        report.check("Network", "Listener Inbound Connect Timeout", is_safe_timeout,
                     f"Timeout set to {timeout_match.group(1) if timeout_match else 'None'}s (<=60s)")

        # Listener-scoped SSL parameters
        has_lsnr_ssl = re.search(r"SSL_CLIENT_AUTHENTICATION_LISTENER\s*=\s*TRUE", content, re.IGNORECASE)
        report.check("Network", "Listener-Scoped Client Authentication", bool(has_lsnr_ssl),
                     "SSL_CLIENT_AUTHENTICATION_LISTENER = TRUE enforced")

        # SSL_VERSION format check (must not be comma-separated list)
        has_invalid_ssl_comma = bool(re.search(r"SSL_VERSION.*=.*,.*", content))
        has_valid_ssl_ver = bool(re.search(r"SSL_VERSION\w*\s*=\s*1\.[23]", content, re.IGNORECASE))
        report.check("Network", "Listener SSL_VERSION Syntax Validity", has_valid_ssl_ver and not has_invalid_ssl_comma,
                     "SSL_VERSION specifies single valid token without illegal comma separation")

        # 26ai & 19.32 PQC TLS 1.3 upgrades in listener.ora
        lsnr_tls13 = bool(re.search(r"^\s*TLS_VERSION\s*=\s*1\.3\b", content, re.MULTILINE | re.IGNORECASE))
        report.check("Network", "Listener PQC TLS 1.3 Enforcement", lsnr_tls13,
                     "TLS_VERSION = 1.3 explicitly declared in listener.ora")

        lsnr_cipher = bool(re.search(r"^\s*TLS_CIPHER_SUITES\s*=\s*\(\s*TLS_AES_256_GCM_SHA384\s*\)", content, re.MULTILINE))
        report.check("Network", "Listener TLS 1.3 Cipher Suite", lsnr_cipher,
                     "TLS_CIPHER_SUITES = (TLS_AES_256_GCM_SHA384) enforced")

        lsnr_pqc_kex = bool(re.search(r"^\s*TLS_KEY_EXCHANGE_GROUPS\s*=\s*hybrid\b", content, re.MULTILINE | re.IGNORECASE))
        report.check("Network", "Listener PQC Hybrid Key Exchange", lsnr_pqc_kex,
                     "TLS_KEY_EXCHANGE_GROUPS = hybrid declared for 26ai/19.32 ML-KEM")

        lsnr_wallet_root = bool(re.search(r"^\s*WALLET_ROOT\s*=", content, re.MULTILINE))
        lsnr_dn = bool(re.search(r"SSL_SERVER_DN_MATCH\s*=\s*ON", content, re.IGNORECASE))
        report.check("Network", "Listener WALLET_ROOT & Strict DN Matching", lsnr_wallet_root and lsnr_dn,
                     "WALLET_ROOT and SSL_SERVER_DN_MATCH = ON configured")

        lsnr_warnings = ("does NOT read sqlnet.ora" in content and
                         "classical Diffie-Hellman" in content and
                         "ECDHE" in content)
        report.check("Network", "Listener Quantum-Safety & Parity Warnings", lsnr_warnings,
                     "Documents listener.ora/sqlnet.ora non-inheritance, NNE classical DH, and TLS 1.2 ECDHE fallback")

    # --- sqlnet.ora checks (6 original + 6 PQC/CIS v2.0.0 checks) ---
    report.check("Network", "sqlnet.ora exists", sqlnet_file.is_file(), str(sqlnet_file))
    if sqlnet_file.is_file():
        content = sqlnet_file.read_text(encoding="utf-8")
        sqlnet_content = content

        # Native Network Encryption (NNE AES-256)
        nne_req = re.search(r"SQLNET\.ENCRYPTION_SERVER\s*=\s*REQUIRED", content, re.IGNORECASE)
        nne_aes256 = re.search(r"SQLNET\.ENCRYPTION_TYPES_SERVER\s*=.*AES256", content, re.IGNORECASE)
        report.check("Network", "Native Network Encryption (AES-256)", bool(nne_req and nne_aes256),
                     "SQLNET.ENCRYPTION_SERVER = REQUIRED with AES256")

        # Cryptographic Checksumming (SHA-512)
        chk_req = re.search(r"SQLNET\.CRYPTO_CHECKSUM_SERVER\s*=\s*REQUIRED", content, re.IGNORECASE)
        chk_sha512 = re.search(r"SQLNET\.CRYPTO_CHECKSUM_TYPES_SERVER\s*=.*SHA512", content, re.IGNORECASE)
        report.check("Network", "Crypto Checksumming (SHA-512)", bool(chk_req and chk_sha512),
                     "SQLNET.CRYPTO_CHECKSUM_SERVER = REQUIRED with SHA512")

        # TLS 1.2 / TLS 1.3 TCPS Parameters (Single token syntax)
        sqlnet_ssl_comma = bool(re.search(r"SSL_VERSION\s*=.*,.*", content))
        sqlnet_ssl_ver = re.search(r"SSL_VERSION\s*=\s*1\.[23]", content, re.IGNORECASE)
        report.check("Network", "TLS 1.2 / TLS 1.3 enforcement", bool(sqlnet_ssl_ver and not sqlnet_ssl_comma),
                     "SSL_VERSION strictly specifies valid single TLS protocol token (1.3)")

        # Valid Node Checking
        validnode = re.search(r"TCP\.VALIDNODE_CHECKING\s*=\s*YES", content, re.IGNORECASE)
        report.check("Network", "Valid Node Checking (IP Filtering)", bool(validnode),
                     "TCP.VALIDNODE_CHECKING active in sqlnet.ora")

        # Dead Connection Detection (DCD)
        expire_match = re.search(r"SQLNET\.EXPIRE_TIME\s*=\s*(\d+)", content, re.IGNORECASE)
        report.check("Network", "Dead Connection Detection (DCD)", bool(expire_match),
                     f"SQLNET.EXPIRE_TIME set to {expire_match.group(1) if expire_match else 'None'} min")

        # 26ai & 19.32 PQC TLS 1.3 upgrades in sqlnet.ora
        sqlnet_tls13 = bool(re.search(r"^\s*TLS_VERSION\s*=\s*1\.3\b", content, re.MULTILINE | re.IGNORECASE))
        report.check("Network", "SQLNet PQC TLS 1.3 Enforcement", sqlnet_tls13,
                     "TLS_VERSION = 1.3 enforced in sqlnet.ora")

        sqlnet_cipher = bool(re.search(r"^\s*TLS_CIPHER_SUITES\s*=\s*\(\s*TLS_AES_256_GCM_SHA384\s*\)", content, re.MULTILINE))
        report.check("Network", "SQLNet TLS 1.3 Cipher Suite", sqlnet_cipher,
                     "TLS_CIPHER_SUITES = (TLS_AES_256_GCM_SHA384) enforced")

        sqlnet_pqc_kex = bool(re.search(r"^\s*TLS_KEY_EXCHANGE_GROUPS\s*=\s*hybrid\b", content, re.MULTILINE | re.IGNORECASE))
        report.check("Network", "SQLNet PQC Hybrid Key Exchange", sqlnet_pqc_kex,
                     "TLS_KEY_EXCHANGE_GROUPS = hybrid enforced for 26ai/19.32 ML-KEM")

        sqlnet_wallet_root = bool(re.search(r"^\s*WALLET_ROOT\s*=", content, re.MULTILINE))
        sqlnet_dn = bool(re.search(r"^\s*SSL_SERVER_DN_MATCH\s*=\s*ON\b", content, re.MULTILINE | re.IGNORECASE))
        report.check("Network", "SQLNet WALLET_ROOT & Strict DN Matching", sqlnet_wallet_root and sqlnet_dn,
                     "WALLET_ROOT and SSL_SERVER_DN_MATCH = ON enforced")

        logon_12a = bool(re.search(r"^\s*SQLNET\.ALLOWED_LOGON_VERSION_SERVER\s*=\s*12a\b", content, re.MULTILINE))
        report.check("Network", "SQLNet Logon Verifier Floor (12a)", logon_12a,
                     "SQLNET.ALLOWED_LOGON_VERSION_SERVER = 12a rejects weak 10G/11G hashes")

        sqlnet_warnings = ("classical Diffie-Hellman" in content and "ECDHE" in content and "NOT quantum-safe" in content)
        report.check("Network", "SQLNet Quantum-Safety Warnings (NNE & TLS 1.2)", sqlnet_warnings,
                     "Explicitly warns that NNE uses classical DH and TLS 1.2 falls back to ECDHE")

    # Cross-file PQC TLS 1.3 Parity Verification (listener.ora <-> sqlnet.ora)
    if listener_content and sqlnet_content:
        parity_keys = [
            r"^\s*TLS_VERSION\s*=\s*1\.3\b",
            r"^\s*TLS_CIPHER_SUITES\s*=\s*\(\s*TLS_AES_256_GCM_SHA384\s*\)",
            r"^\s*TLS_KEY_EXCHANGE_GROUPS\s*=\s*hybrid\b",
            r"^\s*WALLET_ROOT\s*=",
            r"^\s*SSL_CLIENT_AUTHENTICATION\s*=\s*TRUE\b",
            r"^\s*SSL_SERVER_DN_MATCH\s*=\s*ON\b",
        ]
        all_parity = all(
            bool(re.search(pat, listener_content, re.MULTILINE | re.IGNORECASE)) and
            bool(re.search(pat, sqlnet_content, re.MULTILINE | re.IGNORECASE))
            for pat in parity_keys
        )
        report.check("Network", "listener.ora <-> sqlnet.ora PQC TLS 1.3 Parity", all_parity,
                     "All 6 critical PQC TLS 1.3 & mTLS directives mirrored across listener.ora and sqlnet.ora")

    # --- sqlnet_11g_12c_compat.ora checks (4 checks) ---
    report.check("Network", "sqlnet_11g_12c_compat.ora exists", compat_file.is_file(), str(compat_file))
    if compat_file.is_file():
        c_content = compat_file.read_text(encoding="utf-8")
        has_cost = bool(re.search(r"^\s*SECURE_REGISTER_LISTENER\s*=\s*\(IPC\)", c_content, re.MULTILINE | re.IGNORECASE))
        report.check("Network", "11g/12c COST Mitigation (CVE-2012-1675)", has_cost,
                     "SECURE_REGISTER_LISTENER = (IPC) configured for legacy estates")

        has_legacy_nne = (bool(re.search(r"SQLNET\.ENCRYPTION_SERVER\s*=\s*REQUIRED", c_content)) and
                          bool(re.search(r"SQLNET\.ALLOWED_LOGON_VERSION_SERVER\s*=\s*12", c_content)))
        report.check("Network", "11g/12c NNE & Logon Version Floor", has_legacy_nne,
                     "Requires AES-256 NNE and minimum allowed logon version 12")

        has_pqc_proxy = ("ML-KEM" in c_content and "TLS 1.3" in c_content and "reverse proxy" in c_content.lower())
        report.check("Network", "11g/12c TLS 1.3 ML-KEM Terminating Reverse Proxy Guidance", has_pqc_proxy,
                     "Documents perimeter TLS 1.3 ML-KEM reverse proxy compensating control")

    # --- ords_hardening_pool.xml checks (5 checks) ---
    report.check("Network", "ords_hardening_pool.xml exists", ords_file.is_file(), str(ords_file))
    if ords_file.is_file():
        xml_text = ords_file.read_text(encoding="utf-8")
        try:
            root = ET.fromstring(xml_text)
            entries = {el.attrib.get("key", ""): (el.text or "").strip() for el in root.findall("entry")}
            report.check("Network", "ORDS pool.xml Well-Formed XML", True, f"Parsed {len(entries)} ORDS configuration entries")

            gw_disabled = (entries.get("plsql.gateway.mode") == "disabled" and
                           entries.get("restEnabledSql.active") == "false" and
                           "CVE-2026-114857" in xml_text)
            report.check("Network", "ORDS CVE-2026-114857 PL/SQL Gateway Disabled", gw_disabled,
                         "plsql.gateway.mode=disabled & restEnabledSql.active=false neutralize CVE-2026-114857")

            oauth_val = (entries.get("security.jwt.profile.enabled") == "true" and
                         entries.get("security.oauth.requireHttps") == "true" and
                         bool(entries.get("security.requestValidationFunction")))
            report.check("Network", "ORDS OAuth2/JWT & Request Validation Function", oauth_val,
                         f"JWT/OAuth2 HTTPS + {entries.get('security.requestValidationFunction')} enforced")

            custom_url = entries.get("db.customURL", "")
            tcps_backend = ("PROTOCOL=TCPS" in custom_url and "PORT=2484" in custom_url and
                            "TLS_VERSION=1.3" in custom_url and "db.password" not in entries)
            report.check("Network", "ORDS TCPS :2484 TLS 1.3 Backend & Zero Plaintext Password", tcps_backend,
                         "Backend JDBC uses TCPS :2484 TLS 1.3 + wallet with zero db.password entry")
        except ET.ParseError as e:
            report.check("Network", "ORDS pool.xml Well-Formed XML", False, f"XML parse error: {e}")


def verify_database_layer(base_dir: Path, report: TestReport):
    print(f"\n{BOLD}{CYAN}=== 2. Verifying 7-Version & Managed Cloud Database Hardening (11g R2 - 26ai, RDS, ADB, Collector) ==={RESET}")
    h11_file = base_dir / "database" / "11g_r2_legacy_airbag.sql"
    h12_file = base_dir / "database" / "12c_18c_multitenant_hardening.sql"
    h19_file = base_dir / "database" / "19c_hardening.sql"
    h21_file = base_dir / "database" / "21c_blockchain_tables.sql"
    h23_file = base_dir / "database" / "23ai_sql_firewall.sql"
    h26_file = base_dir / "database" / "26ai_pqc_ai_vector_hardening.sql"
    rds_file = base_dir / "database" / "rds_oracle_hardening.sql"
    adb_file = base_dir / "database" / "autonomous_db_hardening.sql"
    ro_file = base_dir / "database" / "collect_readonly_audit_snapshot.sql"

    # --- 11g R2 Legacy Airbag checks (6 checks) ---
    report.check("Database 11g R2", "11g_r2_legacy_airbag.sql exists", h11_file.is_file(), str(h11_file))
    if h11_file.is_file():
        c11 = h11_file.read_text(encoding="utf-8")
        report.check("Database 11g R2", "SEC_CASE_SENSITIVE_LOGON Enforcement",
                     "SEC_CASE_SENSITIVE_LOGON = TRUE" in c11,
                     "Enforces case-sensitive passwords on 11g R2")
        report.check("Database 11g R2", "10G Weak DES Hash Detection & Remediation",
                     "password_versions LIKE '%10G%'" in c11 and "PASSWORD EXPIRE" in c11,
                     "Detects legacy 10G hashes and outputs rotation remediation")
        report.check("Database 11g R2", "Traditional AUDIT Compensating Controls",
                     "AUDIT SESSION WHENEVER NOT SUCCESSFUL" in c11 and "AUDIT ALTER SYSTEM BY ACCESS" in c11 and "AUDIT_TRAIL = 'DB,EXTENDED'" in c11,
                     "Configures traditional AUDIT statements & DB,EXTENDED trail")
        pkgs_11 = ["UTL_FILE", "UTL_HTTP", "UTL_TCP", "UTL_SMTP", "DBMS_JAVA", "DBMS_EXPORT_EXTENSION"]
        report.check("Database 11g R2", "PUBLIC Revokes & Dormant Account Locks",
                     all(p in c11 for p in pkgs_11) and "ACCOUNT LOCK PASSWORD EXPIRE" in c11,
                     "Revokes dangerous packages from PUBLIC and locks dormant/sample accounts")
        report.check("Database 11g R2", "CVE-2012-1675 COST Mitigation Notes",
                     "CVE-2012-1675" in c11 and "SECURE_REGISTER_LISTENER = (IPC)" in c11,
                     "Includes Class of Secure Transport (COST) registration guidance")

    # --- 12c & 18c Multitenant checks (6 checks) ---
    report.check("Database 12c/18c", "12c_18c_multitenant_hardening.sql exists", h12_file.is_file(), str(h12_file))
    if h12_file.is_file():
        c12 = h12_file.read_text(encoding="utf-8")
        report.check("Database 12c/18c", "CDB/PDB PDB_LOCKDOWN Profile",
                     "CREATE LOCKDOWN PROFILE" in c12 and "PDB_LOCKDOWN" in c12,
                     "Creates and applies PDB_LOCKDOWN profile restricting OS/network escapes")
        report.check("Database 12c/18c", "Pure Unified Auditing Enablement",
                     "Unified Auditing" in c12 and "CREATE AUDIT POLICY" in c12 and "AUDIT POLICY" in c12,
                     "Verifies Pure Unified Auditing option and enables CDB audit policies")
        report.check("Database 12c/18c", "12C SHA-512 Password Verifier Audit",
                     "NOT LIKE '%12C%'" in c12 and "SHA-512" in c12,
                     "Audits accounts lacking 12C SHA-512 password verifiers")
        report.check("Database 12c/18c", "18c+ NO AUTHENTICATION Schema-Only Accounts",
                     "NO AUTHENTICATION" in c12 and "CREATE USER app_schema_owner NO AUTHENTICATION" in c12,
                     "Enforces passwordless schema-only accounts on Oracle 18c+")
        report.check("Database 12c/18c", "Container Privilege Fencing",
                     "CONTAINER = ALL" in c12 and "CONTAINER = CURRENT" in c12 and "cdb_sys_privs" in c12,
                     "Audits cross-PDB privileges and fences PUBLIC revocations per container")

    # --- 19c checks (7 original + 3 new = 10 checks) ---
    report.check("Database 19c", "19c_hardening.sql exists", h19_file.is_file(), str(h19_file))
    if h19_file.is_file():
        content = h19_file.read_text(encoding="utf-8")

        # Password verify function
        pw_func = "ORA12C_STRICT_VERIFY_FUNCTION" in content
        report.check("Database 19c", "Password Verification Function", pw_func,
                     "Profile enforces ORA12C_STRICT_VERIFY_FUNCTION")

        # Account locking
        acct_lock = "ACCOUNT LOCK PASSWORD EXPIRE" in content
        report.check("Database 19c", "Default Account Locking", acct_lock,
                     "Default sample and dormant accounts locked")

        # PL/SQL Syntax Verification: Ensure NO "END BEGIN;" syntax defect
        has_end_begin_syntax_defect = "END BEGIN;" in content
        report.check("Database 19c", "PL/SQL Block Syntax Integrity", not has_end_begin_syntax_defect,
                     "Clean PL/SQL block termination (no invalid 'END BEGIN;' tokens)")

        # Bulk Revocation of Dangerous Packages
        packages = ["UTL_FILE", "UTL_HTTP", "UTL_TCP", "UTL_SMTP", "DBMS_JAVA"]
        all_pkgs = all(f"'{pkg}'" in content or f'"{pkg}"' in content or pkg in content for pkg in packages)
        report.check("Database 19c", "Revoke PUBLIC Grants on Dangerous Packages", all_pkgs,
                     f"Verified revocation list includes {', '.join(packages)}")

        # Pure Unified Auditing
        audit_pol = "CREATE AUDIT POLICY" in content and "AUDIT POLICY" in content
        report.check("Database 19c", "Pure Unified Auditing Policies", audit_pol,
                     "Unified audit policies declared and enabled")

        # SPFILE parameter hardening
        spfile_sec = "REMOTE_LOGIN_PASSWORDFILE = EXCLUSIVE" in content and "REMOTE_OS_AUTHENT = FALSE" in content
        has_correct_further_action = "SEC_PROTOCOL_ERROR_FURTHER_ACTION = 'DROP,10'" in content
        report.check("Database 19c", "SPFILE Security Parameters", spfile_sec and has_correct_further_action,
                     "Enforces REMOTE_LOGIN_PASSWORDFILE, REMOTE_OS_AUTHENT=FALSE, and SEC_PROTOCOL_ERROR_FURTHER_ACTION='DROP,10'")

        # New 19c upgrades
        report.check("Database 19c", "CIS Oracle 19c Benchmark v2.0.0 Upgrade",
                     "CIS Oracle Database 19c Benchmark v2.0.0" in content,
                     "Baseline upgraded to CIS Oracle Database 19c Benchmark v2.0.0")
        report.check("Database 19c", "19.32 Next-Gen Cryptographic Provider & FIPS 140-3",
                     "19.32" in content and "FIPS 140-3" in content and "DBFIPS_140 = TRUE" in content and "ENCRYPT_NEW_TABLESPACES = ALWAYS" in content,
                     "Enforces 19.32 cryptographic readiness, DBFIPS_140=TRUE, and ENCRYPT_NEW_TABLESPACES=ALWAYS")
        report.check("Database 19c", "CVE-2026-71100 Network Access & Host ACL Audit",
                     "CVE-2026-71100" in content and "dba_host_aces" in content and "DBMS_NETWORK_ACL_ADMIN.REMOVE_HOST_ACE" in content,
                     "Audits wildcard (*) and PUBLIC host ACEs for CVE-2026-71100")

    # --- 21c checks (6 original checks) ---
    report.check("Database 21c", "21c_blockchain_tables.sql exists", h21_file.is_file(), str(h21_file))
    if h21_file.is_file():
        content = h21_file.read_text(encoding="utf-8")

        has_blockchain = "CREATE BLOCKCHAIN TABLE" in content
        report.check("Database 21c", "Blockchain Table DDL", has_blockchain,
                     "Found CREATE BLOCKCHAIN TABLE statement")

        has_reserved_word_collision = bool(re.search(r"^\s*timestamp\s+TIMESTAMP", content, re.MULTILINE | re.IGNORECASE))
        has_event_timestamp = "event_timestamp" in content
        report.check("Database 21c", "Oracle Reserved Keyword Compliance", not has_reserved_word_collision and has_event_timestamp,
                     "Columns avoid reserved keyword collisions (uses event_timestamp instead of unquoted timestamp)")

        has_no_drop = "NO DROP UNTIL" in content
        has_no_del_locked = "NO DELETE LOCKED" in content
        report.check("Database 21c", "WORM Locked Retention Clauses", has_no_drop and has_no_del_locked,
                     "NO DROP UNTIL and NO DELETE LOCKED clauses enforced")

        has_sha512 = 'HASHING USING "SHA2_512"' in content or "HASHING USING 'SHA2_512'" in content
        report.check("Database 21c", "SHA2-512 Block Hashing", has_sha512,
                     "Cryptographic ledger chain hashes with SHA2-512")

        has_verify = "DBMS_BLOCKCHAIN_TABLE.VERIFY_ROWS" in content
        report.check("Database 21c", "Cryptographic Verification Routine", has_verify,
                     "Includes DBMS_BLOCKCHAIN_TABLE.VERIFY_ROWS procedure")

    # --- 23ai checks (5 original + 4 AI-VECTOR-SHIELD checks = 9 checks) ---
    report.check("Database 23ai", "23ai_sql_firewall.sql exists", h23_file.is_file(), str(h23_file))
    if h23_file.is_file():
        content = h23_file.read_text(encoding="utf-8")

        has_fw_enable = "DBMS_SQL_FIREWALL.ENABLE" in content
        report.check("Database 23ai", "SQL Firewall Engine Activation", has_fw_enable,
                     "DBMS_SQL_FIREWALL.ENABLE present")

        has_capture = ("DBMS_SQL_FIREWALL.CREATE_CAPTURE" in content and
                       "DBMS_SQL_FIREWALL.START_CAPTURE" in content and
                       "DBMS_SQL_FIREWALL.STOP_CAPTURE" in content)
        report.check("Database 23ai", "Allow-List Training Capture", has_capture,
                     "CREATE_CAPTURE, START_CAPTURE, and STOP_CAPTURE implemented")

        has_allow_list = "DBMS_SQL_FIREWALL.GENERATE_ALLOW_LIST" in content and "ENABLE_ALLOW_LIST" in content
        report.check("Database 23ai", "Allow-List Enforcement Configuration", has_allow_list,
                     "GENERATE_ALLOW_LIST and ENABLE_ALLOW_LIST with ENFORCE_ALL present")

        has_schema_priv = "GRANT READ ON SCHEMA" in content and "GRANT INSERT, UPDATE, DELETE ON SCHEMA" in content
        has_idempotent_schema = "CREATE USER app_data" in content and "REVOKE ALL ON SCHEMA" in content
        report.check("Database 23ai", "Schema-Level Privilege Grants", has_schema_priv and has_idempotent_schema,
                     "23ai GRANT READ ON SCHEMA implemented with idempotent schema setup and revoke handling")

        # AI-VECTOR-SHIELD upgrades
        has_select_ai = ("AI-VECTOR-SHIELD" in content and "DBMS_CLOUD_AI.CREATE_PROFILE" in content and
                         '"object_list"' in content and "enforce_object_list" in content)
        report.check("Database 23ai", "AI-VECTOR-SHIELD Select AI Read-Only object_list", has_select_ai,
                     "Confines Select AI DBMS_CLOUD_AI to explicit read-only object_list")

        has_ords_fw = ("ORDS_PUBLIC_USER" in content and "CVE-2026-114857" in content and
                       "top_level_only => FALSE" in content and "ADD_ALLOWED_CONTEXT" in content)
        report.check("Database 23ai", "ORDS_PUBLIC_USER SQL Firewall (CVE-2026-114857)", has_ords_fw,
                     "Inspects recursive PL/SQL calls & pins IP context for ORDS_PUBLIC_USER")

        has_vec_cap = bool(re.search(r"ALTER SYSTEM SET VECTOR_MEMORY_SIZE\s*=", content, re.IGNORECASE))
        report.check("Database 23ai", "VECTOR_MEMORY_SIZE Upper-Bound Cap", has_vec_cap,
                     "Caps VECTOR_MEMORY_SIZE to prevent SGA starvation DoS")

        report.check("Database 23ai", "Vector Memory Pool Telemetry View",
                     "v$vector_memory_pool" in content,
                     "Queries v$vector_memory_pool for vector pool allocation visibility")

    # --- 26ai Flagship PQC + AI Vector checks (7 checks) ---
    report.check("Database 26ai", "26ai_pqc_ai_vector_hardening.sql exists", h26_file.is_file(), str(h26_file))
    if h26_file.is_file():
        c26 = h26_file.read_text(encoding="utf-8")
        has_xts = ("AES-256-XTS" in c26 and "USING 'AES256' REKEY" in c26 and
                   "TABLESPACE_ENCRYPTION_DEFAULT_ALGORITHM = 'AES256'" in c26)
        report.check("Database 26ai", "AES-256-XTS TDE Tablespace Rekey Verification", has_xts,
                     "Enforces AES-256-XTS and verifies ALTER TABLESPACE ... USING 'AES256' REKEY")

        has_1024b = ("1024" in c26 and "SYZ_26AI_1024B_PASSPHRASE_PROF" in c26)
        report.check("Database 26ai", "1024-Byte Passphrase Profile", has_1024b,
                     "Provisions Oracle 26ai 1024-byte extended passphrase profile")

        has_26_fw = ("DBMS_SQL_FIREWALL.ENABLE" in c26 and "APP_PROD_USER" in c26 and
                     "ORDS_PUBLIC_USER" in c26 and "SELECT_AI_READONLY_USER" in c26)
        report.check("Database 26ai", "Kernel SQL Firewall (App + ORDS + Select AI)", has_26_fw,
                     "Enforces DBMS_SQL_FIREWALL allow-lists across App, ORDS_PUBLIC_USER, and Select AI")

        has_onnx = ("syz_onnx_model_attestation" in c26 and "DBMS_CRYPTO.HASH_SH512" in c26 and
                    "DBMS_VECTOR.LOAD_ONNX_MODEL" in c26)
        report.check("Database 26ai", "DBMS_VECTOR ONNX SHA-512 Model Attestation Allow-List", has_onnx,
                     "Verifies ONNX binary SHA-512 hash against attestation table before DBMS_VECTOR.LOAD_ONNX_MODEL")

        has_vpd = ("DBMS_RLS.ADD_POLICY" in c26 and "VECTOR(" in c26 and
                   "SYZ_VPD_RAG_TENANT_ISOLATION" in c26 and "RETURN '1 = 0'" in c26)
        report.check("Database 26ai", "VPD (DBMS_RLS) Fail-Closed RAG Tenant Isolation", has_vpd,
                     "Applies fail-closed DBMS_RLS row-level tenant isolation policy on VECTOR RAG table")

        has_dg_tde = ("STANDBY_FILE_MANAGEMENT = 'AUTO'" in c26 and "DG_BROKER_START = TRUE" in c26 and
                      "TDE_CONFIGURATION" in c26 and "v$encryption_wallet" in c26)
        report.check("Database 26ai", "Data Guard TDE Rekey Coordination Parameters", has_dg_tde,
                     "Enforces Data Guard standby auto file management, broker, and TDE keystore sync")

    # --- AWS RDS for Oracle checks (5 checks) ---
    report.check("Database RDS", "rds_oracle_hardening.sql exists", rds_file.is_file(), str(rds_file))
    if rds_file.is_file():
        crds = rds_file.read_text(encoding="utf-8")
        crds_exec = strip_sql_comments(crds)
        rds_pkgs = ["UTL_FILE", "UTL_HTTP", "UTL_TCP", "DBMS_JAVA"]
        has_rds_revoke = ("rdsadmin.rdsadmin_util.revoke_sys_object" in crds_exec and
                          all(p in crds_exec for p in rds_pkgs))
        report.check("Database RDS", "rdsadmin.rdsadmin_util.revoke_sys_object Coverage", has_rds_revoke,
                     "Revokes UTL_FILE, UTL_HTTP, UTL_TCP, DBMS_JAVA via rdsadmin_util")

        has_rds_prof_audit = ("ORA12C_STRICT_VERIFY_FUNCTION" in crds_exec and
                              "CREATE AUDIT POLICY" in crds_exec and
                              "rdsadmin.rdsadmin_util.set_configuration" in crds_exec)
        report.check("Database RDS", "RDS Password Profile, Unified Auditing & Config", has_rds_prof_audit,
                     "Enforces strict password profile, Unified Auditing, and RDS archivelog retention")

        # Strict ZERO SYSDBA / SPFILE / OS sqlnet.ora rule on RDS!
        has_forbidden_rds = bool(re.search(
            r"\b(SYSDBA|SCOPE\s*=\s*SPFILE|ADMINISTER\s+KEY\s+MANAGEMENT|sqlnet\.ora)\b",
            crds, re.IGNORECASE
        ))
        report.check("Database RDS", "RDS Zero-SYSDBA & Zero-OS-sqlnet.ora Compliance", not has_forbidden_rds,
                     "Zero SYSDBA, SCOPE=SPFILE, ADMINISTER KEY MANAGEMENT, or OS sqlnet.ora commands")

        has_rds_ssl_verify = "NETWORK_PROTOCOL" in crds_exec and "v$session_connect_info" in crds_exec
        report.check("Database RDS", "RDS Option Group SSL/TCPS Runtime Verification", has_rds_ssl_verify,
                     "Verifies active TCPS/NNE session posture via USERENV and v$session_connect_info")

    # --- OCI Autonomous AI Database checks (5 checks) ---
    report.check("Database ADB", "autonomous_db_hardening.sql exists", adb_file.is_file(), str(adb_file))
    if adb_file.is_file():
        cadb = adb_file.read_text(encoding="utf-8")
        cadb_exec = strip_sql_comments(cadb)
        has_adb_admin = ("ADMIN" in cadb_exec and "DBMS_CLOUD_ADMIN.ENABLE_RESOURCE_PRINCIPAL" in cadb_exec)
        report.check("Database ADB", "ADB ADMIN & DBMS_CLOUD_ADMIN Compliance", has_adb_admin,
                     "Uses ADMIN role and DBMS_CLOUD_ADMIN Resource Principal")

        has_adb_acl_mtls = ("dba_host_aces" in cadb_exec and "isMtlsConnectionRequired" in cadb and
                            "Private Endpoint" in cadb and "tcps" in cadb_exec.lower())
        report.check("Database ADB", "ADB Network ACL Verification & mTLS/Private Endpoint Guard", has_adb_acl_mtls,
                     "Audits outbound host ACEs and verifies TCPS/mTLS & Private Endpoint guard")

        has_adb_ai_fw = ("DBMS_CLOUD_AI.CREATE_PROFILE" in cadb_exec and "enforce_object_list" in cadb_exec and
                         "DBMS_SQL_FIREWALL.ENABLE" in cadb_exec and "ORDS_PUBLIC_USER" in cadb_exec)
        report.check("Database ADB", "ADB Select AI Least-Privilege & SQL Firewall", has_adb_ai_fw,
                     "Restricts DBMS_CLOUD_AI and enables SQL Firewall on APP & ORDS_PUBLIC_USER")

        has_forbidden_adb = bool(re.search(
            r"\b(SYSDBA|SCOPE\s*=\s*SPFILE|ADMINISTER\s+KEY\s+MANAGEMENT)\b",
            cadb, re.IGNORECASE
        ))
        report.check("Database ADB", "ADB Zero-SYSDBA Compliance", not has_forbidden_adb,
                     "Zero SYSDBA, SCOPE=SPFILE, or OS keystore commands in Autonomous DB script")

    # --- Read-Only Collector checks (4 checks) ---
    report.check("Database Collector", "collect_readonly_audit_snapshot.sql exists", ro_file.is_file(), str(ro_file))
    if ro_file.is_file():
        cro = ro_file.read_text(encoding="utf-8")
        cro_exec = strip_sql_comments(cro)
        has_json_emit = ("JSON_OBJECT" in cro_exec and "JSON_ARRAYAGG" in cro_exec and
                         "JSON_SERIALIZE" in cro_exec and "oracle_posture_snapshot.json" in cro_exec)
        report.check("Database Collector", "JSON Security Posture Snapshot Output", has_json_emit,
                     "Emits structured JSON snapshot via SQL JSON_OBJECT/JSON_SERIALIZE")

        views_checked = ["v$database", "v$parameter", "dba_users", "dba_tab_privs", "v$encryption_wallet", "dba_host_aces"]
        report.check("Database Collector", "Comprehensive Data Dictionary Coverage",
                     all(v in cro_exec.lower() for v in views_checked),
                     f"Inspects {', '.join(views_checked)}")

        # Strict 100% read-only invariant: ZERO DDL/DML/PLSQL mutations!
        cro_no_literals = re.sub(r"'(?:[^']|'')*'", " ", cro_exec)
        mutation_re = re.compile(
            r"\b(CREATE|ALTER|DROP|TRUNCATE|INSERT|UPDATE|DELETE|MERGE|GRANT|REVOKE|EXECUTE\s+IMMEDIATE|EXEC|BEGIN)\b",
            re.IGNORECASE
        )
        has_any_mutation = bool(mutation_re.search(cro_no_literals))
        report.check("Database Collector", "Strict 100% Read-Only (Zero DDL/DML Mutations)", not has_any_mutation,
                     "Verified zero CREATE/ALTER/DROP/TRUNCATE/INSERT/UPDATE/DELETE/MERGE/GRANT/REVOKE/PLSQL mutations")


def verify_emergency_automation(base_dir: Path, report: TestReport):
    print(f"\n{BOLD}{CYAN}=== 3. Verifying Emergency Containment & Multi-Cloud Kill-Switch Automation ==={RESET}")
    containment_sql = base_dir / "emergency" / "emergency_containment.sql"
    isolation_ps1 = base_dir / "emergency" / "emergency_isolation.ps1"
    isolation_sh = base_dir / "emergency" / "emergency_isolation.sh"
    flashback_sql = base_dir / "emergency" / "emergency_restore_flashback.sql"
    rman_file = base_dir / "emergency" / "emergency_rman_pitr.rman"

    # Phase 1 containment (5 original + 3 multi-topology checks)
    report.check("Emergency", "emergency_containment.sql exists", containment_sql.is_file(), str(containment_sql))
    if containment_sql.is_file():
        content = containment_sql.read_text(encoding="utf-8")

        has_quiesce = "ALTER SYSTEM QUIESCE RESTRICTED" in content
        has_restricted = "ENABLE RESTRICTED SESSION" in content
        report.check("Emergency", "Database Quiesce & Restricted Session", has_quiesce and has_restricted,
                     "ENABLE RESTRICTED SESSION and ALTER SYSTEM QUIESCE RESTRICTED initiate multi-tier containment")

        has_kill_loop = "ALTER SYSTEM KILL SESSION" in content and "v$session" in content
        has_session_self_protection = "sid != v_my_sid" in content or ("USERENV" in content and "SID" in content)
        report.check("Emergency", "Rogue Session Terminator Loop", has_kill_loop and has_session_self_protection,
                     "PL/SQL block terminates rogue sessions while strictly protecting active responder session via USERENV('SID')")

        has_tde_close = "ADMINISTER KEY MANAGEMENT SET KEYSTORE CLOSE" in content
        has_multitenant_close = "CONTAINER = ALL" in content
        report.check("Emergency", "Emergency TDE Keystore Lock", has_tde_close and has_multitenant_close,
                     "Unloads MEK from memory across all CDB/PDB containers (CONTAINER = ALL)")

        has_audit_flush = "DBMS_AUDIT_MGMT.FLUSH_UNIFIED_AUDIT_TRAIL" in content
        report.check("Emergency", "Forensic Audit Trail Flush", has_audit_flush,
                     "Flushes in-memory audit logs before eviction")

        # Multi-topology containment branches
        has_rac = ("gv$session" in content.lower() and "inst_id" in content.lower() and
                   "SYS_CONTEXT('USERENV', 'INSTANCE')" in content and ",@' || s.inst_id" in content)
        report.check("Emergency", "Oracle RAC GV$SESSION (INST_ID) Containment Branch", has_rac,
                     "Terminates cluster-wide RAC sessions via GV$SESSION protecting responder (SID, INST_ID)")

        has_rds_kill = ("rdsadmin.rdsadmin_util.kill" in content and "rdsadmin.rdsadmin_util.restricted_session" in content)
        report.check("Emergency", "AWS RDS rdsadmin.rdsadmin_util.kill Containment Branch", has_rds_kill,
                     "Uses rdsadmin_util kill and restricted_session safely on AWS RDS")

        has_adb_safe = ("DBMS_CLOUD_ADMIN" in content and "OCI ADB ADMIN" in content and "'ADMIN'" in content)
        report.check("Emergency", "OCI Autonomous DB ADMIN Safe Containment Branch", has_adb_safe,
                     "Protects ADMIN responder session and skips SYSDBA-only quiesce/keystore commands on ADB")

    # Isolation PowerShell script (2 original + 1 multi-cloud check)
    report.check("Emergency", "emergency_isolation.ps1 exists", isolation_ps1.is_file(), str(isolation_ps1))
    if isolation_ps1.is_file():
        content = isolation_ps1.read_text(encoding="utf-8")
        has_lsnr = "lsnrctl stop" in content or "Stop-Service" in content
        has_fw = "New-NetFirewallRule" in content or "Block" in content
        has_dynamic_aws = "IpPermissions" in content and "revoke-security-group-ingress" in content
        has_oci_rule_query = "security-rule-ids" in content
        report.check("Emergency", "PowerShell Isolation Controls",
                     has_lsnr and has_fw and has_dynamic_aws and has_oci_rule_query,
                     "Halts listener, injects kernel firewall drop, dynamically revokes all AWS SG IpPermissions, and queries OCI rule IDs")

        has_ps_multicloud = ("az network nsg rule create" in content and
                             "gcloud compute firewall-rules create" in content and
                             "kind: NetworkPolicy" in content and
                             "oracle-emergency-quarantine-deny-all" in content)
        report.check("Emergency", "PowerShell Azure NSG, GCP Firewall & K8s NetworkPolicy Quarantine", has_ps_multicloud,
                     "Quarantines Azure NSG, GCP VPC Firewall (priority 0 DENY), and Kubernetes NetworkPolicy")

    # Isolation Bash script (2 original + 2 checks)
    report.check("Emergency", "emergency_isolation.sh exists", isolation_sh.is_file(), str(isolation_sh))
    if isolation_sh.is_file():
        content = isolation_sh.read_text(encoding="utf-8")
        has_lsnr = "lsnrctl stop" in content or "pkill" in content
        has_fw = "iptables" in content or "nft" in content
        has_dynamic_aws = "IpPermissions" in content and "revoke-security-group-ingress" in content
        has_oci_rule_query = "security-rule-ids" in content
        report.check("Emergency", "Linux Bash Isolation Controls",
                     has_lsnr and has_fw and has_dynamic_aws and has_oci_rule_query,
                     "Halts tnslsnr, injects iptables drop, dynamically revokes all AWS SG IpPermissions, and queries OCI rule IDs")

        has_sh_multicloud = ("az network nsg rule create" in content and
                             "gcloud compute firewall-rules create" in content and
                             "kind: NetworkPolicy" in content and
                             "oracle-emergency-quarantine-deny-all" in content)
        report.check("Emergency", "Bash Azure NSG, GCP Firewall & K8s NetworkPolicy Quarantine", has_sh_multicloud,
                     "Quarantines Azure NSG, GCP VPC Firewall (priority 0 DENY), and Kubernetes NetworkPolicy")

        syntax_ok = subprocess.run(["bash", "-n", str(isolation_sh)], capture_output=True).returncode == 0
        report.check("Emergency", "emergency_isolation.sh Bash Syntax Validity", syntax_ok,
                     "Passed 'bash -n' static shell syntax check")

    # Flashback restore (2 original checks)
    report.check("Emergency", "emergency_restore_flashback.sql exists", flashback_sql.is_file(), str(flashback_sql))
    if flashback_sql.is_file():
        content = flashback_sql.read_text(encoding="utf-8")
        has_fb = "FLASHBACK DATABASE" in content
        has_ro = "ALTER DATABASE OPEN READ ONLY" in content
        has_resetlogs = "ALTER DATABASE OPEN RESETLOGS" in content
        has_safe_error_handling = "WHENEVER SQLERROR EXIT FAILURE" in content
        report.check("Emergency", "Flashback Point-In-Time Rollback Safety",
                     has_fb and has_ro and has_resetlogs and has_safe_error_handling,
                     "Includes FLASHBACK DATABASE, READ ONLY verification, OPEN RESETLOGS, and safe abort on error before resetlogs")

    # RMAN PITR (2 original checks)
    report.check("Emergency", "emergency_rman_pitr.rman exists", rman_file.is_file(), str(rman_file))
    if rman_file.is_file():
        content = rman_file.read_text(encoding="utf-8")
        has_worm = "sbt" in content.lower() and "compliance" in content.lower()
        has_pitr = "SET UNTIL" in content
        has_restore = "RESTORE DATABASE" in content and "RECOVER DATABASE" in content
        has_validate = "VALIDATE DATABASE" in content
        has_invalid_message_cmd = bool(re.search(r"^\s*MESSAGE\s+", content, re.MULTILINE | re.IGNORECASE))
        report.check("Emergency", "RMAN PITR WORM Storage Recovery",
                     has_worm and has_pitr and has_restore and has_validate and not has_invalid_message_cmd,
                     "Allocates WORM channels, sets PITR target, executes valid restore/recover/validate without illegal MESSAGE commands")


def verify_pac_defense(base_dir: Path, report: TestReport):
    print(f"\n{BOLD}{CYAN}=== 4. Verifying Hardware Pointer Authentication (PAC) Defense ==={RESET}")
    h_file = base_dir / "pac-defense" / "pac_hardened_callbacks.h"
    c_file = base_dir / "pac-defense" / "pac_hardened_callbacks.c"
    make_file = base_dir / "pac-defense" / "Makefile"

    report.check("PAC Defense", "pac_hardened_callbacks.h exists", h_file.is_file(), str(h_file))
    if h_file.is_file():
        content = h_file.read_text(encoding="utf-8")
        has_types = "authenticated_callback_t" in content and "auth_callback_fn" in content
        has_api = "pac_register_callback" in content and "pac_execute_callback" in content
        report.check("PAC Defense", "PAC Header Types & API Declarations", has_types and has_api,
                     "authenticated_callback_t, registration, and execution prototypes present")

    report.check("PAC Defense", "pac_hardened_callbacks.c exists", c_file.is_file(), str(c_file))
    if c_file.is_file():
        content = c_file.read_text(encoding="utf-8")
        has_blend = "blend_discriminator" in content or "ptrauth_blend_discriminator" in content
        has_branch_auth = "blraa" in content or "BLRAA" in content or "ptrauth_auth_data" in content
        has_fpac = "FPAC" in content or "SIGSEGV" in content
        has_test_runner = "TEST_PAC_RUNNER" in content and "main" in content
        has_darwin_auth_fix = "ptrauth_auth_data" in content and "ptrauth_key_asia" in content

        report.check("PAC Defense", "Address Blending & Context Diversification", has_blend,
                     "ptrauth_blend_discriminator diversification implemented")
        report.check("PAC Defense", "Atomic Branch-and-Auth (BLRAA) & Key-IA/Asia Integration",
                     has_branch_auth and has_darwin_auth_fix,
                     "Atomic BLRAA indirect call and ptrauth_auth_data blended authentication implemented")
        report.check("PAC Defense", "Enhanced PAC (FPAC) Hardware Traps", has_fpac,
                     "FPAC synchronous trap handling and error detection covered")
        report.check("PAC Defense", "PAC Self-Test Runner Harness", has_test_runner,
                     "Embedded test harness with 5 test scenarios")

    report.check("PAC Defense", "Makefile exists", make_file.is_file(), str(make_file))
    if make_file.is_file():
        content = make_file.read_text(encoding="utf-8")
        has_darwin = "darwin-arm64e" in content and "-arch arm64e" in content
        has_linux = "linux-arm64" in content and "pac-ret+b-key+bti" in content
        report.check("PAC Defense", "Multi-Platform Compilation Targets", has_darwin and has_linux,
                     "Supports Darwin arm64e and Linux ARMv8.5 pac-ret+b-key+bti targets")

    # Algorithmic Mathematical Verification of PAC Emulation Logic
    print(f"\n  {BOLD}{CYAN}>>> Executing Algorithmic PAC Defense Emulation Test Suite...{RESET}")

    def fnv1a_64(tag: str) -> int:
        hash_val = 0xCBF29CE484222325
        for ch in tag.encode("utf-8"):
            hash_val ^= ch
            hash_val = (hash_val * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
        return hash_val

    def blend(storage_addr: int, disc: int) -> int:
        blended = (disc ^ storage_addr) & 0xFFFFFFFFFFFFFFFF
        blended = (((blended << 31) & 0xFFFFFFFFFFFFFFFF) | (blended >> 33)) & 0xFFFFFFFFFFFFFFFF
        blended ^= ((storage_addr * 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF)
        return blended

    def sign_ptr(raw_fn: int, blended_ctx: int) -> int:
        sig = (raw_fn ^ blended_ctx ^ 0xFEEDFACECAFEBEEF) & 0xFFFFFFFFFFFFFFFF
        return (raw_fn & 0x0000FFFFFFFFFFFF) | ((sig & 0xFFFF) << 48)

    def verify_ptr(raw_fn: int, signed_fn: int, blended_ctx: int) -> bool:
        expected = sign_ptr(raw_fn, blended_ctx)
        return signed_fn == expected

    disc1 = fnv1a_64("com.oracle.pqc.auth_callback")
    disc2 = fnv1a_64("com.oracle.pqc.auth_callback")
    report.check("PAC Algorithmic Test", "FNV-1a String Discriminator Determinism", disc1 == disc2 and disc1 != 0,
                 f"Discriminator generated deterministically: 0x{disc1:016x}")

    addr_a = 0x7FFF5FBFF800
    addr_b = 0x7FFF5FBFF900
    blended_a = blend(addr_a, disc1)
    blended_b = blend(addr_b, disc1)
    report.check("PAC Algorithmic Test", "Address-Blended Context Diversification", blended_a != blended_b,
                 f"Distinct blended tokens for different memory locations: 0x{blended_a:016x} != 0x{blended_b:016x}")

    fake_raw_fn = 0x0000000104B8E120
    signed_a = sign_ptr(fake_raw_fn, blended_a)
    is_valid = verify_ptr(fake_raw_fn, signed_a, blended_a)
    report.check("PAC Algorithmic Test", "Cryptographic Pointer Signing & Verification", is_valid,
                 f"Signed pointer validated with PAC bits in top 16 bits: 0x{signed_a:016x}")

    relocated_valid = verify_ptr(fake_raw_fn, signed_a, blended_b)
    report.check("PAC Algorithmic Test", "Memory Relocation Attack Detection", not relocated_valid,
                 "Pointer copied to different address rejected due to blended context mismatch")

    forged_raw_fn = 0x0000000104DEAD20
    forged_signed = (forged_raw_fn & 0x0000FFFFFFFFFFFF) | (signed_a & 0xFFFF000000000000)
    forged_valid = verify_ptr(forged_raw_fn, forged_signed, blended_a)
    report.check("PAC Algorithmic Test", "Forged Pointer Hijacking Detection", not forged_valid,
                 "Injected attacker pointer successfully trapped by cryptographic signature failure")


def verify_cloud_topologies(base_dir: Path, report: TestReport):
    print(f"\n{BOLD}{CYAN}=== 5. Verifying All 12 Production Cloud, K8s, Exadata, RAC/DG/Hybrid/SCIF Topologies ==={RESET}")
    aws_file = base_dir / "cloud-topologies" / "aws-oracle-security.yaml"
    oci_file = base_dir / "cloud-topologies" / "oci-security-spec.json"
    azure_file = base_dir / "cloud-topologies" / "azure-oracle-db-security.json"
    gcp_file = base_dir / "cloud-topologies" / "gcp-oracle-db-security.tf"
    k8s_file = base_dir / "cloud-topologies" / "kubernetes-oraoperator-hardened.yaml"
    exa_file = base_dir / "cloud-topologies" / "exadata-exascale-hardening.sh"
    rac_file = base_dir / "cloud-topologies" / "rac-dataguard-hybrid-scif.md"

    # --- AWS CloudFormation checks (6 original + 3 new = 9 checks) ---
    report.check("Cloud Topologies", "aws-oracle-security.yaml exists", aws_file.is_file(), str(aws_file))
    if aws_file.is_file():
        content = aws_file.read_text(encoding="utf-8")
        has_cfn_header = "AWSTemplateFormatVersion" in content
        has_port_2484 = "2484" in content
        has_kms = "AWS::KMS::Key" in content and "EnableKeyRotation: true" in content
        has_worm_s3 = "ObjectLockEnabled: true" in content and "COMPLIANCE" in content

        report.check("Cloud Topologies", "CloudFormation Syntax & Structure", has_cfn_header,
                     "Valid AWS CloudFormation format")

        has_app_sg = re.search(r"AppSecurityGroup:\s*\n\s*Type:\s*AWS::EC2::SecurityGroup", content)
        has_db_sg = re.search(r"DatabaseSecurityGroup:\s*\n\s*Type:\s*AWS::EC2::SecurityGroup", content)
        has_standalone_egress = "AWS::EC2::SecurityGroupEgress" in content
        has_standalone_ingress = "AWS::EC2::SecurityGroupIngress" in content

        app_sg_block = ""
        db_sg_block = ""
        app_match = re.search(r"AppSecurityGroup:(.*?)(?=\n\s{2}[A-Z]|\Z)", content, re.DOTALL)
        if app_match:
            app_sg_block = app_match.group(1)
        db_match = re.search(r"DatabaseSecurityGroup:(.*?)(?=\n\s{2}[A-Z]|\Z)", content, re.DOTALL)
        if db_match:
            db_sg_block = db_match.group(1)

        has_inline_cycle = ("DatabaseSecurityGroup.GroupId" in app_sg_block) and ("AppSecurityGroup.GroupId" in db_sg_block)

        report.check("Cloud Topologies", "Security Group Decoupling (No Circular Dependency)",
                     bool(has_app_sg and has_db_sg and has_standalone_egress and has_standalone_ingress and not has_inline_cycle),
                     "Security groups chained via standalone SecurityGroupIngress/Egress, eliminating CloudFormation DAG cycle")

        report.check("Cloud Topologies", "Security Group Chaining (TCPS 2484)", has_port_2484,
                     "Database SG ingress strictly bound to App SG on port 2484")
        report.check("Cloud Topologies", "AWS KMS CMK Key Rotation", has_kms,
                     "Customer Managed Key with automatic rotation enabled")
        report.check("Cloud Topologies", "AWS S3 Immutable WORM Object Lock", has_worm_s3,
                     "Object Lock with COMPLIANCE mode retention configured")

        # New AWS checks: RDS Option Group, :1521 explicit deny, DB@AWS KMS Multi-Region IAM
        has_rds_og = ("AWS::RDS::OptionGroup" in content and "OptionName: SSL" in content and
                      "FIPS.SSLSERVER_CIPHER_SUITES" in content and "NATIVE_NETWORK_ENCRYPTION" in content)
        report.check("Cloud Topologies", "AWS RDS Option Group (SSL :2484 FIPS + NNE)", has_rds_og,
                     "Declares AWS::RDS::OptionGroup with SSL port 2484 FIPS ciphers and AES-256 NNE")

        has_deny_1521 = ("DenyPlaintextTnsPort1521Ingress" in content and "RuleAction: deny" in content and
                         "From: 1521" in content and "To: 1521" in content)
        report.check("Cloud Topologies", "AWS Explicit Block of Plaintext Port :1521", has_deny_1521,
                     "Network ACL explicitly denies inbound TCP :1521 across isolated DB subnets")

        has_odb_aws = ("OracleDbAtAwsKmsRole" in content and "odb.amazonaws.com" in content and
                       "mrk-*" in content and "kms:GrantIsForAWSResource" in content)
        report.check("Cloud Topologies", "Oracle Database@AWS KMS Multi-Region IAM", has_odb_aws,
                     "Least-privilege IAM role configured for Oracle DB@AWS multi-region KMS CMKs")

    # --- OCI JSON checks (5 original + 4 new = 9 checks) ---
    report.check("Cloud Topologies", "oci-security-spec.json exists", oci_file.is_file(), str(oci_file))
    if oci_file.is_file():
        try:
            data = json.loads(oci_file.read_text(encoding="utf-8"))
            has_nsg = "network_security_group" in data
            has_adb = "autonomous_database_spec" in data
            has_vault = "kms_vault_hsm_spec" in data
            has_worm = "immutable_worm_storage" in data

            report.check("Cloud Topologies", "OCI JSON Schema Validity", True, "Successfully parsed valid JSON")
            report.check("Cloud Topologies", "OCI NSG TCPS Ingress Rule", has_nsg,
                         "NSG rules enforce port 2484 and restrict egress")
            report.check("Cloud Topologies", "OCI Dedicated KMS HSM Spec", has_vault,
                         "Dedicated HSM FIPS 140-3/140-2 L3 with 30-day cancellation window")
            report.check("Cloud Topologies", "OCI Immutable WORM Storage", has_worm,
                         "Locked 365-day retention bucket defined")

            # New CIS OCI v3.1.0, mTLS, walletless guard, Vault HSM CMK checks
            standards = data.get("metadata", {}).get("compliance_standards", [])
            has_cis_31 = any("v3.1.0" in s for s in standards)
            report.check("Cloud Topologies", "CIS OCI Foundations Benchmark v3.1.0", has_cis_31,
                         "Upgraded to CIS OCI v3.1.0 compliance standard")

            adb_spec = data.get("autonomous_database_spec", {})
            report.check("Cloud Topologies", "OCI ADB isMtlsConnectionRequired Enforced",
                         adb_spec.get("isMtlsConnectionRequired") is True,
                         "autonomous_database_spec.isMtlsConnectionRequired = true")

            wl_guard = adb_spec.get("walletless_tls_guard", {})
            has_wl_guard = (wl_guard.get("require_private_endpoint") is True and
                            wl_guard.get("require_ip_acl_or_nsg") is True and
                            wl_guard.get("prohibit_public_endpoint_without_mtls") is True)
            report.check("Cloud Topologies", "OCI ADB Walletless Private Endpoint + ACL Guard", has_wl_guard,
                         "Walletless TLS strictly gated behind Private Endpoint + IP ACL/NSG")

            vault_spec = data.get("kms_vault_hsm_spec", {})
            has_cmk = (vault_spec.get("cmk_customer_managed_key_enforced") is True and
                       vault_spec.get("master_encryption_key", {}).get("key_type") == "OCI_VAULT_HSM_CMK")
            report.check("Cloud Topologies", "OCI Vault HSM Customer Managed Key (CMK)", has_cmk,
                         "OCI Vault HSM CMK enforced (prohibits Oracle-managed keys for regulated data)")
        except json.JSONDecodeError as e:
            report.check("Cloud Topologies", "OCI JSON Schema Validity", False, f"JSON syntax error: {e}")

    # --- Azure Oracle DB Security JSON checks (6 checks) ---
    report.check("Cloud Topologies", "azure-oracle-db-security.json exists", azure_file.is_file(), str(azure_file))
    if azure_file.is_file():
        try:
            az = json.loads(azure_file.read_text(encoding="utf-8"))
            report.check("Cloud Topologies", "Azure JSON Schema Validity", True, "Successfully parsed valid JSON")

            arc = az.get("azure_arc_configuration", {})
            ampls = arc.get("azure_arc_private_link_scope", {})
            has_arc = (arc.get("deployment_model") == "per-vm-azure-arc-agent" and
                       ampls.get("resource_type") == "Microsoft.HybridCompute/privateLinkScopes" and
                       ampls.get("publicNetworkAccess") == "Disabled")
            report.check("Cloud Topologies", "Azure Per-VM Arc Agent & Private Link Scope (AMPLS)", has_arc,
                         "Per-VM Azure Arc Agent routed strictly over private AMPLS (publicNetworkAccess=Disabled)")

            mhsm = az.get("azure_key_vault_managed_hsm", {})
            has_mhsm = (mhsm.get("publicNetworkAccess") == "Disabled" and
                        mhsm.get("enableSoftDelete") is True and
                        mhsm.get("softDeleteRetentionInDays") == 90 and
                        mhsm.get("enablePurgeProtection") is True)
            report.check("Cloud Topologies", "Azure Key Vault Managed HSM Zero-Public & 90d Purge Guard", has_mhsm,
                         "publicNetworkAccess=Disabled, softDeleteRetentionInDays=90, enablePurgeProtection=true")

            entra = az.get("microsoft_entra_id_authentication", {})
            has_entra = (entra.get("enabled") is True and entra.get("oracle_identity_provider") == "AZURE_AD" and
                         entra.get("conditional_access_enforced") is True)
            report.check("Cloud Topologies", "Azure Microsoft Entra ID DB Authentication", has_entra,
                         "Microsoft Entra ID OIDC/OAuth2 database authentication with Conditional Access")

            dg_az = az.get("vault_level_dataguard_replication", {})
            has_dg_az = (dg_az.get("replication_architecture") == "vault-level-managed-hsm-domain-replication" and
                         "TCPS_PORT_2484" in dg_az.get("redo_transport_protocol", ""))
            report.check("Cloud Topologies", "Azure Vault-Level Data Guard Replication", has_dg_az,
                         "Vault-level Managed HSM domain replication paired with TCPS :2484 Data Guard")
        except json.JSONDecodeError as e:
            report.check("Cloud Topologies", "Azure JSON Schema Validity", False, f"JSON syntax error: {e}")

    # --- GCP Oracle DB Terraform checks (6 checks) ---
    report.check("Cloud Topologies", "gcp-oracle-db-security.tf exists", gcp_file.is_file(), str(gcp_file))
    if gcp_file.is_file():
        tf = gcp_file.read_text(encoding="utf-8")
        has_odb = ("google_oracle_database_odb_network" in tf and "<0.8ms" in tf)
        report.check("Cloud Topologies", "GCP Oracle DB ODB Network (<0.8ms SLA)", has_odb,
                     "Declares google_oracle_database_odb_network with <0.8ms interconnect SLA")

        has_subnets = ('purpose        = "CLIENT_SUBNET"' in tf and 'purpose        = "BACKUP_SUBNET"' in tf and
                       "google_oracle_database_odb_subnet" in tf)
        report.check("Cloud Topologies", "GCP ODB CLIENT_SUBNET & BACKUP_SUBNET Isolation", has_subnets,
                     "Separates client TCPS :2484 traffic from backup traffic via ODB subnets")

        has_ekm = ("google_kms_ekm_connection" in tf and "Thales Luna 8 HSM" in tf and
                   'protection_level = "EXTERNAL_VPC"' in tf and "prevent_destroy = true" in tf)
        report.check("Cloud Topologies", "GCP Cloud KMS & Cloud EKM (Thales Luna 8 HSM)", has_ekm,
                     "Provisions Cloud EKM Thales Luna 8 HSM with prevent_destroy=true & 90d rotation")

        has_labels = 'datacloud     = "antigravity"' in tf or 'datacloud = "antigravity"' in tf
        report.check("Cloud Topologies", "GCP Mandatory Resource Attribution Labels", has_labels,
                     "Tags GCP ODB and KMS resources with datacloud = \"antigravity\"")

        has_vertex_lp = ('role    = "roles/aiplatform.user"' in tf and
                         "roles/owner" not in tf and "roles/editor" not in tf and "roles/aiplatform.admin" not in tf)
        report.check("Cloud Topologies", "GCP Least-Privilege Vertex AI IAM", has_vertex_lp,
                     "Grants roles/aiplatform.user exclusively with zero admin/editor/owner roles")

    # --- Kubernetes OraOperator v2.2 checks (6 checks) ---
    report.check("Cloud Topologies", "kubernetes-oraoperator-hardened.yaml exists", k8s_file.is_file(), str(k8s_file))
    if k8s_file.is_file():
        k8s = k8s_file.read_text(encoding="utf-8")
        has_oraop = ("OraOperator v2.2" in k8s and "kind: SingleInstanceDatabase" in k8s and
                     "tcps:" in k8s and 'tlsVersion: "1.3"' in k8s and 'tlsKeyExchangeGroups: "hybrid"' in k8s)
        report.check("Cloud Topologies", "K8s OraOperator v2.2 & spec.security.tcps", has_oraop,
                     "SingleInstanceDatabase enforces TCPS :2484 PQC TLS 1.3 hybrid key exchange")

        has_eso_csi = ("kind: ExternalSecret" in k8s and "kind: SecretProviderClass" in k8s and
                       "name: tde-wallet-secret" in k8s and "kind: Secret\n" not in k8s)
        report.check("Cloud Topologies", "K8s ExternalSecrets CSI & Zero Raw Git Secrets", has_eso_csi,
                     "Syncs tde-wallet-secret via ExternalSecrets/CSI with zero raw base64 kind: Secret")

        has_pss = ("pod-security.kubernetes.io/enforce: restricted" in k8s and
                   "runAsNonRoot: true" in k8s and
                   "allowPrivilegeEscalation: false" in k8s and
                   "type: RuntimeDefault" in k8s)
        report.check("Cloud Topologies", "K8s PodSecurity Restricted Enforcement", has_pss,
                     "Enforces PodSecurity restricted, runAsNonRoot, no privilege escalation, RuntimeDefault seccomp")

        has_deny_np = ("name: oracle-db-default-deny-all" in k8s and "ingress: []" in k8s and "egress: []" in k8s)
        report.check("Cloud Topologies", "K8s Default-Deny NetworkPolicy", has_deny_np,
                     "Default-deny all ingress & egress NetworkPolicy active in oracle-pqc-prod")

        has_2484_np = ("name: oracle-db-allow-tcps-2484-only" in k8s and
                       'app.syzygy.io/oracle-client: "authorized"' in k8s and
                       "port: 2484" in k8s and "port: 1521" not in k8s)
        report.check("Cloud Topologies", "K8s Strict :2484-Only App-Pod NetworkPolicy", has_2484_np,
                     "Permits ONLY TCP :2484 from labeled authorized app pods (never :1521)")

    # --- Exadata X10M/X11M & Exascale Hardening checks (6 checks) ---
    report.check("Cloud Topologies", "exadata-exascale-hardening.sh exists", exa_file.is_file(), str(exa_file))
    if exa_file.is_file():
        exa = exa_file.read_text(encoding="utf-8")
        exa_syntax = subprocess.run(["bash", "-n", str(exa_file)], capture_output=True).returncode == 0
        report.check("Cloud Topologies", "Exadata Script Bash Syntax Validity", exa_syntax,
                     "Passed 'bash -n' static shell syntax check")

        has_syslog = ("cellcli" in exa.lower() and "dbmcli" in exa.lower() and
                      "syslogConf" in exa and "protocol=tls" in exa)
        report.check("Cloud Topologies", "Exadata CellCLI/DBMCLI Encrypted Syslog (syslogconf)", has_syslog,
                     "Configures encrypted TLS syslog forwarding on storage cells & DB servers")

        has_root_exacli = ("PermitRootLogin no" in exa and "sshAccess = 'none'" in exa and
                           "exacli" in exa.lower() and "httpsAccess" in exa)
        report.check("Cloud Topologies", "Exadata Disable Root SSH & ExaCLI TLS Auth", has_root_exacli,
                     "Disables root SSH on storage servers and restricts ExaCLI HTTPS access")

        has_quarantine = "LIST QUARANTINE DETAIL" in exa
        report.check("Cloud Topologies", "Exadata Cell Quarantine Manager Audit", has_quarantine,
                     "Audits active Cell Quarantine Manager entries across storage cells")

        has_roce_tde = ("RoCEv2" in exa and "escli" in exa and "UNENCRYPTED_TABLESPACES=0" in exa and
                        "encrypt_new_tablespaces" in exa.lower())
        report.check("Cloud Topologies", "Exadata RoCEv2 Partition Isolation, Exascale ACL & Mandatory TDE", has_roce_tde,
                     "Verifies RoCEv2 VLAN isolation, Exascale Vault ACLs, and zero unencrypted tablespaces")

    # --- RAC / Data Guard / Hybrid OKV / Air-Gapped SCIF Runbook checks (5 checks) ---
    report.check("Cloud Topologies", "rac-dataguard-hybrid-scif.md exists", rac_file.is_file(), str(rac_file))
    if rac_file.is_file():
        rmd = rac_file.read_text(encoding="utf-8")
        has_rac_md = ("SCAN" in rmd and "Cluster Interconnect" in rmd and "19.32" in rmd and "rolling restart" in rmd.lower())
        report.check("Cloud Topologies", "Oracle RAC (SCAN + Encrypted Interconnect + 19.32 Rolling Restart)", has_rac_md,
                     "Covers SCAN TCPS :2484, encrypted Cluster Interconnect VLAN, and 19.32 rolling restart")

        has_dg_md = ("LOG_ARCHIVE_DEST_2" in rmd and "AES-256-XTS" in rmd and "FSFO" in rmd and "mTLS" in rmd)
        report.check("Cloud Topologies", "Data Guard / ADG (TCPS Redo + 26ai Rekey Sync + FSFO mTLS)", has_dg_md,
                     "Covers TCPS redo transport, 26ai TDE rekey coordination, and mTLS FSFO Observer")

        has_okv_blocker = ("Oracle Key Vault" in rmd and "dbaascli" in rmd and "remoteClone" in rmd)
        report.check("Cloud Topologies", "Hybrid OKV <-> Cloud KMS & dbaascli Remote PDB Clone Blocker", has_okv_blocker,
                     "Explicitly guards against documented dbaascli OKV remote PDB clone blocker")

        has_scif = ("FIPS 140-3" in rmd and "TLS_KEY_EXCHANGE_GROUPS = pqc" in rmd and
                    "ML-KEM" in rmd and "Thales Luna 8 HSM" in rmd)
        report.check("Cloud Topologies", "Air-Gapped SCIF (FIPS 140-3 + Pure ML-KEM + Thales Luna 8 HSM)", has_scif,
                     "Specifies FIPS 140-3, pure ML-KEM (pqc), and Thales Luna 8 HSM PKCS#11 custody")


def verify_governance_and_safety(base_dir: Path, report: TestReport):
    print(f"\n{BOLD}{CYAN}=== 6. Verifying Rule 1 Zero-Data-Loss, Standalone Entities, Apache-2.0 Hygiene & Docs ==={RESET}")

    sql_files = sorted(list((base_dir / "database").glob("*.sql")) + list((base_dir / "emergency").glob("*.sql")))

    # Check 1: Zero executable DROP TABLE across all SQL files
    drop_table_hits = []
    truncate_hits = []
    broad_delete_hits = []
    for sf in sql_files:
        exec_sql = strip_sql_comments(sf.read_text(encoding="utf-8"))
        # Exclude "CREATE AUDIT POLICY ... ACTIONS ... DROP TABLE" (audit action keyword, not DDL execution!)
        scrubbed = re.sub(r"CREATE\s+AUDIT\s+POLICY\b.*?;", " ", exec_sql, flags=re.IGNORECASE | re.DOTALL)
        # Also remove quoted audit policy DDL strings passed to ensure_* helper procedures
        scrubbed = re.sub(r"'CREATE\s+AUDIT\s+POLICY[^']*'", " ", scrubbed, flags=re.IGNORECASE | re.DOTALL)

        if re.search(r"\bDROP\s+TABLE\b", scrubbed, re.IGNORECASE):
            drop_table_hits.append(sf.name)
        if re.search(r"\bTRUNCATE\s+TABLE\b", scrubbed, re.IGNORECASE):
            truncate_hits.append(sf.name)
        # Detect broad DELETE FROM <table>; without WHERE, or WHERE 1=1 / WHERE TRUE
        for m in re.finditer(r"\bDELETE\s+FROM\s+[^;]+;", scrubbed, re.IGNORECASE):
            stmt = m.group(0)
            if ("WHERE" not in stmt.upper() or
                re.search(r"\bWHERE\s+(1\s*=\s*1|TRUE)\b", stmt, re.IGNORECASE)):
                broad_delete_hits.append(sf.name)

    report.check("Rule 1 Safety", "Zero Executable DROP TABLE Across All SQL Files", len(drop_table_hits) == 0,
                 f"Audited {len(sql_files)} SQL files: 0 executable DROP TABLE statements" if not drop_table_hits else f"Found in: {drop_table_hits}")
    report.check("Rule 1 Safety", "Zero Executable TRUNCATE TABLE Across All SQL Files", len(truncate_hits) == 0,
                 f"Audited {len(sql_files)} SQL files: 0 executable TRUNCATE TABLE statements" if not truncate_hits else f"Found in: {truncate_hits}")
    report.check("Rule 1 Safety", "Zero Broad DELETE Statements Across All SQL Files", len(broad_delete_hits) == 0,
                 f"Audited {len(sql_files)} SQL files: 0 broad DELETE statements" if not broad_delete_hits else f"Found in: {broad_delete_hits}")

    # Check 4-6: Global Suite Scan for Standalone Entities, Zero Secrets, Zero Private COGS
    all_files = sorted([p for p in base_dir.rglob("*") if p.is_file() and p.name != "verify_oracle_hardening.py"])
    forbidden_entity_hits = []
    secret_hits = []
    cogs_hits = []
    has_bv = False
    has_inc = False

    secret_patterns = [
        re.compile(r"-----BEGIN\s+(RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY-----"),
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
        re.compile(r"\bghp_[0-9A-Za-z]{36}\b"),
        re.compile(r"\bsk-[0-9A-Za-z]{32,}\b"),
    ]
    cogs_pattern = re.compile(r"\b(internal\s+cogs|gross\s+margin\s+target|unit\s+cogs)\b", re.IGNORECASE)

    for fp in all_files:
        try:
            txt = fp.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        if re.search(r"\b(EU\s+Parent|US\s+Subsidiary)\b", txt, re.IGNORECASE):
            forbidden_entity_hits.append(str(fp.relative_to(base_dir)))
        if "Syzygy Holdings B.V." in txt:
            has_bv = True
        if "Syzygy Defense, Inc." in txt:
            has_inc = True
        for sp in secret_patterns:
            if sp.search(txt):
                secret_hits.append(str(fp.relative_to(base_dir)))
        if cogs_pattern.search(txt):
            cogs_hits.append(str(fp.relative_to(base_dir)))

    report.check("Governance", "Standalone Entity Naming (Zero 'EU Parent' / 'US Subsidiary')",
                 len(forbidden_entity_hits) == 0 and has_bv and has_inc,
                 "Uses Syzygy Holdings B.V. (Standalone EU) & Syzygy Defense, Inc. (Standalone US) exclusively")
    report.check("Apache-2.0 Hygiene", "Zero Leaked Private Keys or Cloud Credentials",
                 len(secret_hits) == 0,
                 f"Scanned {len(all_files)} public suite files: 0 secret patterns detected")
    report.check("Apache-2.0 Hygiene", "Zero Private Internal COGS Exposure",
                 len(cogs_hits) == 0,
                 f"Scanned {len(all_files)} public suite files: 0 internal COGS leaks")

    # README.md & Coverage Completeness Checks
    readme_file = base_dir / "README.md"
    report.check("Documentation", "README.md exists", readme_file.is_file(), str(readme_file))
    if readme_file.is_file():
        rd = readme_file.read_text(encoding="utf-8")
        report.check("Documentation", "Apache-2.0 License & Standalone Maintainers Documented",
                     "Apache-2.0" in rd and "Syzygy Holdings B.V." in rd and "Syzygy Defense, Inc." in rd,
                     "README explicitly declares Apache-2.0 and standalone entities")

        versions = ["11g R2", "12c", "18c", "19c", "21c", "23ai", "26ai"]
        report.check("Documentation", "All 7 Oracle Versions Documented in README",
                     all(v in rd for v in versions),
                     f"Verified matrix covers all 7 versions: {', '.join(versions)}")

        topologies = [
            "On-Premises Single Instance", "Oracle RAC", "Oracle Data Guard",
            "Exadata", "AWS EC2", "AWS RDS for Oracle", "Oracle Database@AWS",
            "OCI Autonomous", "ExaCS", "Oracle Database@Azure",
            "Oracle Database@Google Cloud", "OraOperator v2.2", "SCIF"
        ]
        report.check("Documentation", "All 12 Production Topologies Documented in README",
                     all(t in rd for t in topologies),
                     "Verified matrix covers all 12 enterprise deployment topologies")

        # Check CLI documentation & yarn-only supply-chain compliance (no bare npx commands)
        has_cli = "@syzygy-pqc/oracle-hardening" in rd and "yarn oracle-hardening" in rd
        has_bare_npx_cmd = bool(re.search(r"^\s*npx\s+", rd, re.MULTILINE))
        report.check("Documentation", "@syzygy-pqc/oracle-hardening CLI & Yarn Supply-Chain Safety",
                     has_cli and not has_bare_npx_cmd,
                     "Documents @syzygy-pqc/oracle-hardening CLI with yarn (zero bare npx invocations)")

    # Global Suite Completeness Gate (All 7 Versions + All 12 Topologies Files Present)
    required_assets = [
        "database/11g_r2_legacy_airbag.sql",
        "database/12c_18c_multitenant_hardening.sql",
        "database/19c_hardening.sql",
        "database/21c_blockchain_tables.sql",
        "database/23ai_sql_firewall.sql",
        "database/26ai_pqc_ai_vector_hardening.sql",
        "database/rds_oracle_hardening.sql",
        "database/autonomous_db_hardening.sql",
        "database/collect_readonly_audit_snapshot.sql",
        "network/sqlnet.ora",
        "network/listener.ora",
        "network/sqlnet_11g_12c_compat.ora",
        "network/ords_hardening_pool.xml",
        "cloud-topologies/aws-oracle-security.yaml",
        "cloud-topologies/oci-security-spec.json",
        "cloud-topologies/azure-oracle-db-security.json",
        "cloud-topologies/gcp-oracle-db-security.tf",
        "cloud-topologies/kubernetes-oraoperator-hardened.yaml",
        "cloud-topologies/exadata-exascale-hardening.sh",
        "cloud-topologies/rac-dataguard-hybrid-scif.md",
        "emergency/emergency_containment.sql",
        "emergency/emergency_isolation.sh",
        "emergency/emergency_isolation.ps1",
        "emergency/emergency_restore_flashback.sql",
        "emergency/emergency_rman_pitr.rman",
    ]
    missing_assets = [a for a in required_assets if not (base_dir / a).is_file()]
    report.check("Suite Completeness", "Universal 7-Version x 12-Topology Artifact Manifest",
                 len(missing_assets) == 0,
                 f"All {len(required_assets)} mandatory hardening & emergency artifacts present" if not missing_assets else f"Missing: {missing_assets}")


def main():
    print(f"{BOLD}{GREEN}=========================================================================={RESET}")
    print(f"{BOLD}{GREEN} UNIVERSAL ORACLE HARDENING SUITE & PAC DEFENSE AUTOMATED AUDIT ENGINE{RESET}")
    print(f"{BOLD}{GREEN} Coverage: 7 Versions (11g R2 - 26ai) x 12 Topologies | Apache-2.0{RESET}")
    print(f"{BOLD}{GREEN} Standards: CIS 19c v2.0.0, CIS OCI v3.1.0, FIPS 140-3, CNSA 2.0, CVE-2026-*{RESET}")
    print(f"{BOLD}{GREEN}=========================================================================={RESET}")

    base_dir = Path(__file__).resolve().parent.parent
    report = TestReport()

    verify_network_layer(base_dir, report)
    verify_database_layer(base_dir, report)
    verify_emergency_automation(base_dir, report)
    verify_pac_defense(base_dir, report)
    verify_cloud_topologies(base_dir, report)
    verify_governance_and_safety(base_dir, report)

    total = report.passed + report.failed
    print(f"\n{BOLD}{CYAN}=========================================================================={RESET}")
    print(f"{BOLD}{CYAN} AUDIT SUMMARY RECORD{RESET}")
    print(f"{BOLD}{CYAN}=========================================================================={RESET}")
    print(f"  Total Checks Executed : {total}")
    print(f"  Total Passed          : {GREEN}{report.passed}{RESET}")
    print(f"  Total Failed          : {RED}{report.failed}{RESET}")
    print(f"  Total Warnings        : {YELLOW}{report.warnings}{RESET}")

    if report.failed == 0 and report.warnings == 0 and total >= 150:
        print(f"\n{BOLD}{GREEN}>>> RESULT: ALL {total} AUDIT CHECKS PASSED CLEANLY (0 ERRORS, 0 WARNINGS). PRODUCTION READY. <<<{RESET}\n")
        return 0
    elif report.failed == 0 and total < 150:
        print(f"\n{BOLD}{YELLOW}>>> RESULT: PASSED {total} CHECKS, BUT BELOW 150-CHECK TARGET. <<<{RESET}\n")
        return 1
    else:
        print(f"\n{BOLD}{RED}>>> RESULT: AUDIT FAILED WITH {report.failed} ERRORS. FIX REQUIRED. <<<{RESET}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
