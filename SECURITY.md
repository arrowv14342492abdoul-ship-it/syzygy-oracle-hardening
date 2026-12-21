# Security Policy

## Supported Versions

`@syzygy-pqc/oracle-hardening` is maintained under the Apache-2.0 open-source license by **Syzygy Holdings B.V. (Standalone EU Entity)** and **Syzygy Defense, Inc. (Standalone US Entity)**.

| Version | Supported | Notes |
| :--- | :--- | :--- |
| `2.0.x` | Yes | Current production release (7 Oracle versions × 12 topologies, PQC-HNDL-RADAR, AI-VECTOR-SHIELD, SARIF 2.1.0, CycloneDX 1.6 DB-CBOM) |
| `< 2.0` | No | Upgrade to `2.0.0` or later |

## Supply-Chain & Runtime Security Guarantees

1. **Zero Runtime Dependencies (`"dependencies": {}`)**: Uses strictly Node.js (>= 18) standard library built-ins (`node:fs`, `node:path`, `node:crypto`, `node:os`, `node:url`). There is zero third-party npm transitive attack surface.
2. **100% Offline & Zero Telemetry**: The CLI and library perform zero outbound network requests, zero phone-home analytics, and zero credential exfiltration.
3. **Non-Destructive SQL Guarantee**: Neither the hardening pack compiler (`generate`), the emergency containment playbook (`emergency`), nor the read-only snapshot collector (`collect-sql`) ever emits destructive `DROP TABLE`, `DROP VIEW`, `DROP SCHEMA`, `DROP DATABASE`, `DROP MODEL`, `TRUNCATE TABLE`, or broad `DELETE` statements.
4. **TOPO-GUARD Privilege Safety**: Hardening packs generated for managed cloud databases (`aws-rds-oracle` and `oci-autonomous`) strictly enforce zero `SYSDBA` leaks and zero unsupported OS `sqlnet.ora` / `listener.ora` instructions.
5. **Cryptographic Integrity Manifests**: Every generated hardening pack and emergency playbook includes a `manifest.json` recording both `SHA-512` and `SHA3-512` checksums for every artifact.

## Reporting a Vulnerability

If you discover a security vulnerability, false negative on a critical Oracle CVE rule, or a topology-safety bug in `@syzygy-pqc/oracle-hardening`:

1. **Do NOT open a public GitHub issue** for unpatched security vulnerabilities.
2. Submit a private report via **GitHub Security Advisories** at:
   `https://github.com/arrowv14342492abdoul-ship-it/syzygy-oracle-hardening/security/advisories/new`
3. Include:
   - Affected `@syzygy-pqc/oracle-hardening` version and Node.js version
   - Target Oracle version and deployment topology
   - Minimal sanitized reproduction input (never include live credentials, TDE wallets, or production customer data)
4. We aim to acknowledge reports within **48 hours** and issue a verified patch with regression tests within **7 days** for critical findings.
