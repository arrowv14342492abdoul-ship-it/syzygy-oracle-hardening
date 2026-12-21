# Contributing to `@syzygy-pqc/oracle-hardening`

Thank you for contributing to `@syzygy-pqc/oracle-hardening`! This project is 100% free and open source under the **Apache License 2.0**, maintained by **Syzygy Holdings B.V. (Standalone EU Entity)** and **Syzygy Defense, Inc. (Standalone US Entity)**.

## Core Engineering Invariants

All pull requests **must** preserve the following invariants:

1. **Zero External Runtime Dependencies**: `"dependencies": {}` in `package.json` must remain empty. Only standard Node.js (>= 18) built-in ESM modules (`node:fs`, `node:path`, `node:crypto`, `node:os`, `node:url`, `node:test`, `node:assert/strict`) are permitted.
2. **Non-Destructive SQL Guarantee**: Never emit `DROP TABLE`, `DROP VIEW`, `DROP SCHEMA`, `DROP DATABASE`, `DROP MODEL`, `TRUNCATE TABLE`, or broad `DELETE` statements in any generated SQL template, rollback script, emergency playbook, or rule remediation.
3. **TOPO-GUARD Matrix Invariants**:
   - Every change to `src/generator.mjs` must preserve all **7 Oracle versions × 12 topologies = 84 combinations**.
   - `aws-rds-oracle` packs must strictly use `rdsadmin.rdsadmin_util` and contain zero `SYSDBA` or OS `sqlnet.ora` / `listener.ora` artifacts.
   - `oci-autonomous` packs must strictly use `ADMIN` / `DBMS_CLOUD_ADMIN` and contain zero `SYSDBA` or OS `sqlnet.ora` / `listener.ora` artifacts.
4. **Deterministic & Offline Execution**: Audit results, SARIF 2.1.0 outputs, and CycloneDX 1.6 DB-CBOM outputs must be 100% deterministic with zero external network calls.

## Development Workflow

```bash
# 1. Clone the repository
git clone https://github.com/arrowv14342492abdoul-ship-it/syzygy-oracle-hardening.git
cd syzygy-oracle-hardening

# 2. Run the full zero-dependency Node.js test suite (Node >= 18)
npm test
# or directly:
node --test test/oracleHardening.test.mjs

# 3. Verify the CLI locally
node ./bin/syzygy-oracle-hardening.mjs --help
node ./bin/syzygy-oracle-hardening.mjs --version
```

## Adding a New Audit Rule

1. Register any new CVE metadata in `src/matrix.mjs` (`ORACLE_CVE_REGISTRY`).
2. Add the deterministic rule in `src/rulesEngine.mjs` (`AUDIT_RULES`) with:
   - Unique ID (`ORCL-<DOMAIN>-<NNN>`)
   - One of the 8 canonical categories
   - Accurate 1-indexed file & line reporting (`findFirstMatch`)
   - Compliance framework tags & actionable non-destructive remediation
3. Add both positive (vulnerable fixture) and negative (hardened fixture) unit tests in `test/oracleHardening.test.mjs`.

## License

By submitting a contribution, you agree that your work is licensed under the [Apache License 2.0](./LICENSE).
