/**
 * @fileoverview Unified public ESM entry point for @syzygy-pqc/oracle-hardening v2.0.0.
 * Zero external dependencies — pure Node.js built-ins only.
 *
 * Copyright 2026 Syzygy Holdings B.V. (Standalone EU Entity) & Syzygy Defense, Inc. (Standalone US Entity).
 * Licensed under the Apache License, Version 2.0.
 */

export {
  PACKAGE_NAME,
  PACKAGE_VERSION,
  PACKAGE_AUTHOR,
  SEVERITY_LEVELS,
  SEVERITY_RANK,
  RULE_CATEGORIES,
  ORACLE_VERSIONS,
  DEPLOYMENT_TOPOLOGIES,
  ORACLE_CVE_REGISTRY,
  COMPLIANCE_FRAMEWORKS,
  getOracleVersion,
  getDeploymentTopology,
  listOracleVersions,
  listDeploymentTopologies,
  compareRuVersion,
} from './matrix.mjs';

export {
  AUDIT_RULES,
  listRules,
  auditFiles,
  auditDirectory,
  runPqcHndlRadar,
  exceedsFailThreshold,
} from './rulesEngine.mjs';

export {
  generateHardeningPack,
  generateEmergencyPlaybook,
  generateReadOnlyCollectorSql,
} from './generator.mjs';

export {
  formatTextReport,
  formatMarkdownReport,
  formatSarif210,
  formatCycloneDx16Cbom,
} from './reporters.mjs';
