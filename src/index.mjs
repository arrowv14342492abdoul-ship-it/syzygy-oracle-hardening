/**
 * @fileoverview Unified public ESM entry point for @syzygy-pqc/oracle-hardening v3.0.0.
 * Re-exports all v2.0 and v3.0 public functions, rule arrays, and constants across all 11 modules.
 * Zero external dependencies — pure Node.js (>=18) ESM built-ins only.
 *
 * Copyright 2026 Syzygy Holdings B.V. (Standalone EU Entity) & Syzygy Defense, Inc. (Standalone US Entity).
 * Licensed under the Apache License, Version 2.0.
 */

// L0: Canonical Matrix (7 Versions, 20 Topologies, 16 CVEs, 14 Frameworks, 12 Categories)
export {
  PACKAGE_NAME,
  PACKAGE_VERSION,
  PACKAGE_AUTHOR,
  V3_SCHEMA_BASE_URI,
  SEVERITY_LEVELS,
  SEVERITY_RANK,
  RULE_CATEGORIES,
  ORACLE_VERSIONS,
  DEPLOYMENT_TOPOLOGIES,
  ORACLE_CVE_REGISTRY,
  COMPLIANCE_FRAMEWORKS,
  buildV3Envelope,
  getOracleVersion,
  getDeploymentTopology,
  listOracleVersions,
  listDeploymentTopologies,
  listOracleCves,
  listComplianceFrameworks,
  compareRuVersion,
  isDec2026CspuCompliant,
} from './matrix.mjs';

// L1: Live Wire Prober (RFC 8446 Empty-key_share HRR, 2-Seg MSS, ezTLS, Safe XDB, ORDS/APEX/MCP)
export {
  DEFAULT_WIRE_RATE_MS,
  DEFAULT_WIRE_TIMEOUT_MS,
  TLS_CIPHER_NAMES,
  TLS_GROUP_NAMES,
  TLS_NAMED_GROUPS,
  TNS_PACKET_TYPES,
  WIRE_PROBER_MAX_TARGETS,
  WIRE_RULES,
  buildTlsClientHello,
  buildTnsAnoProbePacket,
  buildTnsConnectPacket,
  enforceTargetCap,
  parseProbeTarget,
  parseTlsServerResponse,
  parseTnsPacket,
  probeMtuBlackhole,
  probeOrdsApexMcp,
  probeTlsPqcHrr,
  probeTnsAndXdbSafe,
  runLiveWireProbe,
} from './wireProber.mjs';

// L1: LEGACY-AIRBAG v3 (CMAN 26ai / Sidecar), Passwordless PKCS#12 Wallet & JKS/PKCS12 Trust Scanner
export {
  AIRBAG_TRUST_RULES,
  DISTRUSTED_CA_REGISTRY,
  PKCS12_OIDS,
  compileFips1403WalletMigration,
  compileLegacyAirbag,
  decodeAsn1Oid,
  derWrap,
  encodeAsn1Oid,
  inspectPkcs12Buffer,
  inspectPkcs12Wallet,
  parseAsn1Node,
  parseJksCertificates,
  parsePemCertificates,
  pkcs12Kdf,
  scanTrustStores,
} from './airbagTrust.mjs';

// L1: 3-Tier Dual-PQC/Ed25519 Receipt Sealing, 4-Plane Mosca HNDL & OPSEC Selective-Disclosure Merkle Proofs
export {
  buildMerkleAuditTree,
  canonicalizeJson,
  computeMoscaHndlScore,
  createSelectiveDisclosure,
  detectPqcSigningTier,
  dualHashV2,
  extractAuditLeavesFromArtifact,
  signReceipt,
  verifyReceipt,
  verifySelectiveDisclosure,
} from './pqcReceipt.mjs';

// L2: Polyglot Oracle Driver PQC Interoperability Matrix
export {
  evaluatePqcInteropMatrix,
  evaluatePqcInteropMatrixSync,
  scanDriverFileMap,
  scanRepoOracleDrivers,
} from './driverInterop.mjs';

// L1: ORACLE-PATHFINDER 5-Tier Attack-Path Graph Solver, Dinic Min-Cut & CBAC-INHERIT-BREAKER
export {
  PATHFINDER_RULES,
  analyzeCbacAndInheritHijacks,
  buildAttackGraph,
  exportAttackGraphFormat,
  runAttackPathAnalysis,
  solveShortestAttackPaths,
  synthesizeMinNonBreakingCut,
} from './pathfinderGraph.mjs';

// L1: AI-AGENT-SQLFW-MLE-SHIELD (Vector/GraphRAG/Iceberg, DeepSec/MCP, SQLFW Forge, MLE Wasm, Policy-SAT)
export {
  AI_AGENT_SHIELD_RULES,
  auditAiVectorGraphIceberg,
  auditDeepSecAndAgents,
  auditMleSandbox,
  auditSideChannelsAndPolicySat,
  runAiAgentShieldAudit,
  synthesizeSqlFirewallPack,
} from './aiAgentShield.mjs';

// L2: PARITY-LATTICE, TDE-GROVER-LINEAGE, SOVEREIGN-MESH-FENCE, RDS-SUNSET-2027, RANSOM-BREAKER v3 & BLASTSIM
export {
  KMS_ASSURANCE_RANK,
  PARITY_FENCE_RULES,
  RDS_CUSTOM_EOS_ISO,
  analyzeTdeGroverLineage,
  auditRansomBreakerV3,
  compileRdsCustomMigration,
  evaluateSovereignMeshFence,
  runCrossTopologyParity,
  simulateHardeningBlastRadius,
} from './parityFence.mjs';

// L3: Unified 179-Rule Deterministic Engine
export {
  AUDIT_RULES,
  listRules,
  auditFiles,
  auditDirectory,
  runPqcHndlRadar,
  exceedsFailThreshold,
} from './rulesEngine.mjs';

// L3: TOPO-GUARD 7Vx20T Hardening Compiler, RANSOM-BREAKER v3 Playbooks & Read-Only Collector v3
export {
  resolveKexGroups,
  generateHardeningPack,
  generateEmergencyPlaybook,
  generateReadOnlyCollectorSql,
} from './generator.mjs';

// L3: Reporters (Text, Markdown, SARIF 2.1.0 + codeFlows, CycloneDX 1.6 DB-CBOM + Mosca HNDL)
export {
  formatTextReport,
  formatMarkdownReport,
  formatSarif210,
  formatCycloneDx16Cbom,
} from './reporters.mjs';
