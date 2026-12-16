// L6：公共 API 汇总（纯 re-export）。
export { VERSION } from './version.mjs';
export { UsageError, PolicyError, ManifestError, ScenarioError, ERR_USAGE, ERR_POLICY, ERR_MANIFEST, ERR_SCENARIO } from './errors.mjs';
export {
  VERDICTS, EXIT_CODES, effectOfSeverity, verdictFromFindings, exitCodeForVerdict, combineProofStatuses,
} from './verdict.mjs';
export {
  RULES, RULES_BY_CODE, RULE_ORDER, BREACH_CODES, WITNESS_KINDS, LAYERS, LAYER_LABELS, SEVERITIES, DECIDING_SEVERITIES, finding,
} from './rules.mjs';
export {
  LEVELS, LATEST_VERSION, SUPPORTED_VERSIONS, ADMISSION_CONFIG_API_VERSION,
  BASELINE_CAPABILITIES, RESTRICTED_ADD_CAPABILITIES, RESTRICTED_VOLUME_TYPES, VOLUME_TYPES,
  SELINUX_TYPES, SELINUX_TYPES_SINCE_1_31, SAFE_SYSCTLS, CHECK_GATES, LINUX_ONLY_CHECKS, PROBE_NAMES, LIFECYCLE_HOOKS,
  isPlainObject, isStringArray, isNonEmptyString, parseVersion, versionAtLeast, versionLessThan, normalizeVersion,
  isKnownLevel, isBaselineCapability, isRestrictedVolumeType, allowedSeLinuxTypes, allowedSysctls,
} from './pss.mjs';
export {
  SCHEMA, SECTIONS, OPAQUE, DIAL_SPECS, DEFAULTS, DIAL_NAMES, ENUM_DIAL_NAMES, LIST_DIAL_NAMES, copyDialValue,
  validatePolicy, opaqueDials, getDial, setDial, clonePolicy,
} from './policy.mjs';
export { SUBMITTER_KINDS, CLUSTER, clusterFor, validateCluster, resolveSubmitter, hasNamespace } from './cluster.mjs';
export {
  LABEL_PREFIX, ENFORCE_LABEL, ENFORCE_VERSION_LABEL, AUDIT_LABEL, AUDIT_VERSION_LABEL, WARN_LABEL, WARN_VERSION_LABEL,
  SCOPE_NAMESPACES, renderPsa, renderedNamespaceCount, renderedLabelCount, renderedExemptionCount,
} from './render.mjs';
export { CHECK_ORDER, normalizeRequest, evaluateChecks, decisionLabel, admit, validatePsa } from './engine.mjs';
export { provePolicy } from './proof.mjs';
export {
  KIND_OF_CODE, ALL_DIALS, PROBE_ATTEMPTS, isDeviant, resetDial, isolateDial, effectiveConfig, collectWitnesses,
} from './witness.mjs';
export { OBLIGATION_CODES, CODE_TO_OBLIGATION, auditPolicy, crossCheck } from './audit.mjs';
export {
  render, renderText, renderJson, renderMarkdown, requestLabel, observationLabel, necessityLabel, layerShort,
  VERDICT_MARK, severityTag,
} from './report.mjs';
export { USAGE, parseArgs, loadPolicy, run, renderRules, renderExplain } from './cli.mjs';
