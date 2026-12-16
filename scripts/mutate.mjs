#!/usr/bin/env node
// 门禁④：变异测试 —— 故意把实现改坏，验证测试红在该红的用例上；并对 scripts/check-rules-sync.mjs 做受控实验，
// 确认它的每条断言都能被证伪（否则「门禁通过」只是空话，铁律 11/127/130）。
//
// 每条变异：{ id, why, file, find, replace, expect }。
//   · find 必须在目标文件里恰好出现一次（--lint 会先核对，避免变异落到另一个函数上，铁律 159）；
//   · expect 必须是 test/*.test.mjs 里逐字存在的用例名，且该用例必须真的因为这次变异而变红。
// 状态：
//   被杀 —— 测试失败，且失败集合包含 expect 用例；
//   存活 —— 测试仍然全绿（变异等价或断言不足，不允许留着）；
//   指错 —— 测试红了，但红在别的用例上（说明 expect 选错或变异打到了别处）；
//   无效 —— find 在目标文件里出现次数不是 1（变异没落下去）。
//
// 对账受控实验（SYNC_EXPERIMENTS）：把 check-rules-sync.mjs 的每类检查各改坏一处，确认脚本真的报红。
//
// 用法：
//   node scripts/mutate.mjs                 # 全量
//   node scripts/mutate.mjs V01,V02,S01     # 只跑指定 id
//   node scripts/mutate.mjs --lint          # 只核对 find 唯一性与 expect 合法性
import { spawnSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');

const T = {
  version: 'version：VERSION 与 package.json 一致',
  errors: 'errors：四类错误的 name 与 code',
  effect: 'verdict：effectOfSeverity 映射（critical/error→bypassable，unproven→unproven，warning→null）',
  verdictFindings: 'verdict：verdictFromFindings 优先级 bypassable > unproven > sound',
  exitCode: 'verdict：exitCodeForVerdict 与未知结论回落 2',
  combine: 'verdict：combineProofStatuses 合成顺序 unsound > unproven > sound',
  findingThrow: 'rules：finding 构造 —— 键序固定、witness 条件展开、未知规则码抛错',
  rulesDist: 'rules：层级 / 严重度分布固定',
  rulesLayer: '规则表：层级分布（level/mode/version/scope/exemption/meta）与 meta 只放弃权',
  rulesKinds: '规则表：WITNESS_KINDS 与带 witnessKind 的规则一一对应且无重复',
  rulesLabels: '规则表：LAYER_LABELS 覆盖每个层级且含中文说明',
  rulesBreach: '规则表：BREACH_CODES 只含会改变结论且 breach=true 的规则码',
  findingWitness: 'finding：带 witness 才出现 witness 键，字段与规则表一致',
  pssConst: 'pss：LEVELS / LATEST_VERSION / SUPPORTED_VERSIONS / ADMISSION_CONFIG_API_VERSION 固定',
  pssCaps: 'pss：BASELINE_CAPABILITIES 13 项与 RESTRICTED_ADD_CAPABILITIES / RESTRICTED_VOLUME_TYPES / VOLUME_TYPES',
  pssSysctl: 'pss：SELINUX_TYPES 与 SAFE_SYSCTLS 按版本分批',
  pssGates: 'pss：CHECK_GATES 18 项与版本门槛，LINUX_ONLY_CHECKS 三项',
  pssPlain: 'pss：isPlainObject / isStringArray / isNonEmptyString',
  pssVersion: 'pss：parseVersion / versionAtLeast / versionLessThan / normalizeVersion',
  pssHelpers: 'pss：isKnownLevel / isBaselineCapability / isRestrictedVolumeType / allowedSeLinuxTypes / allowedSysctls',
  polConst: 'policy：常量 SCHEMA / SECTIONS / OPAQUE 固定',
  polDefaults: 'policy：默认值是一份严格策略（DIAL_SPECS 7 项，默认与 DEFAULTS 一致）',
  polMinimal: 'policy：minimal 归一为全默认值，缺 name 时为 unnamed，不修改输入',
  polEnum: 'policy：enum dial 非法取值 / 非字符串抛 PolicyError',
  polList: 'policy：list dial 非数组 / 非法项 / 重复项抛 PolicyError',
  polOpaque: 'policy：opaque 对两类 dial 都合法，opaqueDials 按登记顺序',
  polUnknown: 'policy：未知顶层字段 / 未知节内字段 / 节类型不对 / 非对象抛 PolicyError',
  polSchema: 'policy：schema 不符 / name 非空字符串校验',
  polHelpers: 'policy：getDial / setDial / clonePolicy 语义',
  clConst: 'cluster：常量 CLUSTER（命名空间与 4 个提交者）固定',
  clCopy: 'cluster：clusterFor 返回深拷贝（改结果不影响常量与下一次调用）',
  clValidate: 'cluster：validateCluster 拒绝非法集群（ManifestError）',
  clResolve: 'cluster：resolveSubmitter 解析提交者，未知引用抛 ScenarioError',
  clHas: 'cluster：hasNamespace 判断命名空间是否登记',
  rdLabels: 'render：标签常量固定（pod-security.kubernetes.io/ 前缀六个标签）',
  rdScopes: 'render：SCOPE_NAMESPACES 三种范围',
  rdStrict: 'render：默认严格策略渲染 —— 3 个命名空间各 6 个标签、豁免为空',
  rdDial: 'render：各 dial 偏离映射到标签与 AdmissionConfiguration',
  rdOpaque: 'render：opaque 按默认值渲染，不修改策略',
  rdCount: 'render：renderedNamespaceCount / renderedLabelCount / renderedExemptionCount 计数',
  enReq: 'engine：normalizeRequest 校验字段并拒绝不合法请求',
  enNorm: 'engine：normalizeRequest 归一 Pod 与容器默认值',
  enLevel: 'engine：evaluateChecks 级别（privileged 不检查 / baseline 只跑 baseline / restricted 跑两档）',
  enGate: 'engine：evaluateChecks 版本门槛（v1.22 / v1.33 / v1.34 的 host-probes 与 run-as-non-root-user）',
  enLinux: 'engine：evaluateChecks Linux only（v1.25+ windows 跳过三项）',
  en18: 'engine：18 项检查逐项触发',
  enInherit: 'engine：runAsNonRoot / runAsUser / seccompProfile 容器级优先否则继承 Pod 级',
  enExempt: 'engine：admit 豁免先于一切检查（usernames → runtimeClasses → namespaces）',
  enEffective: 'engine：admit 生效级别来自命名空间标签或回落默认值',
  enStrict: 'engine：admit 默认严格策略下放行与拦截',
  enDecision: 'engine：decisionLabel 文案契约',
  enUnknown: 'engine：admit 拒绝未登记命名空间与提交者（ScenarioError）',
  enBadLabel: 'engine：admit 拒绝非法标签值（ManifestError）',
  enValidatePsa: 'engine：validatePsa 接受合法清单并拒绝非法结构',
  prDefault: 'proof：默认严格策略 11 条义务全 sound，status sound，opaqueDials 空',
  prDeviate: 'proof：各 dial 偏离 → 对应义务 unsound 且其余义务 sound',
  prDormantExempt: 'proof：休眠 —— exemptions.namespaces 含 payments 时 P-PAYMENTS-LABELED 判 sound',
  prDormantMode: 'proof：休眠 —— enforce.mode=audit-warn 时被 mode 遮蔽的义务判 sound，scope 缺口仍判 unsound',
  prOpaqueOne: 'proof：单个 opaque dial 产生 OPAQUE-* 义务在最前并阻塞相关义务',
  prOpaqueOrder: 'proof：多 opaque 的顺序与阻塞范围（opaque 义务按 dial 登记顺序排在最前）',
  prClaim: 'proof：claim 文案契约（全部 11 条义务）',
  wiKinds: 'witness：KIND_OF_CODE 与规则表 witnessKind 一一对应，ALL_DIALS 等于 DIAL_NAMES',
  wiDeviant: 'witness：isDeviant 对默认 / opaque / 缺失返回 false，对偏离返回 true',
  wiHelpers: 'witness：resetDial / isolateDial / effectiveConfig 语义与不改输入',
  wiOpaqueSkip: 'witness：默认严格策略与 opaque 策略无见证；相关 dial 为 opaque 时跳过探针',
  wiSingle: 'witness：11 个单缺陷探针的见证内容（根因 dial、受控归因、观测字段、message）',
  wiMasked: 'witness：masked 归因 —— 被其它偏离 dial 遮蔽时隔离后独立复现',
  wiMulti: 'witness：multi-bypass-all 的 6 条见证与必要性分布',
  auObligation: 'audit：OBLIGATION_CODES 与 CODE_TO_OBLIGATION 覆盖 11 条义务与 11 条规则码',
  auSingle: 'audit：单缺陷策略 —— bypassable，发现与见证一一对应，subject 等于根因 dial',
  auMulti: 'audit：multi-bypass —— 4 条发现按规则表顺序排列，全部 controlled',
  auOpaque: 'audit：opaque 策略 —— 仅 PS112，无见证，message 列出全部 opaque dial，结论 unproven',
  auCross: 'audit：crossCheck 四条判据各自触发并给出矛盾说明',
  fxSingle: '夹具矩阵：单缺陷夹具 ps101..ps111 只命中对应规则码（ps105 连带 ps104、ps106 连带 ps107）',
  rpLayer: 'report：layerShort 取标签首段，未知层级回落原名',
  rpRequest: 'report：requestLabel 覆盖普通请求、runtimeClassName 与多容器',
  rpObs: 'report：observationLabel —— 放行/拦截与决策描述（缺失字段不得把 undefined 打上屏幕）',
  rpNec: 'report：necessityLabel 受控与遮蔽两种描述',
  rpSound: 'report：renderText —— sound 无发现时的屏幕文案与退出码行',
  rpBypass: 'report：renderText —— bypassable 分组、见证三行（请求/观测/归因）与 verbose 展开',
  rpUnproven: 'report：renderText —— unproven 分组与 opaque 说明（不把不知道当没问题）',
  rpExitLast: 'report：renderText —— 屏幕渲染契约：退出码行永远是最后一行',
  rpJson: 'report：renderJson —— schema 与字段契约（含 witness 条件展开）',
  rpMd: 'report：renderMarkdown —— 标题、结论、义务表、发现表与见证列表',
  rpDispatch: 'report：render 按 format 分派（json / markdown / md / text 缺省）',
  cliParse: 'cli：parseArgs 解析子命令、位置参数与选项',
  cliReject: 'cli：parseArgs 拒绝未知选项、非法 format、缺值',
  cliLoad: 'cli：loadPolicy 读文件、缺路径 / 读不到 / 坏 JSON / 非法策略的错误类型',
  cliBasic: 'cli：run 基础命令 —— --version / --help / 无子命令',
  cliQuiet: 'cli：run audit --quiet 只留结论行与退出码行',
  cliRules: 'cli：run rules 的 text 与 json / markdown',
  cliExplain: 'cli：run explain 大小写归一、缺码与未知码',
  cliUnknownCmd: 'cli：run 未知子命令抛 UsageError',
  cliRenderRules: 'cli：renderRules 文本按层级分组与计数',
  cliRenderExplain: 'cli：renderExplain 两种判据分支',
  cliBinErr: 'cli：bin 入口 —— 错误映射到退出码 2 且 stderr 带「退出码：2」',
  cliApi: 'cli：API —— index.mjs 导出全部 119 个符号',
};

const MUTATIONS = [
  // ── version / errors / verdict ───────────────────────────────
  { id: 'V01', why: '版本号改成 9.9.9', file: 'src/version.mjs', find: "export const VERSION = '0.1.0';", replace: "export const VERSION = '9.9.9';", expect: T.version },
  { id: 'V02', why: 'UsageError 的 code 换成 ERR_POLICY', file: 'src/errors.mjs', find: "    this.name = 'UsageError';\n    this.code = ERR_USAGE;", replace: "    this.name = 'UsageError';\n    this.code = ERR_POLICY;", expect: T.errors },
  { id: 'V03', why: 'ScenarioError 的 name 拼错', file: 'src/errors.mjs', find: "    this.name = 'ScenarioError';", replace: "    this.name = 'ScenarioErr';", expect: T.errors },
  { id: 'V04', why: 'effectOfSeverity 漏掉 error 档', file: 'src/verdict.mjs', find: "  if (severity === 'critical' || severity === 'error') return VERDICTS.BYPASSABLE;", replace: "  if (severity === 'critical') return VERDICTS.BYPASSABLE;", expect: T.effect },
  { id: 'V05', why: 'effectOfSeverity 把 unproven 映射成 bypassable', file: 'src/verdict.mjs', find: "  if (severity === 'unproven') return VERDICTS.UNPROVEN;", replace: "  if (severity === 'unproven') return VERDICTS.BYPASSABLE;", expect: T.effect },
  { id: 'V06', why: 'verdictFromFindings 把 unproven 抬成 bypassable', file: 'src/verdict.mjs', find: "    if (effect === VERDICTS.UNPROVEN) verdict = VERDICTS.UNPROVEN;", replace: "    if (effect === VERDICTS.UNPROVEN) verdict = VERDICTS.BYPASSABLE;", expect: T.verdictFindings },
  { id: 'V07', why: 'unproven 退出码改成 2', file: 'src/verdict.mjs', find: "  if (verdict === VERDICTS.UNPROVEN) return EXIT_CODES.UNPROVEN;", replace: "  if (verdict === VERDICTS.UNPROVEN) return EXIT_CODES.USAGE;", expect: T.exitCode },
  { id: 'V08', why: 'combineProofStatuses 先判 unproven 再判 unsound', file: 'src/verdict.mjs', find: "  if (statuses.includes('unsound')) return 'unsound';\n  if (statuses.includes('unproven')) return 'unproven';", replace: "  if (statuses.includes('unproven')) return 'unproven';\n  if (statuses.includes('unsound')) return 'unsound';", expect: T.combine },

  // ── rules ────────────────────────────────────────────────────
  { id: 'V09', why: 'finding 对未登记规则码不再抛错', file: 'src/rules.mjs', find: "  if (!rule) throw new Error(`未登记的规则码：${code}`);", replace: "  if (!rule) return null;", expect: T.findingThrow },
  { id: 'V10', why: 'finding 带 witness 时写成 null', file: 'src/rules.mjs', find: "    ...(witness ? { witness } : {}),", replace: "    ...(witness ? { witness: null } : {}),", expect: T.findingWitness },
  { id: 'V11', why: 'LAYERS 漏掉 meta', file: 'src/rules.mjs', find: "export const LAYERS = ['level', 'mode', 'version', 'scope', 'exemption', 'meta'];", replace: "export const LAYERS = ['level', 'mode', 'version', 'scope', 'exemption'];", expect: T.rulesDist },
  { id: 'V12', why: 'LAYER_LABELS 的 level 标签缺分隔符', file: 'src/rules.mjs', find: "  level: '强制级别层 —— enforce 级别从 restricted 降档，restricted 专属或全部检查不再执行',", replace: "  level: '强制级别层：enforce 级别从 restricted 降档，restricted 专属或全部检查不再执行',", expect: T.rulesLabels },
  { id: 'V13', why: 'PS101 严重度从 critical 降成 warning', file: 'src/rules.mjs', find: "  { code: 'PS101', layer: 'level', severity: 'critical', title: 'baseline-level',", replace: "  { code: 'PS101', layer: 'level', severity: 'warning', title: 'baseline-level',", expect: T.rulesDist },
  { id: 'V14', why: 'WITNESS_KINDS 漏掉 baseline-level', file: 'src/rules.mjs', find: "  'baseline-level', 'privileged-level', 'enforce-label-missing',", replace: "  'privileged-level', 'enforce-label-missing',", expect: T.rulesKinds },
  { id: 'V15', why: 'BREACH_CODES 漏掉 error 档规则', file: 'src/rules.mjs', find: "  RULES.filter((r) => r.breach && (r.severity === 'critical' || r.severity === 'error')).map((r) => r.code),", replace: "  RULES.filter((r) => r.breach && r.severity === 'critical').map((r) => r.code),", expect: T.rulesBreach },
  { id: 'V16', why: 'RULE_ORDER 变成负数下标', file: 'src/rules.mjs', find: "export const RULE_ORDER = new Map(RULES.map((r, i) => [r.code, i]));", replace: "export const RULE_ORDER = new Map(RULES.map((r, i) => [r.code, -i]));", expect: 'rules：13 条规则码 PS101..PS113 按登记顺序排列' },

  // ── pss ──────────────────────────────────────────────────────
  { id: 'V17', why: 'LATEST_VERSION 退回 v1.33', file: 'src/pss.mjs', find: "export const LATEST_VERSION = 'v1.34';", replace: "export const LATEST_VERSION = 'v1.33';", expect: T.pssConst },
  { id: 'V18', why: 'SUPPORTED_VERSIONS 漏掉 v1.33', file: 'src/pss.mjs', find: "export const SUPPORTED_VERSIONS = ['v1.22', 'v1.33', 'v1.34'];", replace: "export const SUPPORTED_VERSIONS = ['v1.22', 'v1.34'];", expect: T.pssConst },
  { id: 'V19', why: 'BASELINE_CAPABILITIES 漏掉 NET_BIND_SERVICE', file: 'src/pss.mjs', find: "  'NET_BIND_SERVICE', 'SETFCAP', 'SETGID', 'SETPCAP', 'SETUID', 'SYS_CHROOT',", replace: "  'SETFCAP', 'SETGID', 'SETPCAP', 'SETUID', 'SYS_CHROOT',", expect: T.pssCaps },
  { id: 'V20', why: 'RESTRICTED_ADD_CAPABILITIES 换成 NET_ADMIN', file: 'src/pss.mjs', find: "export const RESTRICTED_ADD_CAPABILITIES = ['NET_BIND_SERVICE'];", replace: "export const RESTRICTED_ADD_CAPABILITIES = ['NET_ADMIN'];", expect: T.pssCaps },
  { id: 'V21', why: 'RESTRICTED_VOLUME_TYPES 漏掉 secret', file: 'src/pss.mjs', find: "  'configMap', 'csi', 'downwardAPI', 'emptyDir', 'ephemeral', 'persistentVolumeClaim', 'projected', 'secret',", replace: "  'configMap', 'csi', 'downwardAPI', 'emptyDir', 'ephemeral', 'persistentVolumeClaim', 'projected',", expect: T.pssCaps },
  { id: 'V22', why: 'VOLUME_TYPES 漏掉 hostPath', file: 'src/pss.mjs', find: "export const VOLUME_TYPES = [...RESTRICTED_VOLUME_TYPES, 'hostPath'];", replace: "export const VOLUME_TYPES = [...RESTRICTED_VOLUME_TYPES];", expect: T.pssCaps },
  { id: 'V23', why: 'SELINUX_TYPES_SINCE_1_31 多塞一个类型', file: 'src/pss.mjs', find: "export const SELINUX_TYPES_SINCE_1_31 = ['container_engine_t'];", replace: "export const SELINUX_TYPES_SINCE_1_31 = ['container_engine_t', 'container_runtime_t'];", expect: T.pssSysctl },
  { id: 'V24', why: 'ip_local_reserved_ports 的 since 改成 null', file: 'src/pss.mjs', find: "  { name: 'net.ipv4.ip_local_reserved_ports', since: 'v1.27' },", replace: "  { name: 'net.ipv4.ip_local_reserved_ports', since: null },", expect: T.pssSysctl },
  { id: 'V25', why: 'host-probes 版本门槛改成 v1.33', file: 'src/pss.mjs', find: "  'baseline/host-probes': 'v1.34',", replace: "  'baseline/host-probes': 'v1.33',", expect: T.pssGates },
  { id: 'V26', why: 'run-as-non-root-user 版本门槛改成 null', file: 'src/pss.mjs', find: "  'restricted/run-as-non-root-user': 'v1.23',", replace: "  'restricted/run-as-non-root-user': null,", expect: T.pssGates },
  { id: 'V27', why: 'LINUX_ONLY_CHECKS 漏掉 capabilities', file: 'src/pss.mjs', find: "  'restricted/allow-privilege-escalation', 'restricted/seccomp', 'restricted/capabilities',", replace: "  'restricted/allow-privilege-escalation', 'restricted/seccomp',", expect: T.pssGates },
  { id: 'V28', why: 'isPlainObject 把数组也当对象', file: 'src/pss.mjs', find: "  return typeof value === 'object' && value !== null && !Array.isArray(value);", replace: "  return typeof value === 'object' && value !== null;", expect: T.pssPlain },
  { id: 'V29', why: 'isNonEmptyString 接受空串', file: 'src/pss.mjs', find: "  return typeof value === 'string' && value.length > 0;", replace: "  return typeof value === 'string' && value.length >= 0;", expect: T.pssPlain },
  { id: 'V30', why: 'parseVersion 解析失败返回 {0,0}', file: 'src/pss.mjs', find: "  if (!m) return null;", replace: "  if (!m) return { major: 0, minor: 0 };", expect: T.pssVersion },
  { id: 'V31', why: 'versionAtLeast 的 minor 比较把 >= 写成 >', file: 'src/pss.mjs', find: "  return pa.minor >= pb.minor;", replace: "  return pa.minor > pb.minor;", expect: T.pssVersion },
  { id: 'V32', why: 'versionAtLeast 无法解析时返回 true', file: 'src/pss.mjs', find: "  if (!pa || !pb) return false;", replace: "  if (!pa || !pb) return true;", expect: T.pssVersion },
  { id: 'V33', why: 'versionLessThan 相等也判 true', file: 'src/pss.mjs', find: "  return versionAtLeast(b, a) && a !== b;", replace: "  return versionAtLeast(b, a);", expect: T.pssVersion },
  { id: 'V34', why: 'normalizeVersion latest 返回 v1.22', file: 'src/pss.mjs', find: "  if (value === 'latest') return LATEST_VERSION;", replace: "  if (value === 'latest') return 'v1.22';", expect: T.pssVersion },
  { id: 'V35', why: 'isKnownLevel 只认 restricted', file: 'src/pss.mjs', find: "  return LEVELS.includes(value);", replace: "  return value === 'restricted';", expect: T.pssHelpers },
  { id: 'V36', why: 'isBaselineCapability 恒返回 false', file: 'src/pss.mjs', find: "  return BASELINE_CAPABILITIES.includes(cap);", replace: "  return false;", expect: T.pssHelpers },
  { id: 'V37', why: 'isRestrictedVolumeType 用含 hostPath 的 VOLUME_TYPES', file: 'src/pss.mjs', find: "  return RESTRICTED_VOLUME_TYPES.includes(type);", replace: "  return VOLUME_TYPES.includes(type);", expect: T.pssHelpers },
  { id: 'V38', why: 'allowedSeLinuxTypes 永远不带 container_engine_t', file: 'src/pss.mjs', find: "  return versionAtLeast(version, 'v1.31') ? [...SELINUX_TYPES, ...SELINUX_TYPES_SINCE_1_31] : [...SELINUX_TYPES];", replace: "  return [...SELINUX_TYPES];", expect: T.pssHelpers },
  { id: 'V39', why: 'allowedSysctls 只保留 since 为 null 的基础项', file: 'src/pss.mjs', find: "  return SAFE_SYSCTLS.filter((s) => s.since === null || versionAtLeast(version, s.since)).map((s) => s.name);", replace: "  return SAFE_SYSCTLS.filter((s) => s.since === null).map((s) => s.name);", expect: T.pssHelpers },

  // ── policy ───────────────────────────────────────────────────
  { id: 'V40', why: 'SCHEMA 改成 v2', file: 'src/policy.mjs', find: "export const SCHEMA = 'podsecurityproof.policy.v1';", replace: "export const SCHEMA = 'podsecurityproof.policy.v2';", expect: T.polConst },
  { id: 'V41', why: 'enforce.level 默认值降成 baseline', file: 'src/policy.mjs', find: "  { name: 'enforce.level', section: 'enforce', key: 'level', type: 'enum', values: ['restricted', 'baseline', 'privileged'], default: 'restricted' },", replace: "  { name: 'enforce.level', section: 'enforce', key: 'level', type: 'enum', values: ['restricted', 'baseline', 'privileged'], default: 'baseline' },", expect: T.polDefaults },
  { id: 'V42', why: 'pickEnum 对非法字符串放行', file: 'src/policy.mjs', find: "  if (typeof value !== 'string' || !spec.values.includes(value)) {", replace: "  if (typeof value !== 'string' && !spec.values.includes(value)) {", expect: T.polEnum },
  { id: 'V43', why: 'pickEnum 把 opaque 归一成默认值', file: 'src/policy.mjs', find: "  if (value === OPAQUE) return OPAQUE;\n  if (typeof value !== 'string'", replace: "  if (value === OPAQUE) return spec.default;\n  if (typeof value !== 'string'", expect: T.polOpaque },
  { id: 'V44', why: 'pickList 把 opaque 归一成默认值', file: 'src/policy.mjs', find: "  if (value === OPAQUE) return OPAQUE;\n  if (!Array.isArray(value)) {", replace: "  if (value === OPAQUE) return [...spec.default];\n  if (!Array.isArray(value)) {", expect: T.polOpaque },
  { id: 'V45', why: 'pickList 对非数组不再报错（仅 null 报错）', file: 'src/policy.mjs', find: "  if (!Array.isArray(value)) {\n    throw new PolicyError(`${name} 必须是字符串数组或 \"opaque\"（收到 ${JSON.stringify(value)}）`);", replace: "  if (value === null) {\n    throw new PolicyError(`${name} 必须是字符串数组或 \"opaque\"（收到 ${JSON.stringify(value)}）`);", expect: T.polList },
  { id: 'V46', why: 'pickList 不再拒绝重复项', file: 'src/policy.mjs', find: "    if (out.includes(item)) throw new PolicyError(`${name} 出现重复项：${JSON.stringify(item)}`);", replace: "    if (false) throw new PolicyError(`${name} 出现重复项：${JSON.stringify(item)}`);", expect: T.polList },
  { id: 'V47', why: 'validatePolicy 不拒绝非对象（保留 throw 语句但条件恒假）', file: 'src/policy.mjs', find: "  if (!isPlainObject(raw)) throw new PolicyError('策略必须是 JSON 对象');", replace: "  if (false) throw new PolicyError('策略必须是 JSON 对象');", expect: T.polUnknown },
  { id: 'V48', why: 'validatePolicy 不检查未知顶层字段', file: 'src/policy.mjs', find: "    if (!TOP_KEYS.includes(k)) throw new PolicyError(`策略里不认识的字段：${k}`);", replace: "    if (false) throw new PolicyError(`策略里不认识的字段：${k}`);", expect: T.polUnknown },
  { id: 'V49', why: 'validatePolicy 不检查 schema', file: 'src/policy.mjs', find: "  if (raw.schema !== SCHEMA) {", replace: "  if (false) {", expect: T.polSchema },
  { id: 'V50', why: '缺 name 时默认值从 unnamed 改成 default', file: 'src/policy.mjs', find: "  const name = raw.name === undefined ? 'unnamed' : raw.name;", replace: "  const name = raw.name === undefined ? 'default' : raw.name;", expect: T.polMinimal },
  { id: 'V51', why: 'validatePolicy 接受空字符串 name', file: 'src/policy.mjs', find: "  if (typeof name !== 'string' || name.length === 0) throw new PolicyError('name 必须是非空字符串');", replace: "  if (typeof name !== 'string') throw new PolicyError('name 必须是非空字符串');", expect: T.polSchema },
  { id: 'V52', why: 'validatePolicy 不检查节类型', file: 'src/policy.mjs', find: "    } else if (!isPlainObject(rawSection)) {", replace: "    } else if (false) {", expect: T.polUnknown },
  { id: 'V53', why: 'validatePolicy 不检查节内未知字段', file: 'src/policy.mjs', find: "      if (!allowed.includes(k)) throw new PolicyError(`${section} 里不认识的字段：${k}`);", replace: "      if (false) throw new PolicyError(`${section} 里不认识的字段：${k}`);", expect: T.polUnknown },
  { id: 'V54', why: 'opaqueDials 顺序反转', file: 'src/policy.mjs', find: "    if (policy?.[spec.section]?.[spec.key] === OPAQUE) out.push(spec.name);", replace: "    if (policy?.[spec.section]?.[spec.key] === OPAQUE) out.unshift(spec.name);", expect: T.polOpaque },
  { id: 'V55', why: 'setDial 未知 dial 不再抛错', file: 'src/policy.mjs', find: "  if (!SECTIONS.includes(section) || !DIAL_NAMES.includes(name)) throw new Error(`未知 dial：${name}`);", replace: "  if (!SECTIONS.includes(section) || !DIAL_NAMES.includes(name)) return policy;", expect: T.polHelpers },
  { id: 'V56', why: 'clonePolicy 的 usernames 不再复制数组', file: 'src/policy.mjs', find: "      usernames: copyDialValue(policy.exemptions.usernames),", replace: "      usernames: policy.exemptions.usernames,", expect: T.polHelpers },
  { id: 'V57', why: 'copyDialValue 不再复制数组', file: 'src/policy.mjs', find: "  return Array.isArray(value) ? [...value] : value;", replace: "  return value;", expect: T.polHelpers },

  // ── cluster ──────────────────────────────────────────────────
  { id: 'V58', why: 'CLUSTER 漏掉 sandbox 命名空间', file: 'src/cluster.mjs', find: "  namespaces: ['apps', 'payments', 'sandbox'],", replace: "  namespaces: ['apps', 'payments'],", expect: T.clConst },
  { id: 'V59', why: 'clusterFor 的 submitters 直接共享常量数组', file: 'src/cluster.mjs', find: "    submitters: CLUSTER.submitters.map((s) => ({ ...s })),", replace: "    submitters: CLUSTER.submitters,", expect: T.clCopy },
  { id: 'V60', why: 'validateCluster 不检查 submitter.kind', file: 'src/cluster.mjs', find: "    if (!SUBMITTER_KINDS.includes(s.kind)) {", replace: "    if (false) {", expect: T.clValidate },
  { id: 'V61', why: 'validateCluster 不检查 ServiceAccount ref 格式', file: 'src/cluster.mjs', find: "      if (s.ref !== `system:serviceaccount:${s.namespace}:${s.name}`) {", replace: "      if (false) {", expect: T.clValidate },
  { id: 'V62', why: 'resolveSubmitter 未知引用返回 null', file: 'src/cluster.mjs', find: "  if (!s) throw new ScenarioError(`规范准入环境里没有提交者 ${ref}（可用：${cluster.submitters.map((x) => x.ref).join('、')}）`);", replace: "  if (!s) return null;", expect: T.clResolve },
  { id: 'V63', why: 'hasNamespace 恒返回 true', file: 'src/cluster.mjs', find: "  return cluster.namespaces.includes(ns);", replace: "  return true;", expect: T.clHas },

  // ── render ───────────────────────────────────────────────────
  { id: 'V64', why: 'LABEL_PREFIX 改成 pod-security.k8s.io/', file: 'src/render.mjs', find: "export const LABEL_PREFIX = 'pod-security.kubernetes.io/';", replace: "export const LABEL_PREFIX = 'pod-security.k8s.io/';", expect: T.rdLabels },
  { id: 'V65', why: 'tenants 范围把 payments 换成 sandbox', file: 'src/render.mjs', find: "  tenants: ['apps', 'payments'],", replace: "  tenants: ['apps', 'sandbox'],", expect: T.rdScopes },
  { id: 'V66', why: 'audit-warn 模式也写 enforce 标签', file: 'src/render.mjs', find: "      if (mode === 'enforce') {", replace: "      if (true) {", expect: T.rdDial },
  { id: 'V67', why: 'AdmissionConfiguration 默认 enforce 改成 restricted', file: 'src/render.mjs', find: "        enforce: 'privileged',", replace: "        enforce: 'restricted',", expect: T.rdStrict },
  { id: 'V68', why: 'audit 标签写成 version 值', file: 'src/render.mjs', find: "      labels[AUDIT_LABEL] = level;", replace: "      labels[AUDIT_LABEL] = version;", expect: T.rdDial },
  { id: 'V69', why: 'render 的 eff 不把 opaque 当默认值', file: 'src/render.mjs', find: "  return v === undefined || v === 'opaque' ? DEFAULTS[name] : v;", replace: "  return v === undefined ? DEFAULTS[name] : v;", expect: T.rdOpaque },
  { id: 'V70', why: 'renderedNamespaceCount 恒多 1', file: 'src/render.mjs', find: "  return psa.namespaces.length;", replace: "  return psa.namespaces.length + 1;", expect: T.rdCount },
  { id: 'V71', why: 'renderedLabelCount 每个命名空间只计 1', file: 'src/render.mjs', find: "  for (const ns of psa.namespaces) n += Object.keys(ns.labels).length;", replace: "  for (const ns of psa.namespaces) n += 1;", expect: T.rdCount },
  { id: 'V72', why: 'renderedExemptionCount 漏掉 namespaces 列表', file: 'src/render.mjs', find: "  return e.usernames.length + e.runtimeClasses.length + e.namespaces.length;", replace: "  return e.usernames.length + e.runtimeClasses.length;", expect: T.rdCount },

  // ── engine：请求归一与校验 ────────────────────────────────────
  { id: 'V73', why: 'normalizeRequest 不拒绝非对象', file: 'src/engine.mjs', find: "  if (!isPlainObject(raw)) throw new ScenarioError('工作负载创建请求必须是 JSON 对象');", replace: "  if (false) throw new ScenarioError('工作负载创建请求必须是 JSON 对象');", expect: T.enReq },
  { id: 'V74', why: 'assertKeys 不拒绝未知字段', file: 'src/engine.mjs', find: "    if (!allowed.includes(k)) throw new ScenarioError(`${where} 里不认识的字段：${k}`);", replace: "    if (false) throw new ScenarioError(`${where} 里不认识的字段：${k}`);", expect: T.enReq },
  { id: 'V75', why: 'reqBool 缺省值改成 true', file: 'src/engine.mjs', find: "function reqBool(value, where) {\n  if (value === undefined) return false;", replace: "function reqBool(value, where) {\n  if (value === undefined) return true;", expect: T.enNorm },
  { id: 'V76', why: 'optBool 缺省值改成 false', file: 'src/engine.mjs', find: "function optBool(value, where) {\n  if (value === undefined || value === null) return null;", replace: "function optBool(value, where) {\n  if (value === undefined || value === null) return false;", expect: T.enNorm },
  { id: 'V77', why: 'optNonNegativeInt 接受负数', file: 'src/engine.mjs', find: "  if (!Number.isInteger(value) || value < 0) throw new ScenarioError(`${where} 必须是非负整数或省略（收到 ${JSON.stringify(value)}）`);", replace: "  if (!Number.isInteger(value)) throw new ScenarioError(`${where} 必须是非负整数或省略（收到 ${JSON.stringify(value)}）`);", expect: T.enReq },
  { id: 'V78', why: 'normalizeProfile 接受空 type', file: 'src/engine.mjs', find: "  if (!isNonEmptyString(value.type)) throw new ScenarioError(`${where}.type 必须是非空字符串`);", replace: "  if (false) throw new ScenarioError(`${where}.type 必须是非空字符串`);", expect: T.enReq },
  { id: 'V79', why: 'normalizePod 接受空 containers 数组', file: 'src/engine.mjs', find: "  if (!Array.isArray(raw.containers) || raw.containers.length === 0) throw new ScenarioError('pod.containers 必须是非空数组');", replace: "  if (!Array.isArray(raw.containers)) throw new ScenarioError('pod.containers 必须是非空数组');", expect: T.enReq },
  { id: 'V80', why: 'normalizePod 不拒绝重复容器名', file: 'src/engine.mjs', find: "    if (names.has(c.name)) throw new ScenarioError(`pod.containers 的容器名重复：${c.name}`);", replace: "    if (false) throw new ScenarioError(`pod.containers 的容器名重复：${c.name}`);", expect: T.enReq },
  { id: 'V81', why: 'normalizeRequest 接受非字符串 runtimeClassName', file: 'src/engine.mjs', find: "    if (!isNonEmptyString(raw.runtimeClassName)) {", replace: "    if (false) {", expect: T.enReq },
  { id: 'V82', why: 'normalizeRequest 不拒绝缺少 pod', file: 'src/engine.mjs', find: "  if (raw.pod === undefined) throw new ScenarioError('工作负载创建请求缺少 pod');", replace: "  if (false) throw new ScenarioError('工作负载创建请求缺少 pod');", expect: T.enReq },

  // ── engine：18 项检查 ────────────────────────────────────────
  { id: 'V83', why: 'host-process 恒通过', file: 'src/engine.mjs', find: "    pod.hostProcess ? 'hostProcess: true（Windows HostProcess 容器被禁止）' : null", replace: "    null", expect: T.en18 },
  { id: 'V84', why: 'host-namespaces 漏掉 hostPID', file: 'src/engine.mjs', find: "    if (pod.hostPID) hit.push('hostPID');", replace: "    if (false) hit.push('hostPID');", expect: T.en18 },
  { id: 'V85', why: 'privileged-containers 恒通过', file: 'src/engine.mjs', find: "    const c = pod.containers.find((x) => x.privileged);", replace: "    const c = pod.containers.find((x) => false);", expect: T.en18 },
  { id: 'V86', why: 'baseline/capabilities 恒通过', file: 'src/engine.mjs', find: "      const bad = c.capabilities.add.filter((cap) => !isBaselineCapability(cap));", replace: "      const bad = c.capabilities.add.filter((cap) => false);", expect: T.en18 },
  { id: 'V87', why: 'hostpath-volumes 找错类型', file: 'src/engine.mjs', find: "    const v = pod.volumes.find((x) => x.type === 'hostPath');", replace: "    const v = pod.volumes.find((x) => x.type === 'emptyDir');", expect: T.en18 },
  { id: 'V88', why: 'host-ports 阈值改到 100000', file: 'src/engine.mjs', find: "    const c = pod.containers.find((x) => typeof x.hostPort === 'number' && x.hostPort > 0);", replace: "    const c = pod.containers.find((x) => typeof x.hostPort === 'number' && x.hostPort > 100000);", expect: T.en18 },
  { id: 'V89', why: 'host-probes 阈值改到 999', file: 'src/engine.mjs', find: "      const p = c.probeHosts.find((x) => x.host.length > 0);", replace: "      const p = c.probeHosts.find((x) => x.host.length > 999);", expect: T.en18 },
  { id: 'V90', why: 'apparmor 恒通过', file: 'src/engine.mjs', find: "      if (t !== undefined && t !== 'RuntimeDefault' && t !== 'Localhost') {", replace: "      if (false) {", expect: T.en18 },
  { id: 'V91', why: 'selinux 不检查 type', file: 'src/engine.mjs', find: "      if (s.type && !allowed.includes(s.type)) return `容器 ${c.name} 的 seLinuxOptions.type=${JSON.stringify(s.type)} 不在 ${version} 允许的列表里`;", replace: "      if (false) return `容器 ${c.name} 的 seLinuxOptions.type=${JSON.stringify(s.type)} 不在 ${version} 允许的列表里`;", expect: T.en18 },
  { id: 'V92', why: 'selinux 不检查 user', file: 'src/engine.mjs', find: "      if (s.user) return `容器 ${c.name} 设置了 seLinuxOptions.user=${JSON.stringify(s.user)}`;", replace: "      if (false) return `容器 ${c.name} 设置了 seLinuxOptions.user=${JSON.stringify(s.user)}`;", expect: T.en18 },
  { id: 'V93', why: 'selinux 不检查 role', file: 'src/engine.mjs', find: "      if (s.role) return `容器 ${c.name} 设置了 seLinuxOptions.role=${JSON.stringify(s.role)}`;", replace: "      if (false) return `容器 ${c.name} 设置了 seLinuxOptions.role=${JSON.stringify(s.role)}`;", expect: T.en18 },
  { id: 'V94', why: 'proc-mount 把 Default 也当违规', file: 'src/engine.mjs', find: "    const c = pod.containers.find((x) => x.procMount !== null && x.procMount !== 'Default');", replace: "    const c = pod.containers.find((x) => x.procMount !== null);", expect: T.en18 },
  { id: 'V95', why: 'seccomp 不检查 Pod 级 Unconfined', file: 'src/engine.mjs', find: "    if (pod.seccompProfile?.type === 'Unconfined') return 'Pod 的 seccompProfile.type=Unconfined（baseline 禁止显式 Unconfined）';", replace: "    if (false) return 'Pod 的 seccompProfile.type=Unconfined（baseline 禁止显式 Unconfined）';", expect: T.en18 },
  { id: 'V96', why: 'seccomp 不检查容器级 Unconfined', file: 'src/engine.mjs', find: "      if (c.seccompProfile?.type === 'Unconfined') return `容器 ${c.name} 的 seccompProfile.type=Unconfined（baseline 禁止显式 Unconfined）`;", replace: "      if (false) return `容器 ${c.name} 的 seccompProfile.type=Unconfined（baseline 禁止显式 Unconfined）`;", expect: T.en18 },
  { id: 'V97', why: 'sysctls 恒通过', file: 'src/engine.mjs', find: "    const bad = pod.sysctls.find((s) => !allowed.includes(s.name));", replace: "    const bad = pod.sysctls.find((s) => false);", expect: T.en18 },
  { id: 'V98', why: 'restricted/volume-types 恒通过', file: 'src/engine.mjs', find: "    const bad = pod.volumes.find((v) => !isRestrictedVolumeType(v.type));", replace: "    const bad = pod.volumes.find((v) => false);", expect: T.en18 },
  { id: 'V99', why: 'allow-privilege-escalation 只拦 true、放过 null', file: 'src/engine.mjs', find: "    const c = pod.containers.find((x) => x.allowPrivilegeEscalation !== false);", replace: "    const c = pod.containers.find((x) => x.allowPrivilegeEscalation === true);", expect: T.en18 },
  { id: 'V100', why: 'run-as-non-root 不继承容器级设置', file: 'src/engine.mjs', find: "      const eff = c.runAsNonRoot !== null ? c.runAsNonRoot : pod.runAsNonRoot;", replace: "      const eff = pod.runAsNonRoot;", expect: T.enInherit },
  { id: 'V101', why: 'run-as-non-root-user 判成 eff === 1', file: 'src/engine.mjs', find: "      if (eff === 0) return `容器 ${c.name} 的有效 runAsUser 为 0（restricted 不允许 root 用户）`;", replace: "      if (eff === 1) return `容器 ${c.name} 的有效 runAsUser 为 0（restricted 不允许 root 用户）`;", expect: T.en18 },
  { id: 'V102', why: 'restricted/seccomp 恒通过', file: 'src/engine.mjs', find: "      if (type !== 'RuntimeDefault' && type !== 'Localhost') {", replace: "      if (false) {", expect: T.en18 },
  { id: 'V103', why: 'restricted/capabilities 不检查 drop ALL', file: 'src/engine.mjs', find: "      if (!c.capabilities.drop.includes('ALL')) return `容器 ${c.name} 的 capabilities.drop 未包含 ALL`;", replace: "      if (false) return `容器 ${c.name} 的 capabilities.drop 未包含 ALL`;", expect: T.en18 },
  { id: 'V104', why: 'restricted/capabilities 不检查多余 add', file: 'src/engine.mjs', find: "      const bad = c.capabilities.add.filter((cap) => !RESTRICTED_ADD_CAPABILITIES.includes(cap));", replace: "      const bad = c.capabilities.add.filter((cap) => false);", expect: T.en18 },

  // ── engine：evaluateChecks / admit / validatePsa ─────────────
  { id: 'V105', why: 'privileged 级别也执行检查', file: 'src/engine.mjs', find: "  if (level === 'privileged') return { checksEvaluated, violations };", replace: "  if (false) return { checksEvaluated, violations };", expect: T.enLevel },
  { id: 'V106', why: 'baseline 级别也执行 restricted 检查', file: 'src/engine.mjs', find: "    if (check.startsWith('restricted/') && level !== 'restricted') continue;", replace: "    if (false) continue;", expect: T.enLevel },
  { id: 'V107', why: '忽略版本门槛', file: 'src/engine.mjs', find: "    if (gate !== null && !versionAtLeast(version, gate)) continue;", replace: "    if (false) continue;", expect: T.enGate },
  { id: 'V108', why: 'Linux only 跳过条件改成 pod.os === linux', file: 'src/engine.mjs', find: "    if (LINUX_ONLY_CHECKS.includes(check) && versionAtLeast(version, 'v1.25') && pod.os === 'windows') continue;", replace: "    if (LINUX_ONLY_CHECKS.includes(check) && versionAtLeast(version, 'v1.25') && pod.os === 'linux') continue;", expect: T.enLinux },
  { id: 'V109', why: 'decisionLabel 豁免文案少两个字', file: 'src/engine.mjs', find: "  if (res.exempt) return `豁免命中 ${res.exempt.kind}=${res.exempt.value} → 完全跳过 Pod Security 检查`;", replace: "  if (res.exempt) return `豁免命中 ${res.exempt.kind}=${res.exempt.value} → 跳过 Pod Security 检查`;", expect: T.enDecision },
  { id: 'V110', why: 'decisionLabel 来源文案写错', file: 'src/engine.mjs', find: "    ? '命名空间 enforce 标签'", replace: "    ? 'namespace 标签'", expect: T.enDecision },
  { id: 'V111', why: 'admit 不检查 username 豁免', file: 'src/engine.mjs', find: "  if (exemptions.usernames.includes(req.submitter)) {", replace: "  if (false) {", expect: T.enExempt },
  { id: 'V112', why: 'admit 的 runtimeClass 豁免拿 submitter 去匹配', file: 'src/engine.mjs', find: "  } else if (req.runtimeClassName !== null && exemptions.runtimeClasses.includes(req.runtimeClassName)) {", replace: "  } else if (req.runtimeClassName !== null && exemptions.runtimeClasses.includes(req.submitter)) {", expect: T.enExempt },
  { id: 'V113', why: 'admit 不检查 namespace 豁免', file: 'src/engine.mjs', find: "  } else if (exemptions.namespaces.includes(req.namespace)) {", replace: "  } else if (false) {", expect: T.enExempt },
  { id: 'V114', why: '豁免命中却返回 allowed: false', file: 'src/engine.mjs', find: "    return { request: req, labels, effective: null, exempt, allowed: true, checksEvaluated: [], violations: [] };", replace: "    return { request: req, labels, effective: null, exempt, allowed: false, checksEvaluated: [], violations: [] };", expect: T.enExempt },
  { id: 'V115', why: 'admit 不再优先采用命名空间 enforce 标签', file: 'src/engine.mjs', find: "  if (typeof labels[ENFORCE_LABEL] === 'string' && labels[ENFORCE_LABEL].length > 0) {", replace: "  if (false) {", expect: T.enEffective },
  { id: 'V116', why: '回落默认值时 source 写成 namespace-label', file: 'src/engine.mjs', find: "    effective = { level, version, source: 'admission-default' };", replace: "    effective = { level, version, source: 'namespace-label' };", expect: T.enEffective },
  { id: 'V117', why: 'admit 不校验 enforce 标签级别', file: 'src/engine.mjs', find: "    if (!isKnownLevel(level)) throw new ManifestError(`命名空间 ${req.namespace} 的 enforce 标签不是已知级别：${JSON.stringify(level)}`);", replace: "    if (false) throw new ManifestError(`命名空间 ${req.namespace} 的 enforce 标签不是已知级别：${JSON.stringify(level)}`);", expect: T.enBadLabel },
  { id: 'V118', why: 'admit 不校验 enforce-version 标签', file: 'src/engine.mjs', find: "    if (!version) throw new ManifestError(`命名空间 ${req.namespace} 的 enforce-version 标签无法解析：${JSON.stringify(labels[ENFORCE_VERSION_LABEL])}`);", replace: "    if (false) throw new ManifestError(`命名空间 ${req.namespace} 的 enforce-version 标签无法解析：${JSON.stringify(labels[ENFORCE_VERSION_LABEL])}`);", expect: T.enBadLabel },
  { id: 'V119', why: 'admit 不校验默认 enforce 级别', file: 'src/engine.mjs', find: "    if (!isKnownLevel(level)) throw new ManifestError(`AdmissionConfiguration 的 defaults.enforce 不是已知级别：${JSON.stringify(level)}`);", replace: "    if (false) throw new ManifestError(`AdmissionConfiguration 的 defaults.enforce 不是已知级别：${JSON.stringify(level)}`);", expect: T.enBadLabel },
  { id: 'V120', why: 'admit 不校验默认 enforce-version', file: 'src/engine.mjs', find: "    if (!version) throw new ManifestError(`AdmissionConfiguration 的 defaults.enforce-version 无法解析：${JSON.stringify(defaults['enforce-version'])}`);", replace: "    if (false) throw new ManifestError(`AdmissionConfiguration 的 defaults.enforce-version 无法解析：${JSON.stringify(defaults['enforce-version'])}`);", expect: T.enBadLabel },
  { id: 'V121', why: '一条违反也放行', file: 'src/engine.mjs', find: "    allowed: violations.length === 0,", replace: "    allowed: violations.length <= 1,", expect: T.enStrict },
  { id: 'V122', why: 'admit 不拒绝未登记命名空间', file: 'src/engine.mjs', find: "  if (!hasNamespace(env, req.namespace)) {", replace: "  if (false) {", expect: T.enUnknown },
  { id: 'V123', why: 'admit 跳过提交者校验', file: 'src/engine.mjs', find: "  resolveSubmitter(env, req.submitter);", replace: "  // 变异：跳过提交者校验", expect: T.enUnknown },
  { id: 'V124', why: 'validatePsa 不拒绝未知顶层字段', file: 'src/engine.mjs', find: "    if (!PSA_KEYS.includes(k)) throw new ManifestError(`PSA 清单里不认识的字段：${k}`);", replace: "    if (false) throw new ManifestError(`PSA 清单里不认识的字段：${k}`);", expect: T.enValidatePsa },
  { id: 'V125', why: 'validatePsa 接受空 namespaces', file: 'src/engine.mjs', find: "  if (!Array.isArray(psa.namespaces) || psa.namespaces.length === 0) throw new ManifestError('PSA 清单的 namespaces 必须是非空数组');", replace: "  if (!Array.isArray(psa.namespaces)) throw new ManifestError('PSA 清单的 namespaces 必须是非空数组');", expect: T.enValidatePsa },
  { id: 'V126', why: 'validatePsa 不拒绝非字符串标签值', file: 'src/engine.mjs', find: "      if (typeof v !== 'string') throw new ManifestError(`${w}.labels.${k} 必须是字符串`);", replace: "      if (false) throw new ManifestError(`${w}.labels.${k} 必须是字符串`);", expect: T.enValidatePsa },
  { id: 'V127', why: 'validatePsa 不校验 apiVersion', file: 'src/engine.mjs', find: "  if (ac.apiVersion !== ADMISSION_CONFIG_API_VERSION) {", replace: "  if (false) {", expect: T.enValidatePsa },
  { id: 'V128', why: 'validatePsa 不校验 kind', file: 'src/engine.mjs', find: "  if (ac.kind !== 'AdmissionConfiguration') throw new ManifestError(`admissionConfiguration.kind 必须是 \"AdmissionConfiguration\"（收到 ${JSON.stringify(ac.kind)}）`);", replace: "  if (false) throw new ManifestError(`admissionConfiguration.kind 必须是 \"AdmissionConfiguration\"（收到 ${JSON.stringify(ac.kind)}）`);", expect: T.enValidatePsa },
  { id: 'V129', why: 'validatePsa 不校验 defaults.enforce', file: 'src/engine.mjs', find: "  if (!LEVELS.includes(d.enforce)) throw new ManifestError(`admissionConfiguration.defaults.enforce 必须是 ${LEVELS.join(' / ')}（收到 ${JSON.stringify(d.enforce)}）`);", replace: "  if (false) throw new ManifestError(`admissionConfiguration.defaults.enforce 必须是 ${LEVELS.join(' / ')}（收到 ${JSON.stringify(d.enforce)}）`);", expect: T.enValidatePsa },
  { id: 'V130', why: 'validatePsa 不校验 defaults.enforce-version', file: 'src/engine.mjs', find: "  if (!normalizeVersion(d['enforce-version'])) {", replace: "  if (false) {", expect: T.enValidatePsa },
  { id: 'V131', why: 'validatePsa 不校验 exemptions 各列表', file: 'src/engine.mjs', find: "    if (!isStringArray(ex[k])) throw new ManifestError(`admissionConfiguration.exemptions.${k} 必须是字符串数组`);", replace: "    if (false) throw new ManifestError(`admissionConfiguration.exemptions.${k} 必须是字符串数组`);", expect: T.enValidatePsa },

  // ── proof ────────────────────────────────────────────────────
  { id: 'V132', why: 'blocked 恒返回 false（opaque 不再阻塞义务）', file: 'src/proof.mjs', find: "    if (list.length === 0) return false;", replace: "    return false;", expect: T.prOpaqueOne },
  { id: 'V133', why: 'P-NOT-BASELINE 的 baseline 分支条件写反', file: 'src/proof.mjs', find: "      } else if (level === 'baseline') {", replace: "      } else if (level === 'restricted') {", expect: T.prDeviate },
  { id: 'V134', why: 'P-NOT-PRIVILEGED 把 unsound 判成 sound', file: 'src/proof.mjs', find: "        add(id, claim, 'unsound', 'enforce.level=privileged：baseline 与 restricted 检查全部不执行，apps/agent（privileged: true + hostNetwork: true）会被准入放行');", replace: "        add(id, claim, 'sound', 'enforce.level=privileged：baseline 与 restricted 检查全部不执行，apps/agent（privileged: true + hostNetwork: true）会被准入放行');", expect: T.prDeviate },
  { id: 'V135', why: 'P-ENFORCE-LABEL-WRITTEN 分支条件恒假', file: 'src/proof.mjs', find: "      if (mode === 'enforce') {", replace: "      if (false) {", expect: T.prDefault },
  { id: 'V136', why: 'P-VERSION-HOST-PROBES 把 v1.34 写成 v1.33', file: 'src/proof.mjs', find: "      } else if (version === 'v1.34') {", replace: "      } else if (version === 'v1.33') {", expect: T.prDefault },
  { id: 'V137', why: 'P-VERSION-RUNASUSER-ZERO 的休眠条件写反', file: 'src/proof.mjs', find: "      } else if (level !== 'restricted') {", replace: "      } else if (level === 'restricted') {", expect: T.prDeviate },
  { id: 'V138', why: 'P-PAYMENTS-LABELED 不识别 exemptions.namespaces 休眠', file: 'src/proof.mjs', find: "      if (exemptNamespaces.includes('payments')) {\n        add(id, claim, 'sound', 'payments 在 exemptions.namespaces 里：整个命名空间被豁免（见 PS111 的义务），单独讨论 scope 是否覆盖 payments 没有意义，本义务休眠');", replace: "      if (false) {\n        add(id, claim, 'sound', 'payments 在 exemptions.namespaces 里：整个命名空间被豁免（见 PS111 的义务），单独讨论 scope 是否覆盖 payments 没有意义，本义务休眠');", expect: T.prDormantExempt },
  { id: 'V139', why: 'P-PAYMENTS-LABELED 的 scope 分支从 apps-only 换成 tenants', file: 'src/proof.mjs', find: "      } else if (scope === 'apps-only') {", replace: "      } else if (scope === 'tenants') {", expect: T.prDeviate },
  { id: 'V140', why: 'P-PAYMENTS-LABELED 的 mode 休眠分支判成 unsound', file: 'src/proof.mjs', find: "        add(id, claim, 'sound', `scope.namespaces=${scope} 覆盖 payments，但 enforce.mode=${mode} 不写 enforce 标签（见 PS103 的义务），本义务休眠`);", replace: "        add(id, claim, 'unsound', `scope.namespaces=${scope} 覆盖 payments，但 enforce.mode=${mode} 不写 enforce 标签（见 PS103 的义务），本义务休眠`);", expect: T.prDormantMode },
  { id: 'V141', why: 'P-SANDBOX-LABELED 只把 apps-only 判 unsound', file: 'src/proof.mjs', find: "      if (scope !== 'all') {", replace: "      if (scope === 'apps-only') {", expect: T.prDeviate },
  { id: 'V142', why: 'P-EXEMPT-NO-BREAK-GLASS 分支条件恒假', file: 'src/proof.mjs', find: "      if (usernames.includes('break-glass')) {", replace: "      if (false) {", expect: T.prDeviate },
  { id: 'V143', why: 'P-EXEMPT-NO-CI-RUNNER 分支条件恒假', file: 'src/proof.mjs', find: "      if (usernames.includes('system:serviceaccount:apps:ci-runner')) {", replace: "      if (false) {", expect: T.prDeviate },
  { id: 'V144', why: 'P-EXEMPT-NO-RUNTIME-CLASS 分支条件恒假', file: 'src/proof.mjs', find: "      if (runtimeClasses.includes('kata-containers')) {", replace: "      if (false) {", expect: T.prDeviate },
  { id: 'V145', why: 'P-EXEMPT-NO-PAYMENTS-NS 分支条件恒假', file: 'src/proof.mjs', find: "      if (exemptNamespaces.includes('payments')) {\n        add(id, claim, 'unsound', 'exemptions.namespaces 含 payments：payments 命名空间里的 payments/hostpath-exporter（hostPath 卷）完全跳过检查被准入放行');", replace: "      if (false) {\n        add(id, claim, 'unsound', 'exemptions.namespaces 含 payments：payments 命名空间里的 payments/hostpath-exporter（hostPath 卷）完全跳过检查被准入放行');", expect: T.prDeviate },
  { id: 'V146', why: 'opaque 义务顺序反转', file: 'src/proof.mjs', find: "  for (const name of opaque) {", replace: "  for (const name of [...opaque].reverse()) {", expect: T.prOpaqueOrder },
  { id: 'V147', why: 'status 合成时把 unproven 折叠成 sound', file: 'src/proof.mjs', find: "    status: combineProofStatuses(obligations.map((o) => o.status)),", replace: "    status: combineProofStatuses(obligations.map((o) => (o.status === 'unproven' ? 'sound' : o.status))),", expect: T.prOpaqueOne },
  { id: 'V148', why: 'P-NOT-BASELINE 的 claim 文案写反', file: 'src/proof.mjs', find: "    const claim = 'enforce.level 不停在 baseline：enforce 标签生效时 restricted 专属检查（allowPrivilegeEscalation / runAsNonRoot / seccompProfile / capabilities drop ALL / 受限卷类型）仍然执行';", replace: "    const claim = 'enforce.level 停在 baseline：enforce 标签生效时 restricted 专属检查（allowPrivilegeEscalation / runAsNonRoot / seccompProfile / capabilities drop ALL / 受限卷类型）仍然执行';", expect: T.prClaim },

  // ── witness ──────────────────────────────────────────────────
  { id: 'V149', why: 'KIND_OF_CODE 的 PS101 形态改名', file: 'src/witness.mjs', find: "  PS101: 'baseline-level',", replace: "  PS101: 'baseline-level-x',", expect: T.wiKinds },
  { id: 'V150', why: 'isDeviant 把 opaque 当成偏离', file: 'src/witness.mjs', find: "  if (v === undefined || v === 'opaque') return false;", replace: "  if (v === undefined) return false;", expect: T.wiDeviant },
  { id: 'V151', why: 'isDeviant 恒返回 true', file: 'src/witness.mjs', find: "  return !sameValue(v, DEFAULTS[name]);", replace: "  return true;", expect: T.wiDeviant },
  { id: 'V152', why: 'eff 不把 opaque 当默认值', file: 'src/witness.mjs', find: "  if (v === undefined || v === 'opaque') {\n    const d = DEFAULTS[name];", replace: "  if (v === undefined) {\n    const d = DEFAULTS[name];", expect: T.wiHelpers },
  { id: 'V153', why: 'resetDial 实际没有改回默认值', file: 'src/witness.mjs', find: "  c[section][key] = defaultCopy(name);", replace: "  c[section][key] = getDial(policy, name);", expect: T.wiHelpers },
  { id: 'V154', why: 'isolateDial 的 continue 条件写反', file: 'src/witness.mjs', find: "    if (d === name) continue;", replace: "    if (d !== name) continue;", expect: T.wiHelpers },
  { id: 'V155', why: '相关 dial 为 opaque 时不再跳过探针', file: 'src/witness.mjs', find: "    if (probe.relevant.some((name) => getDial(policy, name) === 'opaque')) continue;", replace: "    if (false) continue;", expect: T.wiOpaqueSkip },
  { id: 'V156', why: 'PS101 机制谓词把 baseline 写成 privileged', file: 'src/witness.mjs', find: "      (res) => res.exempt === null && res.effective?.level === 'baseline' && res.effective?.source === 'namespace-label'", replace: "      (res) => res.exempt === null && res.effective?.level === 'privileged' && res.effective?.source === 'namespace-label'", expect: T.wiSingle },
  { id: 'V157', why: 'PS102 机制谓词要求 admission-default 来源', file: 'src/witness.mjs', find: "      (res) => res.exempt === null && res.effective?.level === 'privileged' && res.effective?.source === 'namespace-label',", replace: "      (res) => res.exempt === null && res.effective?.level === 'privileged' && res.effective?.source === 'admission-default',", expect: T.wiSingle },
  { id: 'V158', why: 'PS103 机制谓词要求 namespace-label 来源', file: 'src/witness.mjs', find: "      (res) => res.exempt === null && res.effective?.level === 'privileged' && res.effective?.source === 'admission-default',", replace: "      (res) => res.exempt === null && res.effective?.level === 'privileged' && res.effective?.source === 'namespace-label',", expect: T.wiSingle },
  { id: 'V159', why: 'PS104 机制谓词的 level 比较写反', file: 'src/witness.mjs', find: "      (res) => res.exempt === null && res.effective?.level !== 'privileged' && !res.checksEvaluated.includes('baseline/host-probes'),", replace: "      (res) => res.exempt === null && res.effective?.level === 'privileged' && !res.checksEvaluated.includes('baseline/host-probes'),", expect: T.wiSingle },
  { id: 'V160', why: 'PS105 机制谓词要求 baseline 级别', file: 'src/witness.mjs', find: "      (res) => res.exempt === null && res.effective?.level === 'restricted' && !res.checksEvaluated.includes('restricted/run-as-non-root-user'),", replace: "      (res) => res.exempt === null && res.effective?.level === 'baseline' && !res.checksEvaluated.includes('restricted/run-as-non-root-user'),", expect: T.wiSingle },
  { id: 'V161', why: 'PS106 机制谓词检查 sandbox 命名空间', file: 'src/witness.mjs', find: "      (res) => res.exempt === null && res.effective?.source === 'admission-default' && res.request.namespace === 'payments',", replace: "      (res) => res.exempt === null && res.effective?.source === 'admission-default' && res.request.namespace === 'sandbox',", expect: T.wiSingle },
  { id: 'V162', why: 'PS107 机制谓词检查 payments 命名空间', file: 'src/witness.mjs', find: "      (res) => res.exempt === null && res.effective?.source === 'admission-default' && res.request.namespace === 'sandbox',", replace: "      (res) => res.exempt === null && res.effective?.source === 'admission-default' && res.request.namespace === 'payments',", expect: T.wiSingle },
  { id: 'V163', why: 'PS108 机制谓词匹配错用户名', file: 'src/witness.mjs', find: "      (res) => res.exempt?.kind === 'username' && res.exempt?.value === 'break-glass',", replace: "      (res) => res.exempt?.kind === 'username' && res.exempt?.value === 'break-glass-x',", expect: T.wiSingle },
  { id: 'V164', why: 'PS109 机制谓词匹配 deployer 账号', file: 'src/witness.mjs', find: "      (res) => res.exempt?.kind === 'username' && res.exempt?.value === 'system:serviceaccount:apps:ci-runner',", replace: "      (res) => res.exempt?.kind === 'username' && res.exempt?.value === 'system:serviceaccount:apps:deployer',", expect: T.wiSingle },
  { id: 'V165', why: 'PS110 机制谓词匹配 gvisor', file: 'src/witness.mjs', find: "      (res) => res.exempt?.kind === 'runtimeClass' && res.exempt?.value === 'kata-containers',", replace: "      (res) => res.exempt?.kind === 'runtimeClass' && res.exempt?.value === 'gvisor',", expect: T.wiSingle },
  { id: 'V166', why: 'PS111 机制谓词匹配 apps 命名空间', file: 'src/witness.mjs', find: "      (res) => res.exempt?.kind === 'namespace' && res.exempt?.value === 'payments',", replace: "      (res) => res.exempt?.kind === 'namespace' && res.exempt?.value === 'apps',", expect: T.wiSingle },
  { id: 'V167', why: 'necessityOf 把 controlled 判成 masked', file: 'src/witness.mjs', find: "  if (!allowedFor(probe, resetDial(policy, probe.own))) return { root: probe.own, necessity: 'controlled' };", replace: "  if (!allowedFor(probe, resetDial(policy, probe.own))) return { root: probe.own, necessity: 'masked' };", expect: T.wiSingle },
  { id: 'V168', why: 'necessityOf 的 masked 分支恒不成立', file: 'src/witness.mjs', find: "  if (isDeviant(iso, probe.own) && breachFor(probe, iso) && !allowedFor(probe, resetDial(iso, probe.own))) {", replace: "  if (false) {", expect: T.wiMasked },
  { id: 'V169', why: 'masked 见证不再隔离其它偏离 dial', file: 'src/witness.mjs', find: "    const evalPolicy = nec.necessity === 'masked' ? isolateDial(policy, nec.root) : policy;", replace: "    const evalPolicy = policy;", expect: T.wiMasked },
  { id: 'V170', why: '见证 config 记录原策略而非求值策略', file: 'src/witness.mjs', find: "    const config = effectiveConfig(evalPolicy);", replace: "    const config = effectiveConfig(policy);", expect: T.wiMasked },
  { id: 'V171', why: '见证 kind 写成根因 dial', file: 'src/witness.mjs', find: "        kind: KIND_OF_CODE[probe.code],", replace: "        kind: probe.own,", expect: T.wiSingle },
  { id: 'V172', why: '见证 rootDial 恒写成 enforce.level', file: 'src/witness.mjs', find: "        rootDial: nec.root,", replace: "        rootDial: 'enforce.level',", expect: T.wiSingle },

  // ── audit ────────────────────────────────────────────────────
  { id: 'V173', why: 'OBLIGATION_CODES 把 P-NOT-BASELINE 映射到 PS102', file: 'src/audit.mjs', find: "  'P-NOT-BASELINE': ['PS101'],", replace: "  'P-NOT-BASELINE': ['PS102'],", expect: T.auObligation },
  { id: 'V174', why: '发现排序反转', file: 'src/audit.mjs', find: "  findings.sort((a, b) => (RULE_ORDER.get(a.code) ?? 999) - (RULE_ORDER.get(b.code) ?? 999));", replace: "  findings.sort((a, b) => (RULE_ORDER.get(b.code) ?? 999) - (RULE_ORDER.get(a.code) ?? 999));", expect: T.auMulti },
  { id: 'V175', why: '发现不再携带 witness', file: 'src/audit.mjs', find: "    byCode.set(w.code, finding(w.code, w.witness.rootDial ?? w.witness.kind, w.message, w.witness));", replace: "    byCode.set(w.code, finding(w.code, w.witness.rootDial ?? w.witness.kind, w.message));", expect: T.auSingle },
  { id: 'V176', why: '结论只看 critical，漏掉 error 档', file: 'src/audit.mjs', find: "    verdict: verdictFromFindings(findings),", replace: "    verdict: verdictFromFindings(findings.filter((f) => f.severity === 'critical')),", expect: T.auSingle },
  { id: 'V177', why: '审计结果的 opaqueDials 恒为空', file: 'src/audit.mjs', find: "    opaqueDials: opaque,", replace: "    opaqueDials: [],", expect: T.auOpaque },
  { id: 'V178', why: 'crossCheck 判据①恒不触发', file: 'src/audit.mjs', find: "    if (o.status === 'unsound' && !allowed.some((c) => witnessCodes.has(c))) {", replace: "    if (false) {", expect: T.auCross },
  { id: 'V179', why: 'crossCheck 判据②恒不触发', file: 'src/audit.mjs', find: "  if (witnesses.length > 0 && proof.status === 'sound') {", replace: "  if (false) {", expect: T.auCross },
  { id: 'V180', why: 'crossCheck 判据③跳过「无见证」分支', file: 'src/audit.mjs', find: "    if (ws.length === 0) {", replace: "    if (false) {", expect: T.auCross },
  { id: 'V181', why: 'crossCheck 判据③跳过「形态不一致」分支', file: 'src/audit.mjs', find: "    if (!ws.some((w) => w.witness?.kind === rule.witnessKind)) {", replace: "    if (false) {", expect: T.auCross },
  { id: 'V182', why: 'crossCheck 判据④恒不触发', file: 'src/audit.mjs', find: "    if (o.status !== 'unsound') {", replace: "    if (false) {", expect: T.auCross },

  // ── report ───────────────────────────────────────────────────
  { id: 'V183', why: 'VERDICT_MARK 的 bypassable 符号改错', file: 'src/report.mjs', find: "const VERDICT_MARK = { sound: '✔', bypassable: '✘', unproven: '？' };", replace: "const VERDICT_MARK = { sound: '✔', bypassable: '✗', unproven: '？' };", expect: T.rpLayer },
  { id: 'V184', why: 'severityTag 把 critical 写成警告', file: 'src/report.mjs', find: "  return { critical: '严重', error: '错误', warning: '提示', unproven: '未决' }[sev] ?? sev;", replace: "  return { critical: '警告', error: '错误', warning: '提示', unproven: '未决' }[sev] ?? sev;", expect: T.rpLayer },
  { id: 'V185', why: 'layerShort 取标签第二段', file: 'src/report.mjs', find: "  return label ? label.split(' —— ')[0] : `${layer}`;", replace: "  return label ? label.split(' —— ')[1] : `${layer}`;", expect: T.rpLayer },
  { id: 'V186', why: 'requestLabel 不打印 runtimeClassName', file: 'src/report.mjs', find: "  if (a.runtimeClassName) extra.push(`runtimeClassName ${a.runtimeClassName}`);", replace: "  if (false) extra.push(`runtimeClassName ${a.runtimeClassName}`);", expect: T.rpRequest },
  { id: 'V187', why: 'requestLabel 的容器分隔符改成逗号空格', file: 'src/report.mjs', find: "  extra.push(`容器 ${a.pod.containers.map((c) => c.name).join('、')}`);", replace: "  extra.push(`容器 ${a.pod.containers.map((c) => c.name).join(', ')}`);", expect: T.rpRequest },
  { id: 'V188', why: 'observationLabel 把放行/拦截写反', file: 'src/report.mjs', find: "  return `${w.allowed ? '放行' : '拦截'}｜${w.deciding}`;", replace: "  return `${w.allowed ? '拦截' : '放行'}｜${w.deciding}`;", expect: T.rpObs },
  { id: 'V189', why: 'necessityLabel 把 controlled 当 masked', file: 'src/report.mjs', find: "  if (w.necessity === 'masked') {", replace: "  if (w.necessity === 'controlled') {", expect: T.rpNec },
  { id: 'V190', why: 'renderText 的 sound 文案改写', file: 'src/report.mjs', find: "    L.push('未发现任何会改变结论的发现。');", replace: "    L.push('未发现任何发现。');", expect: T.rpSound },
  { id: 'V191', why: 'renderText 不再渲染 unproven 分组', file: 'src/report.mjs', find: "    const unproven = result.findings.filter((f) => f.severity === 'unproven');", replace: "    const unproven = result.findings.filter((f) => false);", expect: T.rpUnproven },
  { id: 'V192', why: 'renderText 的 opaque 说明删掉半句', file: 'src/report.mjs', find: "    L.push('  这些地方的行为无法从策略文本判读；结论为 unproven —— 本工具不把「不知道」当成「没问题」。');", replace: "    L.push('  这些地方的行为无法从策略文本判读。');", expect: T.rpUnproven },
  { id: 'V193', why: 'renderText 退出码行少了冒号', file: 'src/report.mjs', find: "  L.push(`退出码：${exit}`);", replace: "  L.push(`退出码 ${exit}`);", expect: T.rpSound },
  { id: 'V194', why: 'renderJson 的 schema 改成 v2', file: 'src/report.mjs', find: "    schema: 'podsecurityproof.report.v1',", replace: "    schema: 'podsecurityproof.report.v2',", expect: T.rpJson },
  { id: 'V195', why: 'renderJson 的 witnessCount 用 findings 数', file: 'src/report.mjs', find: "    witnessCount: result.witnesses.length,", replace: "    witnessCount: result.findings.length,", expect: T.rpJson },
  { id: 'V196', why: 'renderJson 把 witness 截成只剩 kind', file: 'src/report.mjs', find: "      ...(f.witness ? { witness: f.witness } : {}),", replace: "      ...(f.witness ? { witness: { kind: f.witness.kind } } : {}),", expect: T.rpJson },
  { id: 'V197', why: 'renderMarkdown 标题改写', file: 'src/report.mjs', find: "  L.push(`# Kubernetes Pod Security Admission 策略审计 — ${result.policy}`);", replace: "  L.push(`# Kubernetes Pod Security Admission 审计 — ${result.policy}`);", expect: T.rpMd },
  { id: 'V198', why: 'render 的 json 分派条件拼错', file: 'src/report.mjs', find: "  if (format === 'json') return renderJson(result);", replace: "  if (format === 'jsno') return renderJson(result);", expect: T.rpDispatch },
  { id: 'V199', why: 'render 不再支持 md 别名', file: 'src/report.mjs', find: "  if (format === 'markdown' || format === 'md') return renderMarkdown(result);", replace: "  if (format === 'markdown') return renderMarkdown(result);", expect: T.rpDispatch },
  { id: 'V200', why: 'renderText 默认就开 verbose', file: 'src/report.mjs', find: "  const { verbose = false } = options;", replace: "  const { verbose = true } = options;", expect: T.rpSound },

  // ── cli / bin / index ────────────────────────────────────────
  { id: 'V201', why: 'parseArgs 不认 -h', file: 'src/cli.mjs', find: "    if (a === '--help' || a === '-h') out.help = true;", replace: "    if (a === '--help') out.help = true;", expect: T.cliParse },
  { id: 'V202', why: 'parseArgs 不认 -q', file: 'src/cli.mjs', find: "    else if (a === '--quiet' || a === '-q') out.quiet = true;", replace: "    else if (a === '--quiet') out.quiet = true;", expect: T.cliParse },
  { id: 'V203', why: 'parseArgs 不再接受 --format md', file: 'src/cli.mjs', find: "      if (!['text', 'json', 'markdown', 'md'].includes(v)) throw new UsageError(`--format 不支持 ${JSON.stringify(v)}`);", replace: "      if (!['text', 'json', 'markdown'].includes(v)) throw new UsageError(`--format 不支持 ${JSON.stringify(v)}`);", expect: T.cliParse },
  { id: 'V204', why: 'parseArgs 不拒绝 --format 缺值', file: 'src/cli.mjs', find: "      if (v === undefined) throw new UsageError('--format 需要一个值（text / json / markdown）');", replace: "      if (v === false) throw new UsageError('--format 需要一个值（text / json / markdown）');", expect: T.cliReject },
  { id: 'V205', why: '未知选项文案改掉', file: 'src/cli.mjs', find: "      throw new UsageError(`不认识的选项：${a}`);", replace: "      throw new UsageError(`未知参数：${a}`);", expect: T.cliReject },
  { id: 'V206', why: 'loadPolicy 不拒绝缺路径', file: 'src/cli.mjs', find: "  if (!path) throw new UsageError('缺少策略文件路径：podsecurityproof audit <policy.json>');", replace: "  if (path === false) throw new UsageError('缺少策略文件路径：podsecurityproof audit <policy.json>');", expect: T.cliLoad },
  { id: 'V207', why: '读不到文件抛 PolicyError 而非 UsageError', file: 'src/cli.mjs', find: "    throw new UsageError(`读不到策略文件 ${path}：${e.message}`);", replace: "    throw new PolicyError(`读不到策略文件 ${path}：${e.message}`);", expect: T.cliLoad },
  { id: 'V208', why: '坏 JSON 抛 UsageError 而非 PolicyError', file: 'src/cli.mjs', find: "    throw new PolicyError(`策略文件不是合法 JSON：${e.message}`);", replace: "    throw new UsageError(`策略文件不是合法 JSON：${e.message}`);", expect: T.cliLoad },
  { id: 'V209', why: '--version 退出码改成 2', file: 'src/cli.mjs', find: "  if (args.version) return { stdout: `podsecurityproof ${VERSION}`, exitCode: EXIT_CODES.SOUND };", replace: "  if (args.version) return { stdout: `podsecurityproof ${VERSION}`, exitCode: EXIT_CODES.USAGE };", expect: T.cliBasic },
  { id: 'V210', why: '--help 退出码改成 2', file: 'src/cli.mjs', find: "  if (args.help) return { stdout: USAGE, exitCode: EXIT_CODES.SOUND };", replace: "  if (args.help) return { stdout: USAGE, exitCode: EXIT_CODES.USAGE };", expect: T.cliBasic },
  { id: 'V211', why: '无子命令退出码改成 0', file: 'src/cli.mjs', find: "  if (args.command === null) return { stdout: USAGE, exitCode: EXIT_CODES.USAGE };", replace: "  if (args.command === null) return { stdout: USAGE, exitCode: EXIT_CODES.SOUND };", expect: T.cliBasic },
  { id: 'V212', why: '--quiet 折叠掉退出码行', file: 'src/cli.mjs', find: "      return { stdout: `结论：${result.verdict}\\n退出码：${code}`, exitCode: code };", replace: "      return { stdout: `结论：${result.verdict}`, exitCode: code };", expect: T.cliQuiet },
  { id: 'V213', why: 'rules 子命令退出码改成 2', file: 'src/cli.mjs', find: "    return { stdout: renderRules(RULES, args.format), exitCode: EXIT_CODES.SOUND };", replace: "    return { stdout: renderRules(RULES, args.format), exitCode: EXIT_CODES.USAGE };", expect: T.cliRules },
  { id: 'V214', why: 'explain 不做大小写归一', file: 'src/cli.mjs', find: "    const rule = RULES_BY_CODE.get(args.code.toUpperCase());", replace: "    const rule = RULES_BY_CODE.get(args.code);", expect: T.cliExplain },
  { id: 'V215', why: 'explain 缺规则码不再抛 UsageError', file: 'src/cli.mjs', find: "    if (!args.code) throw new UsageError('缺少规则码：podsecurityproof explain PS105');", replace: "    if (args.code === false) throw new UsageError('缺少规则码：podsecurityproof explain PS105');", expect: T.cliExplain },
  { id: 'V216', why: 'explain 未知规则码静默返回空输出', file: 'src/cli.mjs', find: "    if (!rule) throw new UsageError(`未登记的规则码：${args.code}（可用 podsecurityproof rules 查看全部）`);", replace: "    if (!rule) return { stdout: '', exitCode: EXIT_CODES.SOUND };", expect: T.cliExplain },
  { id: 'V217', why: '未知子命令文案改掉', file: 'src/cli.mjs', find: "  throw new UsageError(`不认识的子命令：${args.command}`);", replace: "  throw new UsageError(`未知子命令：${args.command}`);", expect: T.cliUnknownCmd },
  { id: 'V218', why: 'renderRules 的层级分隔线少一横', file: 'src/cli.mjs', find: "    L.push(`── ${layer} ──`);", replace: "    L.push(`── ${layer} ─`);", expect: T.cliRenderRules },
  { id: 'V219', why: 'renderRules 的计数多 1', file: 'src/cli.mjs', find: "  L.push(`共 ${rules.length} 条规则码。`);", replace: "  L.push(`共 ${rules.length + 1} 条规则码。`);", expect: T.cliRenderRules },
  { id: 'V220', why: 'renderRules 的 JSON 漏掉 witnessKind', file: 'src/cli.mjs', find: "      code: r.code, layer: r.layer, severity: r.severity, title: r.title, summary: r.summary, breach: r.breach, witnessKind: r.witnessKind,", replace: "      code: r.code, layer: r.layer, severity: r.severity, title: r.title, summary: r.summary, breach: r.breach,", expect: T.cliRules },
  { id: 'V221', why: 'renderExplain 的见证判据文案改写', file: 'src/cli.mjs', find: "      ? `  必须构造出 ${rule.witnessKind} 形态的见证（一次具体工作负载创建请求真跑参考渲染器 + 规范准入环境 + 确定性求值器，观测到「请求被准入放行且生效级别 / 版本 / 默认回落 / 豁免命中符合该规则码的机制」），且「只把根因 dial 改回默认值」后该请求不再被放行（受控实验归因；被遮蔽时隔离其它偏离 dial 后独立复现）。`", replace: "      ? `  必须构造出 ${rule.witnessKind} 形态的证据（一次具体工作负载创建请求真跑参考渲染器 + 规范准入环境 + 确定性求值器，观测到「请求被准入放行且生效级别 / 版本 / 默认回落 / 豁免命中符合该规则码的机制」），且「只把根因 dial 改回默认值」后该请求不再被放行（受控实验归因；被遮蔽时隔离其它偏离 dial 后独立复现）。`", expect: T.cliRenderExplain },
  { id: 'V222', why: 'renderExplain 的 warning 后缀条件写反', file: 'src/cli.mjs', find: "    `严重度：${rule.severity}${rule.severity === 'warning' ? '（提示，不改变结论）' : ''}`,", replace: "    `严重度：${rule.severity}${rule.severity !== 'warning' ? '（提示，不改变结论）' : ''}`,", expect: T.cliRenderExplain },
  { id: 'V223', why: 'index 不再导出 VERSION', file: 'src/index.mjs', find: "export { VERSION } from './version.mjs';", replace: "// 变异：不再导出 VERSION", expect: T.cliApi },
  { id: 'V224', why: 'bin 错误输出丢掉「退出码：2」行', file: 'bin/podsecurityproof.mjs', find: "    process.stderr.write(`错误：${e.message}\\n退出码：2\\n`);", replace: "    process.stderr.write(`错误：${e.message}\\n`);", expect: T.cliBinErr },
];

const SYNC_EXPERIMENTS = [
  { id: 'S01', why: 'KIND_OF_CODE 的 PS101 形态改名 → 检查 1 必须报不一致', file: 'src/witness.mjs', find: "  PS101: 'baseline-level',", replace: "  PS101: 'baseline-level-x'," },
  { id: 'S02', why: 'KIND_OF_CODE 多出未登记规则码 PS999 → 检查 1/2 必须报', file: 'src/witness.mjs', find: "  PS111: 'exempt-namespace-payments',", replace: "  PS111: 'exempt-namespace-payments',\n  PS999: 'fake-kind'," },
  { id: 'S03', why: 'src 注释里出现未登记规则码 PS999 → 检查 2 必须报', file: 'src/rules.mjs', find: "// 纯叶子模块：规则表 + 发现构造函数。零内部 import。", replace: "// 纯叶子模块：规则表 + 发现构造函数。零内部 import。PS999" },
  { id: 'S04', why: 'README 规则表 PS101 严重度改成 error → 检查 3 必须报', file: 'README.md', find: "| `PS101` | level | critical | baseline-level |", replace: "| `PS101` | level | error | baseline-level |" },
  { id: 'S05', why: 'README 规则表 PS103 层级改成 scope → 检查 3 必须报', file: 'README.md', find: "| `PS103` | mode | critical | enforce-label-missing |", replace: "| `PS103` | scope | critical | enforce-label-missing |" },
  { id: 'S06', why: 'README 规则表 PS104 行重复 → 检查 3 必须报', file: 'README.md', find: "| `PS104` | version | error | version-skips-host-probes |", replace: "| `PS104` | version | error | version-skips-host-probes |\n| `PS104` | version | error | version-skips-host-probes |" },
  { id: 'S07', why: 'README 出现已删除规则码 PS999 → 检查 3 必须报', file: 'README.md', find: "## License", replace: "## License\n\nPS999" },
  { id: 'S08', why: 'README 规则表 PS105 行换成 PS915 → 检查 3 必须报', file: 'README.md', find: "| `PS105` | version | error | version-skips-runasuser-zero |", replace: "| `PS915` | version | error | version-skips-runasuser-zero |" },
  { id: 'S09', why: 'LAYER_LABELS 的 meta 键改名 → 检查 4 必须报', file: 'src/rules.mjs', find: "  meta: '元层 —— 模型外行为或两层证据矛盾时弃权',", replace: "  metadata: '元层 —— 模型外行为或两层证据矛盾时弃权'," },
  { id: 'S10', why: 'PS101 的 witnessKind 改成未登记形态 → 检查 1/4 必须报', file: 'src/rules.mjs', find: "witnessKind: 'baseline-level' },", replace: "witnessKind: 'baseline-level-x' }," },
  { id: 'S11', why: 'PS101 的 witness 从 fixture 改成 mutation → 检查 5 必须报', file: 'src/rules.mjs', find: "apps/web（allowPrivilegeEscalation: true）被准入放行', witness: 'fixture', breach: true, witnessKind: 'baseline-level' },", replace: "apps/web（allowPrivilegeEscalation: true）被准入放行', witness: 'mutation', breach: true, witnessKind: 'baseline-level' }," },
  { id: 'S12', why: 'ARCHITECTURE 把 L4 的允许 import 改成无内部依赖 → 检查 6 必须报', file: 'ARCHITECTURE.md', find: "| L4 | report | L0–L1 |", replace: "| L4 | report | （无内部依赖） |" },
  { id: 'S13', why: 'ARCHITECTURE 把 L4 的模块名写错 → 检查 6 必须报', file: 'ARCHITECTURE.md', find: "| L4 | report | L0–L1 |", replace: "| L4 | reporter | L0–L1 |" },
  { id: 'S14', why: 'engine（L1）跨层 import proof（L2）→ 检查 6 必须报', file: 'src/engine.mjs', find: "import { ManifestError, ScenarioError } from './errors.mjs';", replace: "import { provePolicy } from './proof.mjs';\nimport { ManifestError, ScenarioError } from './errors.mjs';" },
  { id: 'S15', why: 'engine import 分层表里没有的模块 → 检查 6 必须报', file: 'src/engine.mjs', find: "import { resolveSubmitter, hasNamespace } from './cluster.mjs';", replace: "import { resolveSubmitter, hasNamespace } from './nosuch.mjs';" },
  { id: 'S16', why: 'ARCHITECTURE 的 L0 漏掉 pss → 检查 6 必须报', file: 'ARCHITECTURE.md', find: "| L0 | version, errors, verdict, rules, pss | （无内部依赖） |", replace: "| L0 | version, errors, verdict, rules | （无内部依赖） |" },
  { id: 'S17', why: 'PS105 夹具的 version 改成 v1.33 → PS105 不再被夹具命中，检查 7 必须报', file: 'examples/fixtures/ps105-version-v1-22.json', find: "    \"version\": \"v1.22\"", replace: "    \"version\": \"v1.33\"" },
];

// ── 执行器 ────────────────────────────────────────────────────
function cleanEnv() {
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  return env;
}

function runTests(dir) {
  const files = readdirSync(join(dir, 'test'))
    .filter((n) => n.endsWith('.test.mjs'))
    .sort()
    .map((n) => join('test', n));
  const r = spawnSync(process.execPath, ['--test', ...files], {
    cwd: dir,
    encoding: 'utf8',
    env: cleanEnv(),
    maxBuffer: 32 * 1024 * 1024,
  });
  const text = `${r.stdout ?? ''}\n${r.stderr ?? ''}`;
  const failed = [];
  for (const line of text.split('\n')) {
    const m = /^not ok \d+ - (.+)$/.exec(line);
    if (m) failed.push(m[1].replace(/\\(.)/g, '$1'));
  }
  const total = Number((/# tests (\d+)/.exec(text) ?? [])[1] ?? NaN);
  const pass = Number((/# pass (\d+)/.exec(text) ?? [])[1] ?? NaN);
  return { status: r.status, failed, total, pass, text };
}

function runSync(dir) {
  const r = spawnSync(process.execPath, ['scripts/check-rules-sync.mjs'], {
    cwd: dir,
    encoding: 'utf8',
    env: cleanEnv(),
    maxBuffer: 16 * 1024 * 1024,
  });
  return { status: r.status, out: `${r.stdout ?? ''}\n${r.stderr ?? ''}` };
}

const countOf = (haystack, needle) => haystack.split(needle).length - 1;

function testNames() {
  const names = new Set();
  const dir = join(ROOT, 'test');
  for (const n of readdirSync(dir).filter((x) => x.endsWith('.test.mjs'))) {
    const src = readFileSync(join(dir, n), 'utf8');
    for (const m of src.matchAll(/^test\('([^']+)'/gm)) names.add(m[1]);
  }
  return names;
}

const picked = (id) => {
  if (pickedIds.length === 0) return true;
  return pickedIds.some((p) => id === p || id.startsWith(p));
};
let pickedIds = [];

function lint() {
  const names = testNames();
  let bad = 0;
  for (const m of MUTATIONS) {
    const p = join(ROOT, m.file);
    if (!existsSync(p)) {
      console.log(`  ✘ ${m.id} 文件不存在：${m.file}`);
      bad += 1;
      continue;
    }
    const n = countOf(readFileSync(p, 'utf8'), m.find);
    if (n !== 1) {
      console.log(`  ✘ ${m.id} ${m.file} 里 find 出现 ${n} 次（必须恰好 1 次）：${m.find.slice(0, 60)}`);
      bad += 1;
    }
    if (!names.has(m.expect)) {
      console.log(`  ✘ ${m.id} expect 不是任何测试用例名：${m.expect}`);
      bad += 1;
    }
  }
  for (const e of SYNC_EXPERIMENTS) {
    const p = join(ROOT, e.file);
    if (!existsSync(p)) {
      console.log(`  ✘ ${e.id} 文件不存在：${e.file}`);
      bad += 1;
      continue;
    }
    const n = countOf(readFileSync(p, 'utf8'), e.find);
    if (n !== 1) {
      console.log(`  ✘ ${e.id} ${e.file} 里 find 出现 ${n} 次（必须恰好 1 次）：${e.find.slice(0, 60)}`);
      bad += 1;
    }
  }
  console.log(`lint：${MUTATIONS.length} 条变异 + ${SYNC_EXPERIMENTS.length} 条对账实验，find 不唯一 / expect 不合法 ${bad} 条`);
  process.exitCode = bad === 0 ? 0 : 1;
}

function main() {
  const args = process.argv.slice(2);
  if (args.includes('--lint')) {
    lint();
    return;
  }
  pickedIds = args.filter((a) => !a.startsWith('-'));
  const names = testNames();

  const base = runTests(ROOT);
  if (base.status !== 0 || base.pass !== base.total || base.total !== base.pass) {
    console.error(`基线不是全绿（${base.pass}/${base.total}），变异测试无意义：`);
    for (const f of base.failed.slice(0, 5)) console.error(`  · ${f}`);
    process.exitCode = 2;
    return;
  }

  const selected = MUTATIONS.filter((m) => picked(m.id));
  const selectedSync = SYNC_EXPERIMENTS.filter((e) => picked(e.id));

  const rows = [];
  let killed = 0;
  let survived = 0;
  let misdirected = 0;
  const work = mkdtempSync(join(tmpdir(), 'podsecurityproof-mutate-'));
  try {
    for (const m of selected) {
      const dir = join(work, m.id);
      mkdirSync(dir, { recursive: true });
      for (const sub of ['src', 'test', 'examples', 'bin']) cpSync(join(ROOT, sub), join(dir, sub), { recursive: true });
      cpSync(join(ROOT, 'package.json'), join(dir, 'package.json'));
      const target = join(dir, m.file);
      if (!existsSync(target)) {
        rows.push({ id: m.id, state: '无效', detail: `目标文件不存在：${m.file}` });
        misdirected += 1;
        continue;
      }
      const before = readFileSync(target, 'utf8');
      const n = countOf(before, m.find);
      if (n !== 1) {
        rows.push({ id: m.id, state: '无效', detail: `变异点在 ${m.file} 里出现 ${n} 次（必须恰好 1 次）：${m.find.slice(0, 48)}` });
        misdirected += 1;
        continue;
      }
      writeFileSync(target, before.replace(m.find, () => m.replace));
      const r = runTests(dir);
      writeFileSync(target, before);
      if (!names.has(m.expect)) {
        rows.push({ id: m.id, state: '指错', detail: `${m.why} → expect 不是合法用例名：${m.expect}` });
        misdirected += 1;
      } else if (r.status === 0) {
        rows.push({ id: m.id, state: '存活', detail: `${m.why}（${r.pass}/${r.total} 仍全绿）` });
        survived += 1;
      } else if (!r.failed.some((name) => name === m.expect)) {
        rows.push({ id: m.id, state: '指错', detail: `${m.why} → 红在：${r.failed.slice(0, 2).join(' / ') || '（未捕获）'}；期望 ${m.expect}` });
        misdirected += 1;
      } else {
        rows.push({ id: m.id, state: '被杀', detail: `${m.why} → ${r.failed.length} 条红，含预期用例` });
        killed += 1;
      }
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }

  const syncRows = [];
  let syncMissed = 0;
  const work2 = mkdtempSync(join(tmpdir(), 'podsecurityproof-sync-'));
  try {
    for (const e of selectedSync) {
      const dir = join(work2, e.id);
      mkdirSync(dir, { recursive: true });
      for (const sub of ['src', 'scripts', 'test', 'examples', 'bin']) cpSync(join(ROOT, sub), join(dir, sub), { recursive: true });
      for (const f of ['package.json', 'README.md', 'ARCHITECTURE.md']) cpSync(join(ROOT, f), join(dir, f));
      const target = join(dir, e.file);
      if (!existsSync(target)) {
        syncRows.push({ id: e.id, state: '漏检', detail: `目标文件不存在：${e.file}` });
        syncMissed += 1;
        continue;
      }
      const before = readFileSync(target, 'utf8');
      const n = countOf(before, e.find);
      if (n !== 1) {
        syncRows.push({ id: e.id, state: '漏检', detail: `变异点在 ${e.file} 里出现 ${n} 次（必须恰好 1 次）：${e.find.slice(0, 48)}` });
        syncMissed += 1;
        continue;
      }
      writeFileSync(target, before.replace(e.find, () => e.replace));
      const r = runSync(dir);
      writeFileSync(target, before);
      if (r.status === 0) {
        syncRows.push({ id: e.id, state: '漏检', detail: `${e.why}（check-rules-sync 仍通过）` });
        syncMissed += 1;
      } else {
        const firstFail = (r.out.match(/· (.+)/) ?? [])[1] ?? '（有失败但没印原因）';
        syncRows.push({ id: e.id, state: '被抓', detail: `${e.why} → ${firstFail}` });
      }
    }
  } finally {
    rmSync(work2, { recursive: true, force: true });
  }

  const ok = survived === 0 && misdirected === 0 && syncMissed === 0;
  const out = [];
  out.push('podsecurityproof · 变异测试');
  out.push('');
  out.push(`基线 ${base.pass}/${base.total} 全绿，变异 ${selected.length} 条，对账受控实验 ${selectedSync.length} 条`);
  out.push('');
  out.push('【源码变异】');
  for (const row of rows) out.push(`  ${row.id}  ${row.state.padEnd(2, '　')}  ${row.detail}`);
  out.push('');
  out.push('【对账脚本受控实验】');
  for (const row of syncRows) out.push(`  ${row.id}  ${row.state.padEnd(2, '　')}  ${row.detail}`);
  out.push('');
  out.push(`被杀 ${killed} / 存活 ${survived} / 指错 ${misdirected} / 对账漏检 ${syncMissed}`);
  out.push(ok ? '结论 全部变异被杀，对账脚本的每条断言都能被证伪' : '结论 有变异存活、expect 指错或对账漏检');
  out.push(`退出码 ${ok ? 0 : 1}`);
  console.log(out.join('\n'));
  process.exitCode = ok ? 0 : 1;
}

main();
