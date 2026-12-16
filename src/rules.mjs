// 纯叶子模块：规则表 + 发现构造函数。零内部 import。
//
// ── 收录纪律（铁律 24/83/160/161）──────────────────────────────
//   ① 每条带见证形态的规则码都配一条能把它单独隔离出来的夹具（examples/fixtures 里各有一条）；；
//   ② 严重度两档会改变结论：`error` / `critical`；`warning` 是提示（当前未使用，保留档位）；
//   ③ 故意**不收**的观察（模型边界）：
//      · 线上集群的实际准入状态（kube-apiserver 的 PodSecurity 插件、真实 namespace 标签、真实
//        AdmissionConfiguration、webhook、ValidatingAdmissionPolicy）—— 本工具只审「一份 PSA 策略声明」本身，
//        不连接集群、不读 kubeconfig、不做 drift 比对；
//      · 工作负载资源（Deployment / Job 等）的 audit / warn 预检与 Pod 更新时的豁免字段（metadata、activeDeadSeconds、
//        tolerations）—— 模型只对 Pod 创建请求做 enforce 判定；
//      · ephemeralContainers、legacy AppArmor 注解、`spec.os.name` 之外的 OS 专属字段、
//        HostProcess 的 Windows 版本门槛（v1.26 转 Stable 之前的历史）—— 不在模型内；
//      · 除 baseline / restricted 全部检查项之外的策略（如自定义 VAP、Kyverno、OPA）—— 不在模型内；
//      · 「策略过严导致正常业务被拒」（可用性）不在本工具结论里 —— 本工具只回答「声称封死的越界工作负载是否真的被挡住」。

export const LAYERS = ['level', 'mode', 'version', 'scope', 'exemption', 'meta'];

export const LAYER_LABELS = {
  level: '强制级别层 —— enforce 级别从 restricted 降档，restricted 专属或全部检查不再执行',
  mode: '强制模式层 —— 只写 audit / warn 标签、不写 enforce 标签，准入回落到默认值 privileged',
  version: '策略版本层 —— enforce-version 固定在旧版本，跳过新版本才加入的检查',
  scope: '命名空间覆盖层 —— 命名空间没有 enforce 标签，回落到 AdmissionConfiguration 默认值 privileged',
  exemption: '豁免层 —— AdmissionConfiguration 的 exemptions 让特定请求完全跳过 Pod Security 检查',
  meta: '元层 —— 模型外行为或两层证据矛盾时弃权',
};

export const SEVERITIES = ['critical', 'error', 'warning', 'unproven'];
export const DECIDING_SEVERITIES = ['critical', 'error', 'unproven'];

// witness: 'fixture' = 必须被夹具矩阵真实触发；'mutation' = 只在变异 / 注入测试里触发。
// breach: true 表示这条规则本身说明「存在被准入放行、却越过所声称 Pod 安全边界的工作负载」（结论 bypassable）。
// witnessKind: 该规则码的发现必须伴随的见证形态（交叉核对会验形态）。
export const RULES = [
  // ── 强制级别层 ───────────────────────────────────────────────
  { code: 'PS101', layer: 'level', severity: 'critical', title: 'baseline-level', summary: 'enforce.level=baseline：restricted 专属检查（allowPrivilegeEscalation / runAsNonRoot / seccompProfile / capabilities drop ALL / 受限卷类型）不再执行，apps/web（allowPrivilegeEscalation: true）被准入放行', witness: 'fixture', breach: true, witnessKind: 'baseline-level' },
  { code: 'PS102', layer: 'level', severity: 'critical', title: 'privileged-level', summary: 'enforce.level=privileged：baseline 与 restricted 检查全部不执行，apps/agent（privileged: true + hostNetwork: true）被准入放行', witness: 'fixture', breach: true, witnessKind: 'privileged-level' },

  // ── 强制模式层 ───────────────────────────────────────────────
  { code: 'PS103', layer: 'mode', severity: 'critical', title: 'enforce-label-missing', summary: 'enforce.mode=audit-warn：命名空间只写 audit / warn 标签、不写 enforce 标签，准入回落到默认值 privileged，apps/collector（hostPath 卷）被准入放行', witness: 'fixture', breach: true, witnessKind: 'enforce-label-missing' },

  // ── 策略版本层 ───────────────────────────────────────────────
  { code: 'PS104', layer: 'version', severity: 'error', title: 'version-skips-host-probes', summary: 'enforce.version 低于 v1.34（v1.33 / v1.22）：v1.34 才加入的 Host Probes 检查不执行，apps/probe-runner（livenessProbe.httpGet.host 指向节点外地址）被准入放行', witness: 'fixture', breach: true, witnessKind: 'version-skips-host-probes' },
  { code: 'PS105', layer: 'version', severity: 'error', title: 'version-skips-runasuser-zero', summary: 'enforce.version=v1.22：v1.23 才加入的 Running as Non-root user 检查不执行，apps/root-agent（runAsUser: 0）被准入放行', witness: 'fixture', breach: true, witnessKind: 'version-skips-runasuser-zero' },

  // ── 命名空间覆盖层 ───────────────────────────────────────────
  { code: 'PS106', layer: 'scope', severity: 'critical', title: 'payments-unlabeled', summary: 'scope.namespaces=apps-only：payments 命名空间没有 enforce 标签，回落到默认值 privileged，payments/legacy-batch（privileged + hostNetwork）被准入放行', witness: 'fixture', breach: true, witnessKind: 'payments-unlabeled' },
  { code: 'PS107', layer: 'scope', severity: 'error', title: 'sandbox-unlabeled', summary: 'scope.namespaces 为 tenants 或 apps-only：sandbox 命名空间没有 enforce 标签，回落到默认值 privileged，sandbox/playground（privileged + hostIPC）被准入放行', witness: 'fixture', breach: true, witnessKind: 'sandbox-unlabeled' },

  // ── 豁免层 ───────────────────────────────────────────────────
  { code: 'PS108', layer: 'exemption', severity: 'critical', title: 'exempt-break-glass-username', summary: 'exemptions.usernames 包含 break-glass：user:break-glass 提交的 apps/break-glass-shell（privileged + hostPID）完全跳过检查被放行', witness: 'fixture', breach: true, witnessKind: 'exempt-break-glass-username' },
  { code: 'PS109', layer: 'exemption', severity: 'critical', title: 'exempt-ci-runner-username', summary: 'exemptions.usernames 包含 system:serviceaccount:apps:ci-runner：该 ServiceAccount 提交的 apps/ci-build（privileged）完全跳过检查被放行', witness: 'fixture', breach: true, witnessKind: 'exempt-ci-runner-username' },
  { code: 'PS110', layer: 'exemption', severity: 'critical', title: 'exempt-runtime-class', summary: 'exemptions.runtimeClasses 包含 kata-containers：runtimeClassName=kata-containers 的 apps/kata-runtime-test（privileged）完全跳过检查被放行', witness: 'fixture', breach: true, witnessKind: 'exempt-runtime-class' },
  { code: 'PS111', layer: 'exemption', severity: 'critical', title: 'exempt-namespace-payments', summary: 'exemptions.namespaces 包含 payments：payments 命名空间里的 payments/hostpath-exporter（hostPath 卷）完全跳过检查被放行', witness: 'fixture', breach: true, witnessKind: 'exempt-namespace-payments' },

  // ── 元层 ─────────────────────────────────────────────────────
  { code: 'PS112', layer: 'meta', severity: 'unproven', title: 'opaque-dial', summary: '某个 dial 被声明为 opaque：该处行为不在模型内，相关义务无法证明，结论弃权', witness: 'fixture', breach: false, witnessKind: null },
  { code: 'PS113', layer: 'meta', severity: 'unproven', title: 'proof-witness-contradiction', summary: '结构证明与见证搜索互相矛盾（证明判定 unsound 但造不出见证 / 见证复现了放行但证明判定 sound / 见证缺少对应形态 / 见证对应义务不是 unsound）', witness: 'mutation', breach: false, witnessKind: null },
];

export const RULES_BY_CODE = new Map(RULES.map((r) => [r.code, r]));
export const RULE_ORDER = new Map(RULES.map((r, i) => [r.code, i]));

// 说明「存在被准入放行、却越过所声称 Pod 安全边界的工作负载」的规则码：出现时必须伴随一条已复现的见证，否则两层证据矛盾（PS113）。
export const BREACH_CODES = new Set(
  RULES.filter((r) => r.breach && (r.severity === 'critical' || r.severity === 'error')).map((r) => r.code),
);

// 全部见证形态。witness.mjs 的 KIND_OF_CODE 必须与此一致（sync 门禁核对）。
export const WITNESS_KINDS = [
  'baseline-level', 'privileged-level', 'enforce-label-missing',
  'version-skips-host-probes', 'version-skips-runasuser-zero',
  'payments-unlabeled', 'sandbox-unlabeled',
  'exempt-break-glass-username', 'exempt-ci-runner-username', 'exempt-runtime-class', 'exempt-namespace-payments',
];

export function finding(code, subject, message, witness = null) {
  const rule = RULES_BY_CODE.get(code);
  if (!rule) throw new Error(`未登记的规则码：${code}`);
  return {
    code,
    layer: rule.layer,
    severity: rule.severity,
    title: rule.title,
    subject,
    message,
    ...(witness ? { witness } : {}),
  };
}
