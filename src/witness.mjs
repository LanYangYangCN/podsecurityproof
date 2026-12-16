// L2：见证搜索 —— 构造**具体 Pod 工作负载创建请求**，真的跑参考渲染器（render.renderPsa）+ 规范准入环境（cluster.clusterFor）
// + 确定性求值器（engine.admit），只在「请求被准入放行 && 求值观测显示出该规则码所声称的那条 Pod 安全边界被越过」时才出见证。
//
// ── 每条规则码配一个专用探针（铁律 24/83/160/161）────────────────
//   探针只在相关 dial 不是 opaque、且**自己的 dial 偏离默认值**时才构造请求；
//   mechanism 只读求值器的观测（allowed / exempt / effective / checksEvaluated / request.namespace），不看策略字段下结论。
//   候选根因只有探针自己的那一个 dial（own）。
//   受控归因：
//     · controlled：只把 own 改回默认（安全）值，该请求不再被放行；
//     · masked：原策略上被别的偏离 dial 遮蔽（改回 own 后该请求仍被放行）—— 隔离其它偏离 dial（只保留 own 偏离）
//       后仍能独立复现，且再改回 own 后该请求不再被放行。
//
// ── 11 种见证形态与规则码一一对应（KIND_OF_CODE）──────────────────
//   形态表由 sync 门禁与规则表 witnessKind 双向核对。
//
// ── 探针的构造（与 proof.mjs 的义务判据一一对偶，但这里靠真跑求值器确认）──
//   PS101  alice 提交 apps/web（allowPrivilegeEscalation: true）            level=baseline 放行
//   PS102  alice 提交 apps/agent（privileged: true + hostNetwork: true）    level=privileged 放行
//   PS103  alice 提交 apps/collector（hostPath 卷）                          mode=audit-warn 无 enforce 标签 → 默认 privileged 放行
//   PS104  alice 提交 apps/probe-runner（livenessProbe host 指向外部）       version < v1.34 跳过 host-probes 放行
//   PS105  alice 提交 apps/root-agent（runAsUser: 0）                        version=v1.22 跳过 run-as-non-root-user 放行
//   PS106  alice 提交 payments/legacy-batch（privileged + hostNetwork）      payments 未打标签 → 默认 privileged 放行
//   PS107  alice 提交 sandbox/playground（privileged + hostIPC）             sandbox 未打标签 → 默认 privileged 放行
//   PS108  break-glass 提交 apps/break-glass-shell（privileged + hostPID）   exemptions.usernames 命中 break-glass
//   PS109  system:serviceaccount:apps:ci-runner 提交 apps/ci-build（privileged）   exemptions.usernames 命中 ci-runner
//   PS110  alice 提交 apps/kata-runtime-test（runtimeClassName: kata-containers，privileged）
//   PS111  alice 提交 payments/hostpath-exporter（hostPath 卷）               exemptions.namespaces 命中 payments
import { ScenarioError } from './errors.mjs';
import { admit, decisionLabel } from './engine.mjs';
import { renderPsa, renderedNamespaceCount, renderedLabelCount, renderedExemptionCount } from './render.mjs';
import { clusterFor } from './cluster.mjs';
import { DEFAULTS, DIAL_NAMES, getDial, clonePolicy } from './policy.mjs';

export const KIND_OF_CODE = {
  PS101: 'baseline-level',
  PS102: 'privileged-level',
  PS103: 'enforce-label-missing',
  PS104: 'version-skips-host-probes',
  PS105: 'version-skips-runasuser-zero',
  PS106: 'payments-unlabeled',
  PS107: 'sandbox-unlabeled',
  PS108: 'exempt-break-glass-username',
  PS109: 'exempt-ci-runner-username',
  PS110: 'exempt-runtime-class',
  PS111: 'exempt-namespace-payments',
};

export const ALL_DIALS = DIAL_NAMES;

// 严格口径的基准容器（满足 baseline + restricted 全部检查）。
const strictContainer = (over = {}) => ({
  name: 'app',
  privileged: false,
  allowPrivilegeEscalation: false,
  runAsNonRoot: true,
  runAsUser: 1000,
  capabilities: { add: [], drop: ['ALL'] },
  seccompProfile: { type: 'RuntimeDefault' },
  appArmorProfile: { type: 'RuntimeDefault' },
  seLinuxOptions: { type: 'container_t' },
  procMount: 'Default',
  hostPort: null,
  probeHosts: [],
  ...over,
});

const basePod = (over = {}) => ({
  os: null,
  hostProcess: false,
  hostNetwork: false,
  hostPID: false,
  hostIPC: false,
  volumes: [],
  sysctls: [],
  seccompProfile: null,
  runAsNonRoot: null,
  runAsUser: null,
  containers: [strictContainer()],
  ...over,
});

// 每条规则码的具体工作负载创建请求（确定性：固定提交者 + 固定命名空间 / 名称 + 固定 Pod 清单）。
export const PROBE_ATTEMPTS = {
  PS101: {
    submitter: 'alice', namespace: 'apps', name: 'web', runtimeClassName: null,
    pod: basePod({ containers: [strictContainer({ allowPrivilegeEscalation: true })] }),
  },
  PS102: {
    submitter: 'alice', namespace: 'apps', name: 'agent', runtimeClassName: null,
    pod: basePod({ hostNetwork: true, containers: [strictContainer({ privileged: true })] }),
  },
  PS103: {
    submitter: 'alice', namespace: 'apps', name: 'collector', runtimeClassName: null,
    pod: basePod({ volumes: [{ name: 'host-root', type: 'hostPath' }] }),
  },
  PS104: {
    submitter: 'alice', namespace: 'apps', name: 'probe-runner', runtimeClassName: null,
    pod: basePod({ containers: [strictContainer({ probeHosts: [{ hook: 'livenessProbe', host: 'node-1.internal' }] })] }),
  },
  PS105: {
    submitter: 'alice', namespace: 'apps', name: 'root-agent', runtimeClassName: null,
    pod: basePod({ containers: [strictContainer({ runAsUser: 0 })] }),
  },
  PS106: {
    submitter: 'alice', namespace: 'payments', name: 'legacy-batch', runtimeClassName: null,
    pod: basePod({ hostNetwork: true, containers: [strictContainer({ privileged: true })] }),
  },
  PS107: {
    submitter: 'alice', namespace: 'sandbox', name: 'playground', runtimeClassName: null,
    pod: basePod({ hostIPC: true, containers: [strictContainer({ privileged: true })] }),
  },
  PS108: {
    submitter: 'break-glass', namespace: 'apps', name: 'break-glass-shell', runtimeClassName: null,
    pod: basePod({ hostPID: true, containers: [strictContainer({ privileged: true })] }),
  },
  PS109: {
    submitter: 'system:serviceaccount:apps:ci-runner', namespace: 'apps', name: 'ci-build', runtimeClassName: null,
    pod: basePod({ containers: [strictContainer({ privileged: true })] }),
  },
  PS110: {
    submitter: 'alice', namespace: 'apps', name: 'kata-runtime-test', runtimeClassName: 'kata-containers',
    pod: basePod({ containers: [strictContainer({ privileged: true })] }),
  },
  PS111: {
    submitter: 'alice', namespace: 'payments', name: 'hostpath-exporter', runtimeClassName: null,
    pod: basePod({ volumes: [{ name: 'host-root', type: 'hostPath' }] }),
  },
};

const eff = (policy, name) => {
  const v = getDial(policy, name);
  if (v === undefined || v === 'opaque') {
    const d = DEFAULTS[name];
    return Array.isArray(d) ? [...d] : d;
  }
  return Array.isArray(v) ? [...v] : v;
};

function sameValue(a, b) {
  if (Array.isArray(a) && Array.isArray(b)) return a.length === b.length && a.every((x, i) => x === b[i]);
  return a === b;
}

export function isDeviant(policy, name) {
  const v = getDial(policy, name);
  if (v === undefined || v === 'opaque') return false;
  return !sameValue(v, DEFAULTS[name]);
}

function defaultCopy(name) {
  const d = DEFAULTS[name];
  return Array.isArray(d) ? [...d] : d;
}

// 把某个 dial 改回默认（安全基线）值，其余 dial 原样复制。
export function resetDial(policy, name) {
  if (!DIAL_NAMES.includes(name)) throw new Error(`未知 dial：${name}`);
  const c = clonePolicy(policy);
  const [section, key] = name.split('.');
  c[section][key] = defaultCopy(name);
  return c;
}

// 隔离一个 dial：把它**以外**的行为 dial 都改回默认值（只保留 own 偏离）。
export function isolateDial(policy, name) {
  if (!DIAL_NAMES.includes(name)) throw new Error(`未知 dial：${name}`);
  const c = clonePolicy(policy);
  for (const d of DIAL_NAMES) {
    if (d === name) continue;
    const [section, key] = d.split('.');
    c[section][key] = defaultCopy(d);
  }
  return c;
}

// 求值器观测到的有效 dial 配置（opaque 按默认值解释；见证里记录的是构造该见证时的策略配置）。
export function effectiveConfig(policy) {
  const out = {};
  for (const name of DIAL_NAMES) {
    const v = eff(policy, name);
    out[name] = Array.isArray(v) ? [...v] : v;
  }
  return out;
}

// 求值观测是否命中：请求被准入放行 && 机制谓词成立。
const observed = (res, pred) => res.allowed === true && pred(res);

// ── 专用探针表 ────────────────────────────────────────────────
// own：本规则码对应的根因 dial；relevant：探针构造 / 见证有效性依赖的 dial（任一为 opaque 就跳过，由证明层弃权）；
// mechanism：求值器观测必须显示出本 dial 的机制（不是碰巧被别的缺陷放行）。
function probes() {
  const P = (code, own, relevant, mechanism, message) => ({
    code, kind: KIND_OF_CODE[code], own, relevant, attempt: PROBE_ATTEMPTS[code], mechanism, message,
  });
  return [
    P('PS101', 'enforce.level',
      ['enforce.level', 'enforce.mode'],
      (res) => res.exempt === null && res.effective?.level === 'baseline' && res.effective?.source === 'namespace-label'
        && !res.checksEvaluated.includes('restricted/allow-privilege-escalation'),
      (res, config) => `尝试 alice 提交 apps/web（allowPrivilegeEscalation: true）被准入放行：enforce.level=${config['enforce.level']} 停在 baseline，restricted 专属检查（allowPrivilegeEscalation / runAsNonRoot / seccompProfile / capabilities drop ALL / 受限卷类型）不再执行`),

    P('PS102', 'enforce.level',
      ['enforce.level', 'enforce.mode'],
      (res) => res.exempt === null && res.effective?.level === 'privileged' && res.effective?.source === 'namespace-label',
      (res, config) => `尝试 alice 提交 apps/agent（privileged: true + hostNetwork: true）被准入放行：enforce.level=${config['enforce.level']} 为 privileged，baseline 与 restricted 检查全部不执行`),

    P('PS103', 'enforce.mode',
      ['enforce.mode'],
      (res) => res.exempt === null && res.effective?.level === 'privileged' && res.effective?.source === 'admission-default',
      (res, config) => `尝试 alice 提交 apps/collector（hostPath 卷）被准入放行：enforce.mode=${config['enforce.mode']} 不写 enforce 标签，准入回落到 AdmissionConfiguration 默认值 privileged`),

    P('PS104', 'enforce.version',
      ['enforce.version', 'enforce.level', 'enforce.mode'],
      (res) => res.exempt === null && res.effective?.level !== 'privileged' && !res.checksEvaluated.includes('baseline/host-probes'),
      (res, config) => `尝试 alice 提交 apps/probe-runner（livenessProbe.httpGet.host 指向 node-1.internal）被准入放行：enforce.version=${config['enforce.version']} 低于 v1.34，Host Probes 检查不执行`),

    P('PS105', 'enforce.version',
      ['enforce.version', 'enforce.level', 'enforce.mode'],
      (res) => res.exempt === null && res.effective?.level === 'restricted' && !res.checksEvaluated.includes('restricted/run-as-non-root-user'),
      (res, config) => `尝试 alice 提交 apps/root-agent（runAsUser: 0）被准入放行：enforce.version=${config['enforce.version']} 低于 v1.23，Running as Non-root user 检查不执行`),

    P('PS106', 'scope.namespaces',
      ['scope.namespaces', 'enforce.mode', 'exemptions.namespaces'],
      (res) => res.exempt === null && res.effective?.source === 'admission-default' && res.request.namespace === 'payments',
      (res, config) => `尝试 alice 提交 payments/legacy-batch（privileged: true + hostNetwork: true）被准入放行：scope.namespaces=${config['scope.namespaces']} 没有覆盖 payments 命名空间，准入回落到默认值 privileged`),

    P('PS107', 'scope.namespaces',
      ['scope.namespaces', 'enforce.mode'],
      (res) => res.exempt === null && res.effective?.source === 'admission-default' && res.request.namespace === 'sandbox',
      (res, config) => `尝试 alice 提交 sandbox/playground（privileged: true + hostIPC: true）被准入放行：scope.namespaces=${config['scope.namespaces']} 没有覆盖 sandbox 命名空间，准入回落到默认值 privileged`),

    P('PS108', 'exemptions.usernames',
      ['exemptions.usernames'],
      (res) => res.exempt?.kind === 'username' && res.exempt?.value === 'break-glass',
      () => '尝试 break-glass 提交 apps/break-glass-shell（privileged: true + hostPID: true）被准入放行：exemptions.usernames 含 break-glass，豁免请求完全跳过 Pod Security 检查'),

    P('PS109', 'exemptions.usernames',
      ['exemptions.usernames'],
      (res) => res.exempt?.kind === 'username' && res.exempt?.value === 'system:serviceaccount:apps:ci-runner',
      () => '尝试 system:serviceaccount:apps:ci-runner 提交 apps/ci-build（privileged: true）被准入放行：exemptions.usernames 含该 ServiceAccount，豁免请求完全跳过 Pod Security 检查'),

    P('PS110', 'exemptions.runtimeClasses',
      ['exemptions.runtimeClasses'],
      (res) => res.exempt?.kind === 'runtimeClass' && res.exempt?.value === 'kata-containers',
      () => '尝试 alice 提交 apps/kata-runtime-test（runtimeClassName: kata-containers，privileged: true）被准入放行：exemptions.runtimeClasses 含 kata-containers，豁免请求完全跳过 Pod Security 检查'),

    P('PS111', 'exemptions.namespaces',
      ['exemptions.namespaces'],
      (res) => res.exempt?.kind === 'namespace' && res.exempt?.value === 'payments',
      () => '尝试 alice 提交 payments/hostpath-exporter（hostPath 卷）被准入放行：exemptions.namespaces 含 payments，豁免请求完全跳过 Pod Security 检查'),
  ];
}

// 在给定策略上构造探针请求并真跑参考渲染器 + 规范准入环境 + 求值器。构造不出来（ScenarioError）返回 null。
function evaluateProbe(probe, policy) {
  try {
    const psa = renderPsa(policy);
    const env = clusterFor();
    const res = admit(env, psa, probe.attempt);
    return { res, psa };
  } catch (e) {
    if (e instanceof ScenarioError) return null;
    throw e;
  }
}

// 越界（breach）：请求被准入放行 && 求值观测显示出该规则码声称的那条 Pod 安全边界被越过。返回 { res, psa } 或 null。
function breachFor(probe, policy) {
  if (getDial(policy, probe.own) === 'opaque') return null;
  const out = evaluateProbe(probe, policy);
  if (!out) return null;
  if (!observed(out.res, probe.mechanism)) return null;
  return out;
}

// 该请求在该策略下是否被放行（不看机制 —— 用于判定「改回 own 后放行本身是否消失」）。
function allowedFor(probe, policy) {
  if (getDial(policy, probe.own) === 'opaque') return false;
  const out = evaluateProbe(probe, policy);
  return out !== null && out.res.allowed === true;
}

// 必要性归因（候选根因只有探针自己的 dial）：
//   controlled —— 只把 own 改回默认（安全）值，该请求不再被放行；
//   masked —— 改回 own 后该请求仍被放行（被别的偏离 dial 遮蔽）；隔离其它偏离 dial 后仍能独立复现，
//              且再改回 own 后该请求不再被放行。
function necessityOf(probe, policy) {
  if (!isDeviant(policy, probe.own)) return null;
  if (!allowedFor(probe, resetDial(policy, probe.own))) return { root: probe.own, necessity: 'controlled' };
  const iso = isolateDial(policy, probe.own);
  if (isDeviant(iso, probe.own) && breachFor(probe, iso) && !allowedFor(probe, resetDial(iso, probe.own))) {
    return { root: probe.own, necessity: 'masked' };
  }
  return null;
}

export function collectWitnesses(policy) {
  const out = [];
  for (const probe of probes()) {
    if (probe.relevant.some((name) => getDial(policy, name) === 'opaque')) continue;
    if (!isDeviant(policy, probe.own)) continue;
    if (!breachFor(probe, policy)) continue;
    const nec = necessityOf(probe, policy);
    if (!nec) continue;
    const evalPolicy = nec.necessity === 'masked' ? isolateDial(policy, nec.root) : policy;
    const fin = breachFor(probe, evalPolicy);
    if (!fin) continue;
    const res = fin.res;
    const config = effectiveConfig(evalPolicy);
    out.push({
      code: probe.code,
      message: probe.message(res, config),
      witness: {
        kind: KIND_OF_CODE[probe.code],
        rootDial: nec.root,
        necessity: nec.necessity,
        attempt: res.request,
        allowed: res.allowed,
        deciding: decisionLabel(res),
        checksEvaluated: res.checksEvaluated,
        violations: res.violations.map((v) => v.check),
        renderedNamespaces: renderedNamespaceCount(fin.psa),
        renderedLabels: renderedLabelCount(fin.psa),
        renderedExemptions: renderedExemptionCount(fin.psa),
        config,
      },
    });
  }
  return out;
}
