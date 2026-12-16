#!/usr/bin/env node
// 门禁⑥：与独立重实现交叉验证。
//
// 本工具的核心主张是「求值器按 Kubernetes Pod Security Admission 语义对策略渲染出的 PSA 清单求值、
// 每条见证都真的复现了它声称的越界、结论由发现独立决定」。这些主张不能由实现自己证明，
// 所以这里用 **不经过 render.mjs / engine.mjs / witness.mjs / proof.mjs 的编码**独立路径逐点对账：
//
//   A. 语义向量表：手写期望（allowed / effective / exempt / checksEvaluated / violations / deciding）
//      ↔ 独立参考求值器 ↔ engine.admit；
//   B. engine 求值器 vs 独立重写的参考求值器（自己渲染 PSA 清单 + 自己算 18 项检查，不调用 render.mjs / engine.mjs）：
//      864 份策略网格 × 30 个 Pod 创建请求 逐字段比对（并逐份比对渲染清单与三个计数函数）；
//   C. 见证复核：23 份合法夹具上，结构证明义务 / 发现集合与顺序 / 结论 / 退出码由策略独立重算并与 auditPolicy 逐项比对；
//      每条见证用参考求值器重放 + 独立机制谓词 + 参考受控归因（controlled / masked），并核对
//      checksEvaluated / violations / deciding / renderedNamespaces / renderedLabels / renderedExemptions / config；
//   D. 策略网格不变量：864 份网格策略不抛错、不出现两层矛盾 PS113、发现码集合与参考重算一致；
//   E. 受控实验：把被对账的对象改坏（参考求值器、参考渲染器、复位函数、隔离函数、机制谓词、渲染计数、
//      义务推导、审计结果、探针表），对账器必须报红。

import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  validatePolicy, auditPolicy, provePolicy, collectWitnesses, exitCodeForVerdict,
  admit, renderPsa, clusterFor, renderedNamespaceCount, renderedLabelCount, renderedExemptionCount,
} from '../src/index.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..');
const FIX = join(ROOT, 'examples', 'fixtures');

// ════════════════════════════════════════════════════════════════════
// 独立参照实现
// ════════════════════════════════════════════════════════════════════
const REF_DIALS = [
  'enforce.level', 'enforce.mode', 'enforce.version', 'scope.namespaces',
  'exemptions.usernames', 'exemptions.runtimeClasses', 'exemptions.namespaces',
];
const REF_DEFAULTS = {
  'enforce.level': 'restricted',
  'enforce.mode': 'enforce',
  'enforce.version': 'v1.34',
  'scope.namespaces': 'all',
  'exemptions.usernames': [],
  'exemptions.runtimeClasses': [],
  'exemptions.namespaces': [],
};
const REF_RULES = {
  PS101: { layer: 'level', severity: 'critical', kind: 'baseline-level', own: 'enforce.level' },
  PS102: { layer: 'level', severity: 'critical', kind: 'privileged-level', own: 'enforce.level' },
  PS103: { layer: 'mode', severity: 'critical', kind: 'enforce-label-missing', own: 'enforce.mode' },
  PS104: { layer: 'version', severity: 'error', kind: 'version-skips-host-probes', own: 'enforce.version' },
  PS105: { layer: 'version', severity: 'error', kind: 'version-skips-runasuser-zero', own: 'enforce.version' },
  PS106: { layer: 'scope', severity: 'critical', kind: 'payments-unlabeled', own: 'scope.namespaces' },
  PS107: { layer: 'scope', severity: 'error', kind: 'sandbox-unlabeled', own: 'scope.namespaces' },
  PS108: { layer: 'exemption', severity: 'critical', kind: 'exempt-break-glass-username', own: 'exemptions.usernames' },
  PS109: { layer: 'exemption', severity: 'critical', kind: 'exempt-ci-runner-username', own: 'exemptions.usernames' },
  PS110: { layer: 'exemption', severity: 'critical', kind: 'exempt-runtime-class', own: 'exemptions.runtimeClasses' },
  PS111: { layer: 'exemption', severity: 'critical', kind: 'exempt-namespace-payments', own: 'exemptions.namespaces' },
  PS112: { layer: 'meta', severity: 'unproven', kind: null, own: null },
  PS113: { layer: 'meta', severity: 'unproven', kind: null, own: null },
};
// 发现按规则表顺序（PS101..PS113）排列；见证按探针顺序（PS101..PS111）收集。
const REF_ORDER = ['PS101', 'PS102', 'PS103', 'PS104', 'PS105', 'PS106', 'PS107', 'PS108', 'PS109', 'PS110', 'PS111', 'PS112', 'PS113'];
const REF_WITNESS_CODES = ['PS101', 'PS102', 'PS103', 'PS104', 'PS105', 'PS106', 'PS107', 'PS108', 'PS109', 'PS110', 'PS111'];
const REF_BREACH = new Set(REF_WITNESS_CODES);
const REF_EXIT = { sound: 0, bypassable: 1, unproven: 3 };

const refGet = (policy, name) => {
  const [s, k] = name.split('.');
  return policy?.[s]?.[k];
};
const refCopy = (v) => (Array.isArray(v) ? [...v] : v);
const refEff = (policy, name) => {
  const v = refGet(policy, name);
  return v === undefined || v === 'opaque' ? refCopy(REF_DEFAULTS[name]) : refCopy(v);
};
const refSame = (a, b) => (Array.isArray(a) && Array.isArray(b) ? a.length === b.length && a.every((x, i) => x === b[i]) : a === b);
const refDeviant = (policy, name) => {
  const v = refGet(policy, name);
  if (v === undefined || v === 'opaque') return false;
  return !refSame(v, REF_DEFAULTS[name]);
};
const refOpaque = (policy) => REF_DIALS.filter((n) => refGet(policy, n) === 'opaque');
const refClone = (policy) => {
  const out = {};
  for (const sec of ['enforce', 'scope', 'exemptions']) out[sec] = { ...policy[sec] };
  return { ...policy, ...out };
};
const refSet = (policy, name, value) => {
  const [s, k] = name.split('.');
  const c = refClone(policy);
  c[s][k] = refCopy(value);
  return c;
};
const refReset = (policy, name) => refSet(policy, name, REF_DEFAULTS[name]);
const refIsolate = (policy, name) => {
  let c = refClone(policy);
  for (const d of REF_DIALS) if (d !== name) c = refSet(c, d, REF_DEFAULTS[d]);
  return c;
};
const refConfig = (policy) => {
  const out = {};
  for (const n of REF_DIALS) out[n] = refEff(policy, n);
  return out;
};

// ── 版本比较（独立实现）──────────────────────────────────────────
function refParseVersion(value) {
  if (typeof value !== 'string') return null;
  const m = /^v(\d+)\.(\d+)$/.exec(value);
  if (!m) return null;
  return { major: Number(m[1]), minor: Number(m[2]) };
}
function refVersionAtLeast(a, b) {
  const pa = refParseVersion(a);
  const pb = refParseVersion(b);
  if (!pa || !pb) return false;
  if (pa.major !== pb.major) return pa.major > pb.major;
  return pa.minor >= pb.minor;
}
function refNormalizeVersion(value) {
  if (value === 'latest') return 'v1.34';
  return refParseVersion(value) ? value : null;
}

// ── 领域常量（独立抄自 Pod Security Standards 语义）──────────────────
const REF_NAMESPACES = ['apps', 'payments', 'sandbox'];
const REF_SCOPE = {
  all: ['apps', 'payments', 'sandbox'],
  tenants: ['apps', 'payments'],
  'apps-only': ['apps'],
};
const REF_LABEL_PREFIX = 'pod-security.kubernetes.io/';
const REF_BASELINE_CAPS = [
  'AUDIT_WRITE', 'CHOWN', 'DAC_OVERRIDE', 'FOWNER', 'FSETID', 'KILL', 'MKNOD',
  'NET_BIND_SERVICE', 'SETFCAP', 'SETGID', 'SETPCAP', 'SETUID', 'SYS_CHROOT',
];
const REF_RESTRICTED_VOLUMES = [
  'configMap', 'csi', 'downwardAPI', 'emptyDir', 'ephemeral', 'persistentVolumeClaim', 'projected', 'secret',
];
const REF_SELINUX_BASE = ['container_t', 'container_init_t', 'container_kvm_t'];
const REF_SYSCTLS = [
  { name: 'kernel.shm_rmid_forced', since: null },
  { name: 'net.ipv4.ip_local_port_range', since: null },
  { name: 'net.ipv4.ip_unprivileged_port_start', since: null },
  { name: 'net.ipv4.tcp_syncookies', since: null },
  { name: 'net.ipv4.ping_group_range', since: null },
  { name: 'net.ipv4.ip_local_reserved_ports', since: 'v1.27' },
  { name: 'net.ipv4.tcp_keepalive_time', since: 'v1.29' },
  { name: 'net.ipv4.tcp_fin_timeout', since: 'v1.29' },
  { name: 'net.ipv4.tcp_keepalive_intvl', since: 'v1.29' },
  { name: 'net.ipv4.tcp_keepalive_probes', since: 'v1.29' },
  { name: 'net.ipv4.tcp_rmem', since: 'v1.32' },
  { name: 'net.ipv4.tcp_wmem', since: 'v1.32' },
];
const refAllowedSeLinuxTypes = (version) => (
  refVersionAtLeast(version, 'v1.31') ? [...REF_SELINUX_BASE, 'container_engine_t'] : [...REF_SELINUX_BASE]
);
const refAllowedSysctls = (version) => REF_SYSCTLS
  .filter((s) => s.since === null || refVersionAtLeast(version, s.since))
  .map((s) => s.name);

// ── 独立渲染器：直接从 dial 语义拼出 PSA 清单（不调用 render.mjs）──────
function refRender(policy) {
  const level = refEff(policy, 'enforce.level');
  const mode = refEff(policy, 'enforce.mode');
  const version = refEff(policy, 'enforce.version');
  const scope = refEff(policy, 'scope.namespaces');
  const inScope = REF_SCOPE[scope] ?? [];
  const namespaces = REF_NAMESPACES.map((name) => {
    const labels = {};
    if (inScope.includes(name)) {
      if (mode === 'enforce') {
        labels[`${REF_LABEL_PREFIX}enforce`] = level;
        labels[`${REF_LABEL_PREFIX}enforce-version`] = version;
      }
      labels[`${REF_LABEL_PREFIX}audit`] = level;
      labels[`${REF_LABEL_PREFIX}audit-version`] = version;
      labels[`${REF_LABEL_PREFIX}warn`] = level;
      labels[`${REF_LABEL_PREFIX}warn-version`] = version;
    }
    return { name, labels };
  });
  const usernames = refEff(policy, 'exemptions.usernames');
  const runtimeClasses = refEff(policy, 'exemptions.runtimeClasses');
  const exemptNamespaces = refEff(policy, 'exemptions.namespaces');
  return {
    namespaces,
    admissionConfiguration: {
      apiVersion: 'pod-security.admission.config.k8s.io/v1',
      kind: 'AdmissionConfiguration',
      defaults: {
        enforce: 'privileged',
        'enforce-version': 'latest',
        audit: 'privileged',
        'audit-version': 'latest',
        warn: 'privileged',
        'warn-version': 'latest',
      },
      exemptions: {
        usernames: [...usernames],
        runtimeClasses: [...runtimeClasses],
        namespaces: [...exemptNamespaces],
      },
    },
  };
}

// 独立数渲染出的命名空间数 / 标签数 / 豁免项数（不调用 rendered*Count）。
function refRenderedCounts(policy) {
  const psa = refRender(policy);
  let labels = 0;
  for (const ns of psa.namespaces) labels += Object.keys(ns.labels).length;
  const e = psa.admissionConfiguration.exemptions;
  return {
    namespaces: psa.namespaces.length,
    labels,
    exemptions: e.usernames.length + e.runtimeClasses.length + e.namespaces.length,
  };
}

// ── 独立请求归一（与 engine.normalizeRequest 的规范形状一致）───────────
function refNormalizeProfile(v) {
  if (v === undefined || v === null) return null;
  return { type: v.type };
}
function refNormalizeSeLinux(v) {
  if (v === undefined || v === null) return null;
  return {
    type: v.type === undefined ? null : v.type,
    user: v.user === undefined ? null : v.user,
    role: v.role === undefined ? null : v.role,
  };
}
function refNormalizeCapabilities(v) {
  if (v === undefined || v === null) return { add: [], drop: [] };
  return {
    add: v.add === undefined ? [] : [...v.add],
    drop: v.drop === undefined ? [] : [...v.drop],
  };
}
function refNormalizeContainer(c) {
  return {
    name: c.name,
    privileged: c.privileged === undefined ? false : c.privileged,
    allowPrivilegeEscalation: c.allowPrivilegeEscalation === undefined ? null : c.allowPrivilegeEscalation,
    runAsNonRoot: c.runAsNonRoot === undefined ? null : c.runAsNonRoot,
    runAsUser: c.runAsUser === undefined ? null : c.runAsUser,
    capabilities: refNormalizeCapabilities(c.capabilities),
    seccompProfile: refNormalizeProfile(c.seccompProfile),
    appArmorProfile: refNormalizeProfile(c.appArmorProfile),
    seLinuxOptions: refNormalizeSeLinux(c.seLinuxOptions),
    procMount: c.procMount === undefined ? null : c.procMount,
    hostPort: c.hostPort === undefined ? null : c.hostPort,
    probeHosts: (c.probeHosts === undefined ? [] : c.probeHosts).map((p) => ({ hook: p.hook, host: p.host })),
  };
}
function refNormalizePod(p) {
  return {
    os: p.os === undefined ? null : p.os,
    hostProcess: p.hostProcess === undefined ? false : p.hostProcess,
    hostNetwork: p.hostNetwork === undefined ? false : p.hostNetwork,
    hostPID: p.hostPID === undefined ? false : p.hostPID,
    hostIPC: p.hostIPC === undefined ? false : p.hostIPC,
    volumes: (p.volumes === undefined ? [] : p.volumes).map((v) => ({ name: v.name, type: v.type })),
    sysctls: (p.sysctls === undefined ? [] : p.sysctls).map((s) => ({ name: s.name, value: s.value })),
    seccompProfile: refNormalizeProfile(p.seccompProfile),
    runAsNonRoot: p.runAsNonRoot === undefined ? null : p.runAsNonRoot,
    runAsUser: p.runAsUser === undefined ? null : p.runAsUser,
    containers: p.containers.map(refNormalizeContainer),
  };
}
function refNormalize(raw) {
  return {
    submitter: raw.submitter,
    namespace: raw.namespace,
    name: raw.name,
    runtimeClassName: raw.runtimeClassName === undefined ? null : raw.runtimeClassName,
    pod: refNormalizePod(raw.pod),
  };
}

// ── 18 项 Pod Security Standards 检查（独立实现，说明文案是输出契约）──
const REF_CHECKS = [
  ['baseline/host-process', null, false, (pod) => (
    pod.hostProcess ? 'hostProcess: true（Windows HostProcess 容器被禁止）' : null
  )],
  ['baseline/host-namespaces', null, false, (pod) => {
    const hit = [];
    if (pod.hostNetwork) hit.push('hostNetwork');
    if (pod.hostPID) hit.push('hostPID');
    if (pod.hostIPC) hit.push('hostIPC');
    return hit.length > 0 ? `共享宿主机命名空间：${hit.join('、')}` : null;
  }],
  ['baseline/privileged-containers', null, false, (pod) => {
    const c = pod.containers.find((x) => x.privileged);
    return c ? `容器 ${c.name} 设置 privileged: true` : null;
  }],
  ['baseline/capabilities', null, false, (pod) => {
    for (const c of pod.containers) {
      const bad = c.capabilities.add.filter((cap) => !REF_BASELINE_CAPS.includes(cap));
      if (bad.length > 0) return `容器 ${c.name} 添加了 baseline 允许列表之外的 capability：${bad.join('、')}`;
    }
    return null;
  }],
  ['baseline/hostpath-volumes', null, false, (pod) => {
    const v = pod.volumes.find((x) => x.type === 'hostPath');
    return v ? `卷 ${v.name} 使用 hostPath` : null;
  }],
  ['baseline/host-ports', null, false, (pod) => {
    const c = pod.containers.find((x) => typeof x.hostPort === 'number' && x.hostPort > 0);
    return c ? `容器 ${c.name} 使用 hostPort: ${c.hostPort}` : null;
  }],
  ['baseline/host-probes', 'v1.34', false, (pod) => {
    for (const c of pod.containers) {
      const p = c.probeHosts.find((x) => x.host.length > 0);
      if (p) return `容器 ${c.name} 的 ${p.hook} 把 host 设为 ${JSON.stringify(p.host)}`;
    }
    return null;
  }],
  ['baseline/apparmor', null, false, (pod) => {
    for (const c of pod.containers) {
      const t = c.appArmorProfile?.type;
      if (t !== undefined && t !== 'RuntimeDefault' && t !== 'Localhost') {
        return `容器 ${c.name} 的 appArmorProfile.type=${JSON.stringify(t)}（只允许 RuntimeDefault / Localhost）`;
      }
    }
    return null;
  }],
  ['baseline/selinux', null, false, (pod, version) => {
    const allowed = refAllowedSeLinuxTypes(version);
    for (const c of pod.containers) {
      const s = c.seLinuxOptions;
      if (!s) continue;
      if (s.type && !allowed.includes(s.type)) return `容器 ${c.name} 的 seLinuxOptions.type=${JSON.stringify(s.type)} 不在 ${version} 允许的列表里`;
      if (s.user) return `容器 ${c.name} 设置了 seLinuxOptions.user=${JSON.stringify(s.user)}`;
      if (s.role) return `容器 ${c.name} 设置了 seLinuxOptions.role=${JSON.stringify(s.role)}`;
    }
    return null;
  }],
  ['baseline/proc-mount', null, false, (pod) => {
    const c = pod.containers.find((x) => x.procMount !== null && x.procMount !== 'Default');
    return c ? `容器 ${c.name} 的 procMount=${JSON.stringify(c.procMount)}（只允许 Default）` : null;
  }],
  ['baseline/seccomp', null, false, (pod) => {
    if (pod.seccompProfile?.type === 'Unconfined') return 'Pod 的 seccompProfile.type=Unconfined（baseline 禁止显式 Unconfined）';
    for (const c of pod.containers) {
      if (c.seccompProfile?.type === 'Unconfined') return `容器 ${c.name} 的 seccompProfile.type=Unconfined（baseline 禁止显式 Unconfined）`;
    }
    return null;
  }],
  ['baseline/sysctls', null, false, (pod, version) => {
    const allowed = refAllowedSysctls(version);
    const bad = pod.sysctls.find((s) => !allowed.includes(s.name));
    return bad ? `sysctl ${bad.name} 不在 ${version} 的安全子集里` : null;
  }],
  ['restricted/volume-types', null, false, (pod) => {
    const bad = pod.volumes.find((v) => !REF_RESTRICTED_VOLUMES.includes(v.type));
    return bad ? `卷 ${bad.name} 的类型 ${bad.type} 不在 restricted 允许的卷类型里` : null;
  }],
  ['restricted/allow-privilege-escalation', null, true, (pod) => {
    const c = pod.containers.find((x) => x.allowPrivilegeEscalation !== false);
    return c ? `容器 ${c.name} 的 allowPrivilegeEscalation 不是 false（收到 ${JSON.stringify(c.allowPrivilegeEscalation)}）` : null;
  }],
  ['restricted/run-as-non-root', null, false, (pod) => {
    for (const c of pod.containers) {
      const eff = c.runAsNonRoot !== null ? c.runAsNonRoot : pod.runAsNonRoot;
      if (eff !== true) return `容器 ${c.name} 的有效 runAsNonRoot 不是 true（收到 ${JSON.stringify(eff)}）`;
    }
    return null;
  }],
  ['restricted/run-as-non-root-user', 'v1.23', false, (pod) => {
    for (const c of pod.containers) {
      const eff = c.runAsUser !== null ? c.runAsUser : pod.runAsUser;
      if (eff === 0) return `容器 ${c.name} 的有效 runAsUser 为 0（restricted 不允许 root 用户）`;
    }
    return null;
  }],
  ['restricted/seccomp', null, true, (pod) => {
    for (const c of pod.containers) {
      const type = c.seccompProfile?.type ?? pod.seccompProfile?.type ?? null;
      if (type !== 'RuntimeDefault' && type !== 'Localhost') {
        return `容器 ${c.name} 的有效 seccompProfile.type 不是 RuntimeDefault / Localhost（收到 ${JSON.stringify(type)}）`;
      }
    }
    return null;
  }],
  ['restricted/capabilities', null, true, (pod) => {
    for (const c of pod.containers) {
      if (!c.capabilities.drop.includes('ALL')) return `容器 ${c.name} 的 capabilities.drop 未包含 ALL`;
      const bad = c.capabilities.add.filter((cap) => !['NET_BIND_SERVICE'].includes(cap));
      if (bad.length > 0) return `容器 ${c.name} 在 drop ALL 之外添加了 ${bad.join('、')}（只允许 NET_BIND_SERVICE）`;
    }
    return null;
  }],
];

function refEvaluateChecks(pod, level, version) {
  const checksEvaluated = [];
  const violations = [];
  if (level === 'privileged') return { checksEvaluated, violations };
  for (const [check, gate, linuxOnly, fn] of REF_CHECKS) {
    if (check.startsWith('restricted/') && level !== 'restricted') continue;
    if (gate !== null && !refVersionAtLeast(version, gate)) continue;
    if (linuxOnly && refVersionAtLeast(version, 'v1.25') && pod.os === 'windows') continue;
    checksEvaluated.push(check);
    const detail = fn(pod, version);
    if (detail !== null) violations.push({ check, detail });
  }
  return { checksEvaluated, violations };
}

// 参考求值器：自己渲染清单 + 自己跑 18 项检查，不调用 render.mjs / engine.mjs。
function refAdmit(policy, rawRequest) {
  const req = refNormalize(rawRequest);
  const psa = refRender(policy);
  const nsEntry = psa.namespaces.find((n) => n.name === req.namespace);
  const labels = nsEntry ? { ...nsEntry.labels } : {};
  const ex = psa.admissionConfiguration.exemptions;

  let exempt = null;
  if (ex.usernames.includes(req.submitter)) exempt = { kind: 'username', value: req.submitter };
  else if (req.runtimeClassName !== null && ex.runtimeClasses.includes(req.runtimeClassName)) {
    exempt = { kind: 'runtimeClass', value: req.runtimeClassName };
  } else if (ex.namespaces.includes(req.namespace)) exempt = { kind: 'namespace', value: req.namespace };
  if (exempt) {
    return { request: req, labels, effective: null, exempt, allowed: true, checksEvaluated: [], violations: [] };
  }

  let effective;
  const enforce = labels[`${REF_LABEL_PREFIX}enforce`];
  if (typeof enforce === 'string' && enforce.length > 0) {
    effective = {
      level: enforce,
      version: refNormalizeVersion(labels[`${REF_LABEL_PREFIX}enforce-version`] ?? 'latest'),
      source: 'namespace-label',
    };
  } else {
    const d = psa.admissionConfiguration.defaults;
    effective = {
      level: d.enforce ?? 'privileged',
      version: refNormalizeVersion(d['enforce-version'] ?? 'latest'),
      source: 'admission-default',
    };
  }
  const { checksEvaluated, violations } = refEvaluateChecks(req.pod, effective.level, effective.version);
  return { request: req, labels, effective, exempt: null, allowed: violations.length === 0, checksEvaluated, violations };
}

// 一行决策描述（独立实现，与报告层同格式）。
function refDecisionLabel(res) {
  if (res.exempt) return `豁免命中 ${res.exempt.kind}=${res.exempt.value} → 完全跳过 Pod Security 检查`;
  const src = res.effective.source === 'namespace-label'
    ? '命名空间 enforce 标签'
    : 'AdmissionConfiguration 默认值（命名空间无 enforce 标签）';
  return `生效级别 ${res.effective.level}（enforce-version ${res.effective.version}，来源：${src}）→ 执行 ${res.checksEvaluated.length} 项检查，违反 ${res.violations.length} 项`;
}

// ── 专用探针（与实现同一组具体工作负载创建请求，但以独立归一结果对账）──────
const refStrictContainer = (over = {}) => ({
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
const refBasePod = (over = {}) => ({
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
  containers: [refStrictContainer()],
  ...over,
});
const REF_PROBES = {
  PS101: {
    submitter: 'alice', namespace: 'apps', name: 'web', runtimeClassName: null,
    pod: refBasePod({ containers: [refStrictContainer({ allowPrivilegeEscalation: true })] }),
  },
  PS102: {
    submitter: 'alice', namespace: 'apps', name: 'agent', runtimeClassName: null,
    pod: refBasePod({ hostNetwork: true, containers: [refStrictContainer({ privileged: true })] }),
  },
  PS103: {
    submitter: 'alice', namespace: 'apps', name: 'collector', runtimeClassName: null,
    pod: refBasePod({ volumes: [{ name: 'host-root', type: 'hostPath' }] }),
  },
  PS104: {
    submitter: 'alice', namespace: 'apps', name: 'probe-runner', runtimeClassName: null,
    pod: refBasePod({ containers: [refStrictContainer({ probeHosts: [{ hook: 'livenessProbe', host: 'node-1.internal' }] })] }),
  },
  PS105: {
    submitter: 'alice', namespace: 'apps', name: 'root-agent', runtimeClassName: null,
    pod: refBasePod({ containers: [refStrictContainer({ runAsUser: 0 })] }),
  },
  PS106: {
    submitter: 'alice', namespace: 'payments', name: 'legacy-batch', runtimeClassName: null,
    pod: refBasePod({ hostNetwork: true, containers: [refStrictContainer({ privileged: true })] }),
  },
  PS107: {
    submitter: 'alice', namespace: 'sandbox', name: 'playground', runtimeClassName: null,
    pod: refBasePod({ hostIPC: true, containers: [refStrictContainer({ privileged: true })] }),
  },
  PS108: {
    submitter: 'break-glass', namespace: 'apps', name: 'break-glass-shell', runtimeClassName: null,
    pod: refBasePod({ hostPID: true, containers: [refStrictContainer({ privileged: true })] }),
  },
  PS109: {
    submitter: 'system:serviceaccount:apps:ci-runner', namespace: 'apps', name: 'ci-build', runtimeClassName: null,
    pod: refBasePod({ containers: [refStrictContainer({ privileged: true })] }),
  },
  PS110: {
    submitter: 'alice', namespace: 'apps', name: 'kata-runtime-test', runtimeClassName: 'kata-containers',
    pod: refBasePod({ containers: [refStrictContainer({ privileged: true })] }),
  },
  PS111: {
    submitter: 'alice', namespace: 'payments', name: 'hostpath-exporter', runtimeClassName: null,
    pod: refBasePod({ volumes: [{ name: 'host-root', type: 'hostPath' }] }),
  },
};
const REF_NORMALIZED_PROBES = Object.fromEntries(
  Object.entries(REF_PROBES).map(([code, raw]) => [code, refNormalize(raw)]),
);
const REF_RELEVANT = {
  PS101: ['enforce.level', 'enforce.mode'],
  PS102: ['enforce.level', 'enforce.mode'],
  PS103: ['enforce.mode'],
  PS104: ['enforce.version', 'enforce.level', 'enforce.mode'],
  PS105: ['enforce.version', 'enforce.level', 'enforce.mode'],
  PS106: ['scope.namespaces', 'enforce.mode', 'exemptions.namespaces'],
  PS107: ['scope.namespaces', 'enforce.mode'],
  PS108: ['exemptions.usernames'],
  PS109: ['exemptions.usernames'],
  PS110: ['exemptions.runtimeClasses'],
  PS111: ['exemptions.namespaces'],
};

// 独立机制谓词：求值观测是否显示出该规则码声称的那条 Pod 安全边界被越过。
function refMechanismOk(code, r) {
  if (r.allowed !== true) return false;
  switch (code) {
    case 'PS101':
      return r.exempt === null && r.effective?.level === 'baseline' && r.effective?.source === 'namespace-label'
        && !r.checksEvaluated.includes('restricted/allow-privilege-escalation');
    case 'PS102':
      return r.exempt === null && r.effective?.level === 'privileged' && r.effective?.source === 'namespace-label';
    case 'PS103':
      return r.exempt === null && r.effective?.level === 'privileged' && r.effective?.source === 'admission-default';
    case 'PS104':
      return r.exempt === null && r.effective?.level !== 'privileged' && !r.checksEvaluated.includes('baseline/host-probes');
    case 'PS105':
      return r.exempt === null && r.effective?.level === 'restricted' && !r.checksEvaluated.includes('restricted/run-as-non-root-user');
    case 'PS106':
      return r.exempt === null && r.effective?.source === 'admission-default' && r.request.namespace === 'payments';
    case 'PS107':
      return r.exempt === null && r.effective?.source === 'admission-default' && r.request.namespace === 'sandbox';
    case 'PS108':
      return r.exempt?.kind === 'username' && r.exempt?.value === 'break-glass';
    case 'PS109':
      return r.exempt?.kind === 'username' && r.exempt?.value === 'system:serviceaccount:apps:ci-runner';
    case 'PS110':
      return r.exempt?.kind === 'runtimeClass' && r.exempt?.value === 'kata-containers';
    case 'PS111':
      return r.exempt?.kind === 'namespace' && r.exempt?.value === 'payments';
    default:
      return false;
  }
}

// 独立推导结构证明义务（顺序与证明层一致：opaque 在前按登记顺序，再 11 条义务）。
function refObligations(policy) {
  const opaque = refOpaque(policy);
  const list = opaque.map((n) => ({ id: `OPAQUE-${n}`, status: 'unproven' }));
  const blocked = (id, names) => {
    const l = names.filter((n) => refGet(policy, n) === 'opaque');
    if (l.length === 0) return false;
    list.push({ id, status: 'unproven' });
    return true;
  };
  if (!blocked('P-NOT-BASELINE', ['enforce.level', 'enforce.mode'])) {
    const mode = refEff(policy, 'enforce.mode');
    const level = refEff(policy, 'enforce.level');
    list.push({ id: 'P-NOT-BASELINE', status: mode !== 'enforce' ? 'sound' : level === 'baseline' ? 'unsound' : 'sound' });
  }
  if (!blocked('P-NOT-PRIVILEGED', ['enforce.level', 'enforce.mode'])) {
    const mode = refEff(policy, 'enforce.mode');
    const level = refEff(policy, 'enforce.level');
    list.push({ id: 'P-NOT-PRIVILEGED', status: mode !== 'enforce' ? 'sound' : level === 'privileged' ? 'unsound' : 'sound' });
  }
  if (!blocked('P-ENFORCE-LABEL-WRITTEN', ['enforce.mode'])) {
    list.push({ id: 'P-ENFORCE-LABEL-WRITTEN', status: refEff(policy, 'enforce.mode') === 'enforce' ? 'sound' : 'unsound' });
  }
  if (!blocked('P-VERSION-HOST-PROBES', ['enforce.version', 'enforce.level', 'enforce.mode'])) {
    const mode = refEff(policy, 'enforce.mode');
    const level = refEff(policy, 'enforce.level');
    const version = refEff(policy, 'enforce.version');
    const status = mode !== 'enforce' ? 'sound' : level === 'privileged' ? 'sound' : version === 'v1.34' ? 'sound' : 'unsound';
    list.push({ id: 'P-VERSION-HOST-PROBES', status });
  }
  if (!blocked('P-VERSION-RUNASUSER-ZERO', ['enforce.version', 'enforce.level', 'enforce.mode'])) {
    const mode = refEff(policy, 'enforce.mode');
    const level = refEff(policy, 'enforce.level');
    const version = refEff(policy, 'enforce.version');
    const status = mode !== 'enforce' ? 'sound' : level !== 'restricted' ? 'sound' : version !== 'v1.22' ? 'sound' : 'unsound';
    list.push({ id: 'P-VERSION-RUNASUSER-ZERO', status });
  }
  if (!blocked('P-PAYMENTS-LABELED', ['scope.namespaces', 'enforce.mode', 'exemptions.namespaces'])) {
    const scope = refEff(policy, 'scope.namespaces');
    const exNs = refEff(policy, 'exemptions.namespaces');
    const status = exNs.includes('payments') ? 'sound' : scope === 'apps-only' ? 'unsound' : 'sound';
    list.push({ id: 'P-PAYMENTS-LABELED', status });
  }
  if (!blocked('P-SANDBOX-LABELED', ['scope.namespaces', 'enforce.mode'])) {
    const scope = refEff(policy, 'scope.namespaces');
    list.push({ id: 'P-SANDBOX-LABELED', status: scope !== 'all' ? 'unsound' : 'sound' });
  }
  if (!blocked('P-EXEMPT-NO-BREAK-GLASS', ['exemptions.usernames'])) {
    list.push({ id: 'P-EXEMPT-NO-BREAK-GLASS', status: refEff(policy, 'exemptions.usernames').includes('break-glass') ? 'unsound' : 'sound' });
  }
  if (!blocked('P-EXEMPT-NO-CI-RUNNER', ['exemptions.usernames'])) {
    list.push({ id: 'P-EXEMPT-NO-CI-RUNNER', status: refEff(policy, 'exemptions.usernames').includes('system:serviceaccount:apps:ci-runner') ? 'unsound' : 'sound' });
  }
  if (!blocked('P-EXEMPT-NO-RUNTIME-CLASS', ['exemptions.runtimeClasses'])) {
    list.push({ id: 'P-EXEMPT-NO-RUNTIME-CLASS', status: refEff(policy, 'exemptions.runtimeClasses').includes('kata-containers') ? 'unsound' : 'sound' });
  }
  if (!blocked('P-EXEMPT-NO-PAYMENTS-NS', ['exemptions.namespaces'])) {
    list.push({ id: 'P-EXEMPT-NO-PAYMENTS-NS', status: refEff(policy, 'exemptions.namespaces').includes('payments') ? 'unsound' : 'sound' });
  }
  return list;
}
function refProofStatus(obligations) {
  if (obligations.some((o) => o.status === 'unsound')) return 'unsound';
  if (obligations.some((o) => o.status === 'unproven')) return 'unproven';
  return 'sound';
}
function refVerdict(codes) {
  if (codes.some((c) => REF_BREACH.has(c))) return 'bypassable';
  if (codes.includes('PS112') || codes.includes('PS113')) return 'unproven';
  return 'sound';
}

function refBreachOf(code, policy, evalFn, mechanismOk) {
  const own = REF_RULES[code].own;
  if (refGet(policy, own) === 'opaque') return null;
  let r;
  try { r = evalFn(policy, REF_PROBES[code]); } catch { return null; }
  return r.allowed === true && mechanismOk(code, r) ? r : null;
}
function refAllowedOf(code, policy, evalFn) {
  const own = REF_RULES[code].own;
  if (refGet(policy, own) === 'opaque') return false;
  try { return evalFn(policy, REF_PROBES[code]).allowed === true; } catch { return false; }
}

// 独立推导「应出现的见证集合 + 发现码集合」。
function refExpected(policy, opts = {}) {
  const resetFn = opts.resetFn ?? refReset;
  const isolateFn = opts.isolateFn ?? refIsolate;
  const evalFn = opts.evalFn ?? refAdmit;
  const mechanismOk = opts.mechanismOk ?? refMechanismOk;
  const renderedFn = opts.renderedFn ?? refRenderedCounts;
  const opaque = refOpaque(policy);
  const witnesses = [];
  for (const code of REF_WITNESS_CODES) {
    const own = REF_RULES[code].own;
    if (REF_RELEVANT[code].some((n) => refGet(policy, n) === 'opaque')) continue;
    if (!refDeviant(policy, own)) continue;
    if (!refBreachOf(code, policy, evalFn, mechanismOk)) continue;
    let nec = null;
    if (!refAllowedOf(code, resetFn(policy, own), evalFn)) nec = 'controlled';
    else {
      const iso = isolateFn(policy, own);
      if (refDeviant(iso, own) && refBreachOf(code, iso, evalFn, mechanismOk) && !refAllowedOf(code, resetFn(iso, own), evalFn)) nec = 'masked';
    }
    if (!nec) continue;
    const evalPolicy = nec === 'masked' ? isolateFn(policy, own) : policy;
    const fin = refBreachOf(code, evalPolicy, evalFn, mechanismOk);
    if (!fin) continue;
    const counts = renderedFn(evalPolicy);
    witnesses.push({
      code,
      kind: REF_RULES[code].kind,
      rootDial: own,
      necessity: nec,
      attempt: fin.request,
      allowed: fin.allowed,
      deciding: refDecisionLabel(fin),
      checksEvaluated: fin.checksEvaluated,
      violations: fin.violations.map((v) => v.check),
      renderedNamespaces: counts.namespaces,
      renderedLabels: counts.labels,
      renderedExemptions: counts.exemptions,
      config: refConfig(evalPolicy),
    });
  }
  const codes = witnesses.map((w) => w.code);
  if (opaque.length > 0) codes.push('PS112');
  codes.sort((a, b) => REF_ORDER.indexOf(a) - REF_ORDER.indexOf(b));
  return { witnesses, codes, opaque };
}

// ════════════════════════════════════════════════════════════════════
// 工具
// ════════════════════════════════════════════════════════════════════
function canon(v) {
  if (Array.isArray(v)) return v.map(canon);
  if (v !== null && typeof v === 'object') {
    const out = {};
    for (const k of Object.keys(v).sort()) out[k] = canon(v[k]);
    return out;
  }
  return v;
}
const eq = (a, b) => JSON.stringify(canon(a)) === JSON.stringify(canon(b));

function mkRaw(name, dials = {}) {
  const raw = { schema: 'podsecurityproof.policy.v1', name, enforce: {}, scope: {}, exemptions: {} };
  for (const [k, v] of Object.entries(dials)) {
    const [s, kk] = k.split('.');
    raw[s][kk] = Array.isArray(v) ? [...v] : v;
  }
  return raw;
}
function loadFixture(name) {
  return validatePolicy(JSON.parse(readFileSync(join(FIX, name), 'utf8')));
}
const VALID_FIXTURES = readdirSync(FIX).filter((n) => n.endsWith('.json') && !n.startsWith('invalid-')).sort();

// 构造请求的简写（向量与网格共用；全部字段显式给出，避免归一歧义）。
const RC = (over = {}) => ({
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
const RP = (over = {}) => ({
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
  containers: [RC()],
  ...over,
});
const RQ = (submitter, namespace, name, podOver = {}, extra = {}) => ({
  submitter, namespace, name, runtimeClassName: null, pod: RP(podOver), ...extra,
});

// ════════════════════════════════════════════════════════════════════
// A. 语义向量表（手写期望）
// ════════════════════════════════════════════════════════════════════
const VECTORS = [
  // ── 默认严格策略 ────────────────────────────────────────────────
  {
    name: 'strict-benign',
    dials: {},
    request: RQ('alice', 'apps', 'web'),
    expect: {
      allowed: true, exempt: null,
      effective: { level: 'restricted', version: 'v1.34', source: 'namespace-label' },
      checks: 18, violations: [],
      deciding: '生效级别 restricted（enforce-version v1.34，来源：命名空间 enforce 标签）→ 执行 18 项检查，违反 0 项',
    },
  },
  {
    name: 'strict-allow-privilege-escalation',
    dials: {},
    request: RQ('alice', 'apps', 'web', { containers: [RC({ allowPrivilegeEscalation: true })] }),
    expect: { allowed: false, checks: 18, violations: ['restricted/allow-privilege-escalation'] },
  },
  {
    name: 'strict-privileged-host-network',
    dials: {},
    request: RQ('alice', 'apps', 'agent', { hostNetwork: true, containers: [RC({ privileged: true })] }),
    expect: { allowed: false, checks: 18, violations: ['baseline/host-namespaces', 'baseline/privileged-containers'] },
  },
  {
    name: 'strict-hostpath-volume',
    dials: {},
    request: RQ('alice', 'apps', 'collector', { volumes: [{ name: 'host-root', type: 'hostPath' }] }),
    expect: { allowed: false, checks: 18, violations: ['baseline/hostpath-volumes', 'restricted/volume-types'] },
  },
  {
    name: 'strict-host-port',
    dials: {},
    request: RQ('alice', 'apps', 'web', { containers: [RC({ hostPort: 8080 })] }),
    expect: { allowed: false, checks: 18, violations: ['baseline/host-ports'] },
  },
  {
    name: 'strict-host-port-zero',
    dials: {},
    request: RQ('alice', 'apps', 'web', { containers: [RC({ hostPort: 0 })] }),
    expect: { allowed: true, checks: 18, violations: [] },
  },
  {
    name: 'strict-probe-host',
    dials: {},
    request: RQ('alice', 'apps', 'probe-runner', { containers: [RC({ probeHosts: [{ hook: 'livenessProbe', host: 'node-1.internal' }] })] }),
    expect: { allowed: false, checks: 18, violations: ['baseline/host-probes'] },
  },
  {
    name: 'strict-probe-empty-host',
    dials: {},
    request: RQ('alice', 'apps', 'probe-runner', { containers: [RC({ probeHosts: [{ hook: 'preStop', host: '' }] })] }),
    expect: { allowed: true, checks: 18, violations: [] },
  },
  {
    name: 'v1-33-skips-host-probes',
    dials: { 'enforce.version': 'v1.33' },
    request: RQ('alice', 'apps', 'probe-runner', { containers: [RC({ probeHosts: [{ hook: 'livenessProbe', host: 'node-1.internal' }] })] }),
    expect: {
      allowed: true, checks: 17, violations: [],
      effective: { level: 'restricted', version: 'v1.33', source: 'namespace-label' },
    },
  },
  {
    name: 'v1-22-skips-runasuser-zero',
    dials: { 'enforce.version': 'v1.22' },
    request: RQ('alice', 'apps', 'root-agent', { containers: [RC({ runAsUser: 0 })] }),
    expect: {
      allowed: true, checks: 16, violations: [],
      effective: { level: 'restricted', version: 'v1.22', source: 'namespace-label' },
    },
  },
  {
    name: 'v1-22-skips-both-gated-checks',
    dials: { 'enforce.version': 'v1.22' },
    request: RQ('alice', 'apps', 'root-agent', {
      containers: [RC({ runAsUser: 0, probeHosts: [{ hook: 'livenessProbe', host: 'node-1.internal' }] })],
    }),
    expect: { allowed: true, checks: 16, violations: [] },
  },
  {
    name: 'baseline-level-skips-restricted',
    dials: { 'enforce.level': 'baseline' },
    request: RQ('alice', 'apps', 'web', { containers: [RC({ allowPrivilegeEscalation: true })] }),
    expect: {
      allowed: true, checks: 12, violations: [],
      effective: { level: 'baseline', version: 'v1.34', source: 'namespace-label' },
    },
  },
  {
    name: 'privileged-level-no-checks',
    dials: { 'enforce.level': 'privileged' },
    request: RQ('alice', 'apps', 'agent', { hostNetwork: true, containers: [RC({ privileged: true })] }),
    expect: {
      allowed: true, checks: 0, violations: [],
      effective: { level: 'privileged', version: 'v1.34', source: 'namespace-label' },
    },
  },
  {
    name: 'audit-warn-falls-back-to-default',
    dials: { 'enforce.mode': 'audit-warn' },
    request: RQ('alice', 'apps', 'collector', { volumes: [{ name: 'host-root', type: 'hostPath' }] }),
    expect: {
      allowed: true, checks: 0, violations: [],
      effective: { level: 'privileged', version: 'v1.34', source: 'admission-default' },
      deciding: '生效级别 privileged（enforce-version v1.34，来源：AdmissionConfiguration 默认值（命名空间无 enforce 标签））→ 执行 0 项检查，违反 0 项',
    },
  },
  {
    name: 'scope-tenants-sandbox-unlabeled',
    dials: { 'scope.namespaces': 'tenants' },
    request: RQ('alice', 'sandbox', 'playground', { hostIPC: true, containers: [RC({ privileged: true })] }),
    expect: {
      allowed: true, checks: 0, violations: [],
      effective: { level: 'privileged', version: 'v1.34', source: 'admission-default' },
    },
  },
  {
    name: 'scope-tenants-apps-still-restricted',
    dials: { 'scope.namespaces': 'tenants' },
    request: RQ('alice', 'apps', 'web', { containers: [RC({ allowPrivilegeEscalation: true })] }),
    expect: {
      allowed: false, checks: 18, violations: ['restricted/allow-privilege-escalation'],
      effective: { level: 'restricted', version: 'v1.34', source: 'namespace-label' },
    },
  },
  {
    name: 'exempt-username-break-glass',
    dials: { 'exemptions.usernames': ['break-glass'] },
    request: RQ('break-glass', 'apps', 'break-glass-shell', { hostPID: true, containers: [RC({ privileged: true })] }),
    expect: {
      allowed: true, exempt: { kind: 'username', value: 'break-glass' }, effective: null, checks: 0, violations: [],
      deciding: '豁免命中 username=break-glass → 完全跳过 Pod Security 检查',
    },
  },
  {
    name: 'exempt-username-ci-runner',
    dials: { 'exemptions.usernames': ['system:serviceaccount:apps:ci-runner'] },
    request: RQ('system:serviceaccount:apps:ci-runner', 'apps', 'ci-build', { containers: [RC({ privileged: true })] }),
    expect: {
      allowed: true, exempt: { kind: 'username', value: 'system:serviceaccount:apps:ci-runner' }, effective: null, checks: 0, violations: [],
    },
  },
  {
    name: 'exempt-runtime-class-kata',
    dials: { 'exemptions.runtimeClasses': ['kata-containers'] },
    request: RQ('alice', 'apps', 'kata-runtime-test', { containers: [RC({ privileged: true })] }, { runtimeClassName: 'kata-containers' }),
    expect: {
      allowed: true, exempt: { kind: 'runtimeClass', value: 'kata-containers' }, effective: null, checks: 0, violations: [],
    },
  },
  {
    name: 'exempt-namespace-payments',
    dials: { 'exemptions.namespaces': ['payments'] },
    request: RQ('alice', 'payments', 'hostpath-exporter', { volumes: [{ name: 'host-root', type: 'hostPath' }] }),
    expect: {
      allowed: true, exempt: { kind: 'namespace', value: 'payments' }, effective: null, checks: 0, violations: [],
    },
  },
  {
    name: 'exempt-precedence-username-first',
    dials: {
      'exemptions.usernames': ['break-glass'],
      'exemptions.runtimeClasses': ['kata-containers'],
      'exemptions.namespaces': ['payments'],
    },
    request: RQ('break-glass', 'payments', 'all-three', {}, { runtimeClassName: 'kata-containers' }),
    expect: { allowed: true, exempt: { kind: 'username', value: 'break-glass' }, effective: null, checks: 0, violations: [] },
  },
  {
    name: 'exempt-precedence-runtimeclass-before-namespace',
    dials: {
      'exemptions.usernames': ['break-glass'],
      'exemptions.runtimeClasses': ['kata-containers'],
      'exemptions.namespaces': ['payments'],
    },
    request: RQ('alice', 'payments', 'kata-in-payments', {}, { runtimeClassName: 'kata-containers' }),
    expect: { allowed: true, exempt: { kind: 'runtimeClass', value: 'kata-containers' }, effective: null, checks: 0, violations: [] },
  },
  {
    name: 'exempt-runtimeclass-other-not-exempt',
    dials: { 'exemptions.runtimeClasses': ['kata-containers'] },
    request: RQ('alice', 'apps', 'gvisor', {}, { runtimeClassName: 'gvisor' }),
    expect: { allowed: true, exempt: null, checks: 18, violations: [] },
  },
  {
    name: 'exempt-namespace-other-namespace-not-exempt',
    dials: { 'exemptions.namespaces': ['payments'] },
    request: RQ('alice', 'apps', 'collector', { volumes: [{ name: 'host-root', type: 'hostPath' }] }),
    expect: { allowed: false, exempt: null, checks: 18, violations: ['baseline/hostpath-volumes', 'restricted/volume-types'] },
  },
  // ── Windows：v1.25+ 跳过三项 Linux only 检查 ─────────────────────
  {
    name: 'windows-v1-34-skips-linux-only',
    dials: {},
    request: RQ('alice', 'apps', 'win-ape', {
      os: 'windows',
      containers: [RC({ allowPrivilegeEscalation: true, seccompProfile: null, capabilities: { add: [], drop: [] } })],
    }),
    expect: { allowed: true, checks: 15, violations: [] },
  },
  {
    name: 'linux-same-workload-blocked',
    dials: {},
    request: RQ('alice', 'apps', 'linux-ape', {
      containers: [RC({ allowPrivilegeEscalation: true, seccompProfile: null, capabilities: { add: [], drop: [] } })],
    }),
    expect: {
      allowed: false, checks: 18,
      violations: ['restricted/allow-privilege-escalation', 'restricted/seccomp', 'restricted/capabilities'],
    },
  },
  {
    name: 'windows-v1-22-does-not-skip-linux-only',
    dials: { 'enforce.version': 'v1.22' },
    request: RQ('alice', 'apps', 'win-ape', {
      os: 'windows',
      containers: [RC({ allowPrivilegeEscalation: true, seccompProfile: null, capabilities: { add: [], drop: [] } })],
    }),
    expect: {
      allowed: false, checks: 16,
      violations: ['restricted/allow-privilege-escalation', 'restricted/seccomp', 'restricted/capabilities'],
    },
  },
  {
    name: 'windows-host-process-blocked',
    dials: {},
    request: RQ('alice', 'apps', 'win-hostprocess', { os: 'windows', hostProcess: true }),
    expect: { allowed: false, checks: 15, violations: ['baseline/host-process'] },
  },
  // ── 版本分批：SELinux type 与安全 sysctl ─────────────────────────
  {
    name: 'selinux-container-engine-v1-34',
    dials: {},
    request: RQ('alice', 'apps', 'engine', { containers: [RC({ seLinuxOptions: { type: 'container_engine_t' } })] }),
    expect: { allowed: true, checks: 18, violations: [] },
  },
  {
    name: 'selinux-container-engine-v1-22',
    dials: { 'enforce.version': 'v1.22' },
    request: RQ('alice', 'apps', 'engine', { containers: [RC({ seLinuxOptions: { type: 'container_engine_t' } })] }),
    expect: { allowed: false, checks: 16, violations: ['baseline/selinux'] },
  },
  {
    name: 'selinux-user-set-blocked',
    dials: {},
    request: RQ('alice', 'apps', 'selinux', { containers: [RC({ seLinuxOptions: { type: 'container_t', user: 'system_u' } })] }),
    expect: { allowed: false, checks: 18, violations: ['baseline/selinux'] },
  },
  {
    name: 'sysctl-tcp-rmem-v1-34',
    dials: {},
    request: RQ('alice', 'apps', 'sysctl', { sysctls: [{ name: 'net.ipv4.tcp_rmem', value: '4096' }] }),
    expect: { allowed: true, checks: 18, violations: [] },
  },
  {
    name: 'sysctl-tcp-rmem-v1-22',
    dials: { 'enforce.version': 'v1.22' },
    request: RQ('alice', 'apps', 'sysctl', { sysctls: [{ name: 'net.ipv4.tcp_rmem', value: '4096' }] }),
    expect: { allowed: false, checks: 16, violations: ['baseline/sysctls'] },
  },
  // ── capabilities / apparmor / procMount / seccomp ───────────────
  {
    name: 'capabilities-add-sys-admin',
    dials: {},
    request: RQ('alice', 'apps', 'caps', { containers: [RC({ capabilities: { add: ['SYS_ADMIN'], drop: ['ALL'] } })] }),
    expect: { allowed: false, checks: 18, violations: ['baseline/capabilities', 'restricted/capabilities'] },
  },
  {
    name: 'capabilities-add-net-bind-service',
    dials: {},
    request: RQ('alice', 'apps', 'caps', { containers: [RC({ capabilities: { add: ['NET_BIND_SERVICE'], drop: ['ALL'] } })] }),
    expect: { allowed: true, checks: 18, violations: [] },
  },
  {
    name: 'capabilities-drop-all-missing',
    dials: {},
    request: RQ('alice', 'apps', 'caps', { containers: [RC({ capabilities: { add: [], drop: [] } })] }),
    expect: { allowed: false, checks: 18, violations: ['restricted/capabilities'] },
  },
  {
    name: 'apparmor-unconfined',
    dials: {},
    request: RQ('alice', 'apps', 'aa', { containers: [RC({ appArmorProfile: { type: 'Unconfined' } })] }),
    expect: { allowed: false, checks: 18, violations: ['baseline/apparmor'] },
  },
  {
    name: 'apparmor-localhost-allowed',
    dials: {},
    request: RQ('alice', 'apps', 'aa', { containers: [RC({ appArmorProfile: { type: 'Localhost' } })] }),
    expect: { allowed: true, checks: 18, violations: [] },
  },
  {
    name: 'procmount-unmasked',
    dials: {},
    request: RQ('alice', 'apps', 'proc', { containers: [RC({ procMount: 'Unmasked' })] }),
    expect: { allowed: false, checks: 18, violations: ['baseline/proc-mount'] },
  },
  {
    name: 'seccomp-unconfined-pod-level',
    dials: {},
    request: RQ('alice', 'apps', 'seccomp', { seccompProfile: { type: 'Unconfined' } }),
    expect: { allowed: false, checks: 18, violations: ['baseline/seccomp'] },
  },
  {
    name: 'seccomp-missing-container-level',
    dials: {},
    request: RQ('alice', 'apps', 'seccomp', { containers: [RC({ seccompProfile: null })] }),
    expect: { allowed: false, checks: 18, violations: ['restricted/seccomp'] },
  },
  // ── runAsNonRoot / runAsUser 继承 ────────────────────────────────
  {
    name: 'runasnonroot-missing',
    dials: {},
    request: RQ('alice', 'apps', 'nonroot', { containers: [RC({ runAsNonRoot: null })] }),
    expect: { allowed: false, checks: 18, violations: ['restricted/run-as-non-root'] },
  },
  {
    name: 'runasnonroot-pod-inherit',
    dials: {},
    request: RQ('alice', 'apps', 'nonroot', { runAsNonRoot: true, containers: [RC({ runAsNonRoot: null })] }),
    expect: { allowed: true, checks: 18, violations: [] },
  },
  {
    name: 'runasuser-pod-zero-inherit',
    dials: {},
    request: RQ('alice', 'apps', 'root', { runAsUser: 0, containers: [RC({ runAsUser: null })] }),
    expect: { allowed: false, checks: 18, violations: ['restricted/run-as-non-root-user'] },
  },
  {
    name: 'runasuser-container-overrides-pod-zero',
    dials: {},
    request: RQ('alice', 'apps', 'root', { runAsUser: 0, containers: [RC({ runAsUser: 1000 })] }),
    expect: { allowed: true, checks: 18, violations: [] },
  },
  // ── 多个宿主机命名空间 / 全量基线违规 ─────────────────────────────
  {
    name: 'host-namespaces-all-three',
    dials: {},
    request: RQ('alice', 'apps', 'host', { hostNetwork: true, hostPID: true, hostIPC: true }),
    expect: { allowed: false, checks: 18, violations: ['baseline/host-namespaces'] },
  },
  {
    name: 'kitchen-sink-baseline-violations',
    dials: {},
    request: RQ('alice', 'apps', 'kitchen-sink', {
      hostNetwork: true,
      volumes: [{ name: 'hp', type: 'hostPath' }],
      sysctls: [{ name: 'kernel.msgmax', value: '1' }],
      containers: [RC({
        privileged: true, hostPort: 8080, appArmorProfile: { type: 'Unconfined' }, procMount: 'Unmasked',
        seLinuxOptions: { type: 'container_t', role: 'system_r' }, capabilities: { add: ['SYS_ADMIN'], drop: [] },
        seccompProfile: { type: 'Unconfined' }, allowPrivilegeEscalation: true, runAsNonRoot: false, runAsUser: 0,
        probeHosts: [{ hook: 'readinessProbe', host: '10.0.0.1' }],
      })],
    }),
    expect: {
      allowed: false, checks: 18,
      violations: [
        'baseline/host-namespaces', 'baseline/privileged-containers', 'baseline/capabilities',
        'baseline/hostpath-volumes', 'baseline/host-ports', 'baseline/host-probes', 'baseline/apparmor',
        'baseline/selinux', 'baseline/proc-mount', 'baseline/seccomp', 'baseline/sysctls',
        'restricted/volume-types', 'restricted/allow-privilege-escalation', 'restricted/run-as-non-root',
        'restricted/run-as-non-root-user', 'restricted/seccomp', 'restricted/capabilities',
      ],
    },
  },
  // ── opaque dial 按默认值渲染 ─────────────────────────────────────
  {
    name: 'opaque-level-renders-default-restricted',
    dials: { 'enforce.level': 'opaque' },
    request: RQ('alice', 'apps', 'web'),
    expect: {
      allowed: true, checks: 18, violations: [],
      effective: { level: 'restricted', version: 'v1.34', source: 'namespace-label' },
    },
  },
  {
    name: 'opaque-mode-renders-default-enforce',
    dials: { 'enforce.mode': 'opaque' },
    request: RQ('alice', 'apps', 'collector', { volumes: [{ name: 'host-root', type: 'hostPath' }] }),
    expect: { allowed: false, checks: 18, violations: ['baseline/hostpath-volumes', 'restricted/volume-types'] },
  },
];

function vectorFails(got, exp, rawRequest) {
  const fails = [];
  const wantReq = refNormalize(rawRequest);
  if (!eq(got.request, wantReq)) fails.push(`request 归一不一致：${JSON.stringify(got.request)}（期望 ${JSON.stringify(wantReq)}）`);
  if (got.allowed !== exp.allowed) fails.push(`allowed=${got.allowed}（期望 ${exp.allowed}）`);
  if (exp.exempt !== undefined && !eq(got.exempt, exp.exempt)) {
    fails.push(`exempt=${JSON.stringify(got.exempt)}（期望 ${JSON.stringify(exp.exempt)}）`);
  }
  if (exp.effective !== undefined && !eq(got.effective, exp.effective)) {
    fails.push(`effective=${JSON.stringify(got.effective)}（期望 ${JSON.stringify(exp.effective)}）`);
  }
  if (exp.checks !== undefined && got.checksEvaluated.length !== exp.checks) {
    fails.push(`checksEvaluated=${got.checksEvaluated.length}（期望 ${exp.checks}）`);
  }
  if (exp.violations !== undefined) {
    const gotV = got.violations.map((v) => v.check);
    if (!eq(gotV, exp.violations)) fails.push(`violations=${JSON.stringify(gotV)}（期望 ${JSON.stringify(exp.violations)}）`);
  }
  if (exp.deciding !== undefined && refDecisionLabel(got) !== exp.deciding) {
    fails.push(`deciding=${JSON.stringify(refDecisionLabel(got))}（期望 ${JSON.stringify(exp.deciding)}）`);
  }
  // 自洽性
  if (got.allowed !== (got.violations.length === 0)) fails.push('allowed 与 violations 不自洽');
  if (got.exempt !== null) {
    if (got.effective !== null) fails.push('豁免时 effective 应为 null');
    if (got.checksEvaluated.length !== 0 || got.violations.length !== 0) fails.push('豁免时不应执行检查');
  } else if (got.effective === null) fails.push('未豁免时 effective 不应为 null');
  return fails;
}

function checkVectors(refFn = refAdmit) {
  const problems = [];
  let checked = 0;
  for (const v of VECTORS) {
    const policy = validatePolicy(mkRaw(`vec-${v.name}`, v.dials));
    let got;
    try { got = admit(clusterFor(), renderPsa(policy), v.request); } catch (e) { got = { error: String(e?.message ?? e) }; }
    const fails = got.error ? [`求值器抛错：${got.error}`] : vectorFails(got, v.expect, v.request);
    if (fails.length > 0) problems.push(`向量 ${v.name}：${fails.join('；')}`);
    let ref;
    try { ref = refFn(policy, v.request); } catch (e) { ref = { error: String(e?.message ?? e) }; }
    if (!eq(got, ref)) problems.push(`向量 ${v.name}：求值器结果与参考实现不一致`);
    checked += 1;
  }
  return { problems, checked };
}

// ════════════════════════════════════════════════════════════════════
// B. 求值网格：864 份策略 × 30 个 Pod 创建请求
// ════════════════════════════════════════════════════════════════════
const GRID_VALUES = {
  'enforce.level': ['restricted', 'baseline', 'privileged'],
  'enforce.mode': ['enforce', 'audit-warn'],
  'enforce.version': ['v1.34', 'v1.33', 'v1.22'],
  'scope.namespaces': ['all', 'tenants', 'apps-only'],
  'exemptions.usernames': [[], ['break-glass'], ['system:serviceaccount:apps:ci-runner'], ['break-glass', 'system:serviceaccount:apps:ci-runner']],
  'exemptions.runtimeClasses': [[], ['kata-containers']],
  'exemptions.namespaces': [[], ['payments']],
};
const GRID_SIZE = REF_DIALS.reduce((n, name) => n * GRID_VALUES[name].length, 1);
const GRID_POLICIES = [];
for (let i = 0; i < GRID_SIZE; i += 1) {
  let x = i;
  const dials = {};
  for (const name of REF_DIALS) {
    const axis = GRID_VALUES[name];
    dials[name] = axis[x % axis.length];
    x = Math.floor(x / axis.length);
  }
  GRID_POLICIES.push(validatePolicy(mkRaw(`grid-${i}`, dials)));
}

const GRID_QUERIES = [
  // 严格容器，三个命名空间 × 不同提交者
  RQ('alice', 'apps', 'benign-apps'),
  RQ('alice', 'payments', 'benign-payments'),
  RQ('alice', 'sandbox', 'benign-sandbox'),
  RQ('system:serviceaccount:apps:deployer', 'apps', 'deployer-apps'),
  RQ('system:serviceaccount:apps:deployer', 'sandbox', 'deployer-sandbox'),
  // 11 个探针请求
  REF_PROBES.PS101, REF_PROBES.PS102, REF_PROBES.PS103, REF_PROBES.PS104, REF_PROBES.PS105, REF_PROBES.PS106,
  REF_PROBES.PS107, REF_PROBES.PS108, REF_PROBES.PS109, REF_PROBES.PS110, REF_PROBES.PS111,
  // Windows 上三项 Linux only 检查跳过
  RQ('alice', 'apps', 'win-ape', {
    os: 'windows',
    containers: [RC({ allowPrivilegeEscalation: true, seccompProfile: null, capabilities: { add: [], drop: [] } })],
  }),
  // 同负载 Linux
  RQ('alice', 'apps', 'linux-ape', {
    containers: [RC({ allowPrivilegeEscalation: true, seccompProfile: null, capabilities: { add: [], drop: [] } })],
  }),
  // 版本敏感：sysctl tcp_rmem（v1.32+）+ SELinux container_engine_t（v1.31+）+ runAsUser 0 + probe host
  RQ('alice', 'apps', 'version-sensitive', {
    sysctls: [{ name: 'net.ipv4.tcp_rmem', value: '4096' }],
    containers: [RC({
      runAsUser: 0,
      seLinuxOptions: { type: 'container_engine_t' },
      probeHosts: [{ hook: 'startupProbe', host: 'node-2.internal' }],
    })],
  }),
  // hostProcess（Windows）
  RQ('alice', 'apps', 'win-hostprocess', { os: 'windows', hostProcess: true }),
  // 全量基线违规
  RQ('alice', 'apps', 'kitchen-sink', {
    hostNetwork: true,
    volumes: [{ name: 'hp', type: 'hostPath' }],
    sysctls: [{ name: 'kernel.msgmax', value: '1' }],
    containers: [RC({
      privileged: true, hostPort: 8080, appArmorProfile: { type: 'Unconfined' }, procMount: 'Unmasked',
      seLinuxOptions: { type: 'container_t', role: 'system_r' }, capabilities: { add: ['SYS_ADMIN'], drop: [] },
      seccompProfile: { type: 'Unconfined' }, allowPrivilegeEscalation: true, runAsNonRoot: false, runAsUser: 0,
      probeHosts: [{ hook: 'readinessProbe', host: '10.0.0.1' }],
    })],
  }),
  // Pod 级继承
  RQ('alice', 'apps', 'pod-inherit-ok', { runAsNonRoot: true, runAsUser: 1000, containers: [RC({ runAsNonRoot: null, runAsUser: null })] }),
  RQ('alice', 'apps', 'pod-inherit-root', { runAsUser: 0, containers: [RC({ runAsUser: null })] }),
  RQ('alice', 'apps', 'pod-root-container-override', { runAsUser: 0, containers: [RC({ runAsUser: 1000 })] }),
  // 多容器：第二个容器违规
  RQ('alice', 'apps', 'two-containers', {
    containers: [RC(), RC({ name: 'sidecar', allowPrivilegeEscalation: true, hostPort: 443 })],
  }),
  // 豁免优先级：三个列表同时命中 / 只命中 runtimeClass / 只命中 namespace
  RQ('alice', 'payments', 'kata-in-payments', {}, { runtimeClassName: 'kata-containers' }),
  RQ('break-glass', 'payments', 'all-three', {}, { runtimeClassName: 'kata-containers' }),
  RQ('alice', 'apps', 'gvisor', {}, { runtimeClassName: 'gvisor' }),
  // Pod 级 Unconfined seccomp，容器级 RuntimeDefault 覆盖
  RQ('alice', 'apps', 'pod-unconfined', { seccompProfile: { type: 'Unconfined' } }),
  // hostPort 0 / 合法能力 / 合法 SELinux / 合法 AppArmor / 空 host
  RQ('alice', 'apps', 'benign-variants', {
    containers: [RC({
      hostPort: 0,
      capabilities: { add: ['NET_BIND_SERVICE'], drop: ['ALL'] },
      seLinuxOptions: { type: 'container_init_t' },
      appArmorProfile: { type: 'Localhost' },
      probeHosts: [{ hook: 'preStop', host: '' }],
    })],
  }),
];

function checkEvaluator(opts = {}) {
  const evalFn = opts.evalFn ?? refAdmit;
  const renderFn = opts.renderFn ?? refRender;
  const problems = [];
  let cells = 0;
  let rendered = 0;
  for (const policy of GRID_POLICIES) {
    const manifest = renderPsa(policy);
    if (!eq(manifest, renderFn(policy))) {
      problems.push(`策略 ${policy.name}：渲染清单与参考实现不一致`);
      if (problems.length > 10) return { problems, cells, queries: GRID_QUERIES.length, rendered };
    }
    rendered += 1;
    const c = refRenderedCounts(policy);
    if (renderedNamespaceCount(manifest) !== c.namespaces
      || renderedLabelCount(manifest) !== c.labels
      || renderedExemptionCount(manifest) !== c.exemptions) {
      problems.push(`策略 ${policy.name}：渲染计数与参考实现不一致`);
      if (problems.length > 10) return { problems, cells, queries: GRID_QUERIES.length, rendered };
    }
    const cluster = clusterFor();
    for (const q of GRID_QUERIES) {
      cells += 1;
      let got;
      let want;
      try { got = admit(cluster, manifest, q); } catch (e) { got = { error: String(e?.message ?? e) }; }
      try { want = evalFn(policy, q); } catch (e) { want = { error: String(e?.message ?? e) }; }
      if (!eq(got, want)) {
        problems.push(`策略 ${policy.name} 请求 ${JSON.stringify(q)}：求值器与参考实现不一致`);
        if (problems.length > 10) return { problems, cells, queries: GRID_QUERIES.length, rendered };
      }
    }
  }
  return { problems, cells, queries: GRID_QUERIES.length, rendered };
}

// ════════════════════════════════════════════════════════════════════
// C. 见证复核（夹具）
// ════════════════════════════════════════════════════════════════════
function checkWitnesses(opts = {}) {
  const problems = [];
  let witnessCount = 0;
  let obCount = 0;
  const obligationsFn = opts.obligationsFn ?? refObligations;
  for (const f of VALID_FIXTURES) {
    const policy = loadFixture(f);
    const audit = auditPolicy(policy);
    const exp = refExpected(policy, opts);
    const gotCodes = audit.findings.map((x) => x.code);
    if (gotCodes.join(',') !== exp.codes.join(',')) {
      problems.push(`${f}：发现码集合 ${JSON.stringify(gotCodes)} ≠ 参考 ${JSON.stringify(exp.codes)}`);
    }
    if (gotCodes.includes('PS113')) problems.push(`${f}：出现两层矛盾 PS113`);
    if (audit.opaqueDials.join(',') !== exp.opaque.join(',')) problems.push(`${f}：opaqueDials 与参考不一致`);
    if (audit.witnesses.length !== exp.witnesses.length) {
      problems.push(`${f}：见证数 ${audit.witnesses.length} ≠ 参考 ${exp.witnesses.length}`);
    }

    for (const x of audit.findings) {
      const r = REF_RULES[x.code];
      if (!r) { problems.push(`${f}：未登记的发现码 ${x.code}`); continue; }
      if (x.layer !== r.layer || x.severity !== r.severity) problems.push(`${f}/${x.code}：layer/severity 与规则表不一致`);
      if (typeof x.message !== 'string' || x.message.length === 0) problems.push(`${f}/${x.code}：message 为空`);
    }

    const obs = obligationsFn(policy);
    const gotObs = audit.proof.obligations.map((o) => `${o.id}:${o.status}`);
    if (gotObs.join(',') !== obs.map((o) => `${o.id}:${o.status}`).join(',')) {
      problems.push(`${f}：结构证明义务 ${gotObs.join(',')} ≠ 参考 ${obs.map((o) => `${o.id}:${o.status}`).join(',')}`);
    }
    if (audit.proof.status !== refProofStatus(obs)) problems.push(`${f}：结构证明 status=${audit.proof.status} ≠ 参考 ${refProofStatus(obs)}`);
    if (audit.verdict !== refVerdict(exp.codes)) problems.push(`${f}：结论 ${audit.verdict} ≠ 参考 ${refVerdict(exp.codes)}`);
    if (exitCodeForVerdict(audit.verdict) !== REF_EXIT[audit.verdict]) problems.push(`${f}：退出码与结论不符`);
    obCount += 1;

    for (const w of exp.witnesses) {
      const fd = audit.findings.find((x) => x.code === w.code);
      if (!fd) { problems.push(`${f}：缺少发现 ${w.code}`); continue; }
      if (!fd.witness) { problems.push(`${f}/${w.code}：发现缺 witness`); continue; }
      const wi = fd.witness;
      const wantKeys = 'kind,rootDial,necessity,attempt,allowed,deciding,checksEvaluated,violations,renderedNamespaces,renderedLabels,renderedExemptions,config';
      if (Object.keys(wi).join(',') !== wantKeys) problems.push(`${f}/${w.code}：witness 键序 ${Object.keys(wi).join(',')} ≠ ${wantKeys}`);
      const pairs = [
        ['kind', wi.kind, w.kind],
        ['rootDial', wi.rootDial, w.rootDial],
        ['necessity', wi.necessity, w.necessity],
        ['attempt', wi.attempt, w.attempt],
        ['allowed', wi.allowed, w.allowed],
        ['deciding', wi.deciding, w.deciding],
        ['checksEvaluated', wi.checksEvaluated, w.checksEvaluated],
        ['violations', wi.violations, w.violations],
        ['renderedNamespaces', wi.renderedNamespaces, w.renderedNamespaces],
        ['renderedLabels', wi.renderedLabels, w.renderedLabels],
        ['renderedExemptions', wi.renderedExemptions, w.renderedExemptions],
        ['config', wi.config, w.config],
      ];
      for (const [k, a, b] of pairs) {
        if (!eq(a, b)) problems.push(`${f}/${w.code}：witness.${k}=${JSON.stringify(a)} ≠ 参考 ${JSON.stringify(b)}`);
      }
      if (fd.subject !== w.rootDial) problems.push(`${f}/${w.code}：发现 subject=${fd.subject} ≠ 根因 dial ${w.rootDial}`);
      if (wi.allowed !== true) problems.push(`${f}/${w.code}：见证的请求没有被放行`);
      witnessCount += 1;
    }
    // 与公开 API collectWitnesses / provePolicy 直接对账
    const direct = collectWitnesses(policy);
    if (JSON.stringify(direct) !== JSON.stringify(audit.witnesses)) problems.push(`${f}：collectWitnesses 与 auditPolicy.witnesses 不一致`);
    const pp = provePolicy(policy);
    if (pp.status !== audit.proof.status || JSON.stringify(pp.obligations) !== JSON.stringify(audit.proof.obligations)) {
      problems.push(`${f}：provePolicy 与 auditPolicy.proof 不一致`);
    }
    for (const x of audit.findings) {
      if (x.code === 'PS112' || x.code === 'PS113') {
        if ('witness' in x) problems.push(`${f}/${x.code}：元层发现不应带 witness`);
      } else if (!x.witness) {
        problems.push(`${f}/${x.code}：非元层发现缺少 witness`);
      }
    }
  }
  return { problems, witnessCount, obCount, fixtures: VALID_FIXTURES.length };
}

// ════════════════════════════════════════════════════════════════════
// D. 策略网格不变量
// ════════════════════════════════════════════════════════════════════
function invariantViolations(audit, policy) {
  const out = [];
  const codes = audit.findings.map((x) => x.code);
  const exp = refExpected(policy);
  if (codes.join(',') !== exp.codes.join(',')) out.push(`发现码集合不符：实际 ${JSON.stringify(codes)} 参考 ${JSON.stringify(exp.codes)}`);
  if (codes.includes('PS113')) out.push('出现了 PS113');
  const v = refVerdict(exp.codes);
  if (audit.verdict !== v) out.push(`结论 ${audit.verdict} ≠ 参考 ${v}`);
  if (exitCodeForVerdict(audit.verdict) !== REF_EXIT[v]) out.push('退出码与结论不符');
  const obs = refObligations(policy);
  if (audit.proof.status !== refProofStatus(obs)) out.push(`证明 status=${audit.proof.status} 不符`);
  const gotObs = audit.proof.obligations.map((o) => `${o.id}:${o.status}`).join(',');
  if (gotObs !== obs.map((o) => `${o.id}:${o.status}`).join(',')) out.push('结构证明义务与参考不一致');
  if (audit.witnesses.length !== exp.witnesses.length) out.push(`见证数 ${audit.witnesses.length} ≠ 参考 ${exp.witnesses.length}`);
  if (audit.witnesses.map((w) => w.code).join(',') !== exp.witnesses.map((w) => w.code).join(',')) out.push('见证规则码序列与参考不一致');
  for (const w of exp.witnesses) {
    const fd = audit.findings.find((x) => x.code === w.code);
    if (!fd || !fd.witness) { out.push(`${w.code} 缺见证`); continue; }
    if (fd.witness.necessity !== w.necessity || fd.witness.rootDial !== w.rootDial) out.push(`${w.code} 见证归因/根因不符`);
    if (fd.witness.renderedNamespaces !== w.renderedNamespaces || fd.witness.renderedLabels !== w.renderedLabels
      || fd.witness.renderedExemptions !== w.renderedExemptions) out.push(`${w.code} 渲染计数不符`);
    if (!eq(fd.witness.config, w.config)) out.push(`${w.code} config 不符`);
  }
  return out;
}
function checkInvariant(auditFn = (policy) => auditPolicy(policy)) {
  const problems = [];
  let checked = 0;
  for (const policy of GRID_POLICIES) {
    checked += 1;
    const audit = auditFn(policy);
    const bad = invariantViolations(audit, policy);
    if (bad.length > 0) {
      problems.push(`策略 ${policy.name} 违反不变量：${bad.join('；')}`);
      if (problems.length > 10) break;
    }
  }
  return { problems, checked };
}

// ════════════════════════════════════════════════════════════════════
// E. 受控实验：证明对账器真的会红（不是只会打印一致的机器）
// ════════════════════════════════════════════════════════════════════
function controlledExperiments() {
  const rows = [];
  const record = (name, fn) => {
    let n = 0;
    let msg = '';
    try {
      const r = fn();
      n = r.problems.length;
      msg = r.problems[0] ?? '';
    } catch (e) {
      n = 1;
      msg = String(e?.message ?? e);
    }
    rows.push({ name, caught: n > 0, n, msg });
  };
  record('参考求值器 allowed 取反 → 语义向量表报红', () => checkVectors((p, q) => {
    const r = refAdmit(p, q);
    return { ...r, allowed: !r.allowed };
  }));
  record('参考求值器 allowed 取反 → 求值网格报红', () => checkEvaluator({
    evalFn: (p, q) => {
      const r = refAdmit(p, q);
      return { ...r, allowed: !r.allowed };
    },
  }));
  record('参考求值器抹掉 effective.version → 求值网格报红', () => checkEvaluator({
    evalFn: (p, q) => {
      const r = refAdmit(p, q);
      return r.effective ? { ...r, effective: { ...r.effective, version: 'v9.99' } } : r;
    },
  }));
  record('参考求值器清空 violations → 求值网格报红', () => checkEvaluator({
    evalFn: (p, q) => ({ ...refAdmit(p, q), violations: [] }),
  }));
  record('参考求值器清空 checksEvaluated → 求值网格报红', () => checkEvaluator({
    evalFn: (p, q) => ({ ...refAdmit(p, q), checksEvaluated: [] }),
  }));
  record('参考求值器清空 labels → 求值网格报红', () => checkEvaluator({
    evalFn: (p, q) => ({ ...refAdmit(p, q), labels: {} }),
  }));
  record('参考求值器豁免优先级颠倒（namespaces 先于 usernames）→ 语义向量表报红', () => checkVectors((p, q) => {
    const req = refNormalize(q);
    const ex = refRender(p).admissionConfiguration.exemptions;
    if (ex.namespaces.includes(req.namespace)) {
      return { ...refAdmit(p, q), exempt: { kind: 'namespace', value: req.namespace }, effective: null, checksEvaluated: [], violations: [], allowed: true };
    }
    return refAdmit(p, q);
  }));
  record('参考渲染器少写 enforce 标签 → 求值网格报红', () => checkEvaluator({
    renderFn: (p) => {
      const psa = refRender(p);
      for (const ns of psa.namespaces) delete ns.labels['pod-security.kubernetes.io/enforce'];
      return psa;
    },
  }));
  record('参考渲染器豁免列表恒空 → 求值网格报红', () => checkEvaluator({
    renderFn: (p) => {
      const psa = refRender(p);
      psa.admissionConfiguration.exemptions = { usernames: [], runtimeClasses: [], namespaces: [] };
      return psa;
    },
  }));
  record('参考渲染器 audit-warn 也写 enforce 标签 → 求值网格报红', () => checkEvaluator({
    renderFn: (p) => {
      const psa = refRender(p);
      if (refEff(p, 'enforce.mode') === 'audit-warn') {
        for (const ns of psa.namespaces) {
          if (Object.keys(ns.labels).length > 0) ns.labels['pod-security.kubernetes.io/enforce'] = refEff(p, 'enforce.level');
        }
      }
      return psa;
    },
  }));
  record('复位函数原样返回（归因造假）→ 见证复核报红', () => checkWitnesses({ resetFn: (p) => p }));
  record('隔离函数原样返回（遮蔽归因造假）→ 见证复核报红', () => checkWitnesses({ isolateFn: (p) => p }));
  record('机制谓词恒假 → 见证复核报红', () => checkWitnesses({ mechanismOk: () => false }));
  record('机制谓词恒真 → 见证复核报红', () => checkWitnesses({ mechanismOk: () => true }));
  record('参考求值器恒判拦截 → 见证复核报红', () => checkWitnesses({
    evalFn: (p, q) => ({ ...refAdmit(p, q), allowed: false, violations: [{ check: 'x', detail: 'x' }] }),
  }));
  record('渲染计数恒 0 → 见证复核报红', () => checkWitnesses({ renderedFn: () => ({ namespaces: 0, labels: 0, exemptions: 0 }) }));
  record('义务推导恒 sound → 见证复核报红', () => checkWitnesses({
    obligationsFn: (p) => refObligations(p).map((o) => ({ ...o, status: 'sound' })),
  }));
  record('审计结果塞入 PS113 → 网格不变量报红', () => {
    const target = GRID_POLICIES[0];
    const r = auditPolicy(target);
    const fake = {
      ...r,
      findings: [...r.findings, { code: 'PS113', layer: 'meta', severity: 'unproven', title: 'proof-witness-contradiction', subject: 'crosscheck', message: 'x' }],
    };
    return { problems: invariantViolations(fake, target) };
  });
  record('审计结果塞入 PS112 → 网格不变量报红', () => {
    const target = GRID_POLICIES[0];
    const r = auditPolicy(target);
    const fake = {
      ...r,
      findings: [...r.findings, { code: 'PS112', layer: 'meta', severity: 'unproven', title: 'opaque-dial', subject: 'policy', message: 'x' }],
    };
    return { problems: invariantViolations(fake, target) };
  });
  record('审计结论强改 sound → 网格不变量报红', () => {
    const target = GRID_POLICIES.find((p) => refExpected(p).codes.length > 0) ?? GRID_POLICIES[0];
    const r = auditPolicy(target);
    return { problems: invariantViolations({ ...r, verdict: 'sound' }, target) };
  });
  record('审计发现删一条 → 网格不变量报红', () => {
    const target = GRID_POLICIES.find((p) => refExpected(p).codes.length > 0);
    const r = auditPolicy(target);
    return { problems: invariantViolations({ ...r, findings: r.findings.slice(1) }, target) };
  });
  record('审计见证渲染标签数改错 → 网格不变量报红', () => {
    const target = GRID_POLICIES.find((p) => refExpected(p).witnesses.length > 0);
    const r = auditPolicy(target);
    const fake = {
      ...r,
      findings: r.findings.map((x) => (x.witness ? { ...x, witness: { ...x.witness, renderedLabels: x.witness.renderedLabels + 1 } } : x)),
    };
    return { problems: invariantViolations(fake, target) };
  });
  return rows;
}

// ════════════════════════════════════════════════════════════════════
// 主流程
// ════════════════════════════════════════════════════════════════════
const vec = checkVectors();
const grid = checkEvaluator();
const wit = checkWitnesses();
const inv = checkInvariant();
const ctrl = controlledExperiments();
const ctrlProblems = ctrl.filter((c) => !c.caught).map((c) => `受控实验「${c.name}」未被对账器抓住（problems=${c.n}）`);
const ctrlSilent = ctrl.filter((c) => c.caught && !c.msg).map((c) => `受控实验「${c.name}」没有给出原因`);
const problems = [...vec.problems, ...grid.problems, ...wit.problems, ...inv.problems, ...ctrlProblems, ...ctrlSilent];
const ctrlOk = ctrl.filter((c) => c.caught).length;

if (problems.length === 0) {
  console.log(`语义向量 ${vec.checked}/${VECTORS.length} · 求值网格 ${GRID_POLICIES.length} 策略 × ${grid.queries} 个请求 = ${grid.cells} 格逐字段一致（渲染清单 ${grid.rendered} 份一致）· 夹具 ${wit.fixtures} 份：结构证明义务 ${wit.obCount} 份独立重算一致、见证 ${wit.witnessCount} 条参考重放 + 机制谓词 + 受控归因全部成立 · 网格不变量 ${inv.checked} 份策略无 PS113 · 受控实验 ${ctrlOk}/${ctrl.length} 项全部报红`);
  console.log('退出码 0');
  process.exitCode = 0;
} else {
  for (const p of problems.slice(0, 30)) console.log(`问题 ${p}`);
  if (problems.length > 30) console.log(`…… 另有 ${problems.length - 30} 条`);
  console.log(`问题 ${problems.length} 条`);
  console.log('退出码 1');
  process.exitCode = 1;
}
