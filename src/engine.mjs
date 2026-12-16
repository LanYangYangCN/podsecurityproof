// L1：确定性求值器 —— 给定规范准入环境、渲染出的 PSA 清单、一次 Pod 工作负载创建请求，按 Kubernetes Pod Security Admission 语义判定放行或拦截。
//
// 求值语义（写进 README / ARCHITECTURE，独立参照实现 scripts/crosscheck.mjs 逐字段对照）：
//   ① 请求归一化（normalizeRequest）：{ submitter, namespace, name, runtimeClassName?, pod }；
//      submitter 必须是规范准入环境登记的主体引用，namespace 必须是规范准入环境的命名空间（否则 ScenarioError）。
//   ② 豁免先于一切检查（AdmissionConfiguration.exemptions，按 usernames → runtimeClasses → namespaces 顺序）：
//      usernames 命中 submitter（Kubernetes 用户名：普通用户是名字本身，ServiceAccount 是 system:serviceaccount:<ns>:<name>）→
//      runtimeClasses 命中 runtimeClassName → namespaces 命中 namespace。
//      任一命中 → 请求被放行且完全跳过 Pod Security 检查（exempt = { kind, value }，checksEvaluated = []）。
//   ③ 命名空间标签：取渲染清单里该命名空间的 labels。
//      有 pod-security.kubernetes.io/enforce 标签 → 生效级别取标签值、生效版本取 enforce-version 标签（缺省 latest）；
//      没有 enforce 标签 → 回落到 AdmissionConfiguration.defaults（本工具恒为 privileged / latest）。
//   ④ 级别：privileged 不执行任何检查；baseline 只执行 baseline/*；restricted 执行 baseline/* 与 restricted/*。
//   ⑤ 版本门槛：CHECK_GATES[check] 非 null 时，只有 versionAtLeast(生效版本, 门槛) 才执行该检查。
//   ⑥ Linux only：versionAtLeast(生效版本, 'v1.25') 且 pod.os === 'windows' 时，跳过 LINUX_ONLY_CHECKS 三项。
//   ⑦ 每条执行的检查返回「违反（说明字符串）/ 通过（null）」；只要有一条违反 → 拦截（allowed = false），
//      violations 按检查表顺序列出。
//   ⑧ 结果：{ request, labels, effective: { level, version, source } | null, exempt, allowed, checksEvaluated, violations }
//      source ∈ 'namespace-label' | 'admission-default'；豁免时 effective = null。
import { ManifestError, ScenarioError } from './errors.mjs';
import {
  LEVELS, ADMISSION_CONFIG_API_VERSION, CHECK_GATES, LINUX_ONLY_CHECKS, PROBE_NAMES, LIFECYCLE_HOOKS,
  VOLUME_TYPES, RESTRICTED_ADD_CAPABILITIES,
  isPlainObject, isStringArray, isNonEmptyString, isKnownLevel, isBaselineCapability, isRestrictedVolumeType,
  versionAtLeast, normalizeVersion, allowedSeLinuxTypes, allowedSysctls,
} from './pss.mjs';
import { resolveSubmitter, hasNamespace } from './cluster.mjs';
import { ENFORCE_LABEL, ENFORCE_VERSION_LABEL } from './render.mjs';

const REQUEST_KEYS = ['submitter', 'namespace', 'name', 'runtimeClassName', 'pod'];
const POD_KEYS = [
  'os', 'hostProcess', 'hostNetwork', 'hostPID', 'hostIPC', 'volumes', 'sysctls',
  'seccompProfile', 'runAsNonRoot', 'runAsUser', 'containers',
];
const CONTAINER_KEYS = [
  'name', 'privileged', 'allowPrivilegeEscalation', 'runAsNonRoot', 'runAsUser', 'capabilities',
  'seccompProfile', 'appArmorProfile', 'seLinuxOptions', 'procMount', 'hostPort', 'probeHosts',
];
const PROFILE_KEYS = ['type'];
const SELINUX_KEYS = ['type', 'user', 'role'];
const CAPABILITY_KEYS = ['add', 'drop'];
const PROBE_HOST_KEYS = ['hook', 'host'];
const VOLUME_KEYS = ['name', 'type'];
const SYSCTL_KEYS = ['name', 'value'];
const HOOKS = [...PROBE_NAMES, ...LIFECYCLE_HOOKS];
const OS_NAMES = ['linux', 'windows'];

function assertPlain(value, where) {
  if (!isPlainObject(value)) throw new ScenarioError(`${where} 必须是 JSON 对象`);
  return value;
}

function assertKeys(obj, allowed, where) {
  for (const k of Object.keys(obj)) {
    if (!allowed.includes(k)) throw new ScenarioError(`${where} 里不认识的字段：${k}`);
  }
}

function optBool(value, where) {
  if (value === undefined || value === null) return null;
  if (typeof value !== 'boolean') throw new ScenarioError(`${where} 必须是 true / false 或省略（收到 ${JSON.stringify(value)}）`);
  return value;
}

function reqBool(value, where) {
  if (value === undefined) return false;
  if (typeof value !== 'boolean') throw new ScenarioError(`${where} 必须是 true / false（收到 ${JSON.stringify(value)}）`);
  return value;
}

function optNonNegativeInt(value, where) {
  if (value === undefined || value === null) return null;
  if (!Number.isInteger(value) || value < 0) throw new ScenarioError(`${where} 必须是非负整数或省略（收到 ${JSON.stringify(value)}）`);
  return value;
}

function normalizeProfile(value, where) {
  if (value === undefined || value === null) return null;
  assertPlain(value, where);
  assertKeys(value, PROFILE_KEYS, where);
  if (!isNonEmptyString(value.type)) throw new ScenarioError(`${where}.type 必须是非空字符串`);
  return { type: value.type };
}

function normalizeSeLinux(value, where) {
  if (value === undefined || value === null) return null;
  assertPlain(value, where);
  assertKeys(value, SELINUX_KEYS, where);
  const out = {};
  for (const k of SELINUX_KEYS) {
    const v = value[k];
    if (v === undefined || v === null) out[k] = null;
    else if (typeof v !== 'string') throw new ScenarioError(`${where}.${k} 必须是字符串或省略（收到 ${JSON.stringify(v)}）`);
    else out[k] = v;
  }
  return out;
}

function normalizeCapabilities(value, where) {
  if (value === undefined || value === null) return { add: [], drop: [] };
  assertPlain(value, where);
  assertKeys(value, CAPABILITY_KEYS, where);
  const add = value.add === undefined ? [] : value.add;
  const drop = value.drop === undefined ? [] : value.drop;
  if (!isStringArray(add)) throw new ScenarioError(`${where}.add 必须是字符串数组`);
  if (!isStringArray(drop)) throw new ScenarioError(`${where}.drop 必须是字符串数组`);
  return { add: [...add], drop: [...drop] };
}

function normalizeProbeHosts(value, where) {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value)) throw new ScenarioError(`${where}.probeHosts 必须是数组`);
  return value.map((p, i) => {
    const w = `${where}.probeHosts[${i}]`;
    assertPlain(p, w);
    assertKeys(p, PROBE_HOST_KEYS, w);
    if (!HOOKS.includes(p.hook)) throw new ScenarioError(`${w}.hook 必须是 ${HOOKS.join(' / ')}（收到 ${JSON.stringify(p.hook)}）`);
    if (typeof p.host !== 'string') throw new ScenarioError(`${w}.host 必须是字符串`);
    return { hook: p.hook, host: p.host };
  });
}

function normalizeContainer(raw, where) {
  assertPlain(raw, where);
  assertKeys(raw, CONTAINER_KEYS, where);
  if (!isNonEmptyString(raw.name)) throw new ScenarioError(`${where}.name 必须是非空字符串`);
  let procMount = null;
  if (raw.procMount !== undefined && raw.procMount !== null) {
    if (!isNonEmptyString(raw.procMount)) throw new ScenarioError(`${where}.procMount 必须是非空字符串`);
    procMount = raw.procMount;
  }
  return {
    name: raw.name,
    privileged: reqBool(raw.privileged, `${where}.privileged`),
    allowPrivilegeEscalation: optBool(raw.allowPrivilegeEscalation, `${where}.allowPrivilegeEscalation`),
    runAsNonRoot: optBool(raw.runAsNonRoot, `${where}.runAsNonRoot`),
    runAsUser: optNonNegativeInt(raw.runAsUser, `${where}.runAsUser`),
    capabilities: normalizeCapabilities(raw.capabilities, `${where}.capabilities`),
    seccompProfile: normalizeProfile(raw.seccompProfile, `${where}.seccompProfile`),
    appArmorProfile: normalizeProfile(raw.appArmorProfile, `${where}.appArmorProfile`),
    seLinuxOptions: normalizeSeLinux(raw.seLinuxOptions, `${where}.seLinuxOptions`),
    procMount,
    hostPort: optNonNegativeInt(raw.hostPort, `${where}.hostPort`),
    probeHosts: normalizeProbeHosts(raw.probeHosts, where),
  };
}

function normalizePod(raw) {
  if (!isPlainObject(raw)) throw new ScenarioError('工作负载创建请求的 pod 必须是 JSON 对象');
  assertKeys(raw, POD_KEYS, 'pod');
  let os = null;
  if (raw.os !== undefined && raw.os !== null) {
    if (!OS_NAMES.includes(raw.os)) throw new ScenarioError(`pod.os 必须是 linux / windows 或省略（收到 ${JSON.stringify(raw.os)}）`);
    os = raw.os;
  }
  const volumes = [];
  if (raw.volumes !== undefined) {
    if (!Array.isArray(raw.volumes)) throw new ScenarioError('pod.volumes 必须是数组');
    raw.volumes.forEach((v, i) => {
      const w = `pod.volumes[${i}]`;
      assertPlain(v, w);
      assertKeys(v, VOLUME_KEYS, w);
      if (!isNonEmptyString(v.name)) throw new ScenarioError(`${w}.name 必须是非空字符串`);
      if (!VOLUME_TYPES.includes(v.type)) throw new ScenarioError(`${w}.type 必须是 ${VOLUME_TYPES.join(' / ')}（收到 ${JSON.stringify(v.type)}）`);
      volumes.push({ name: v.name, type: v.type });
    });
  }
  const sysctls = [];
  if (raw.sysctls !== undefined) {
    if (!Array.isArray(raw.sysctls)) throw new ScenarioError('pod.sysctls 必须是数组');
    raw.sysctls.forEach((s, i) => {
      const w = `pod.sysctls[${i}]`;
      assertPlain(s, w);
      assertKeys(s, SYSCTL_KEYS, w);
      if (!isNonEmptyString(s.name)) throw new ScenarioError(`${w}.name 必须是非空字符串`);
      if (typeof s.value !== 'string') throw new ScenarioError(`${w}.value 必须是字符串`);
      sysctls.push({ name: s.name, value: s.value });
    });
  }
  if (!Array.isArray(raw.containers) || raw.containers.length === 0) throw new ScenarioError('pod.containers 必须是非空数组');
  const containers = raw.containers.map((c, i) => normalizeContainer(c, `pod.containers[${i}]`));
  const names = new Set();
  for (const c of containers) {
    if (names.has(c.name)) throw new ScenarioError(`pod.containers 的容器名重复：${c.name}`);
    names.add(c.name);
  }
  return {
    os,
    hostProcess: reqBool(raw.hostProcess, 'pod.hostProcess'),
    hostNetwork: reqBool(raw.hostNetwork, 'pod.hostNetwork'),
    hostPID: reqBool(raw.hostPID, 'pod.hostPID'),
    hostIPC: reqBool(raw.hostIPC, 'pod.hostIPC'),
    volumes,
    sysctls,
    seccompProfile: normalizeProfile(raw.seccompProfile, 'pod.seccompProfile'),
    runAsNonRoot: optBool(raw.runAsNonRoot, 'pod.runAsNonRoot'),
    runAsUser: optNonNegativeInt(raw.runAsUser, 'pod.runAsUser'),
    containers,
  };
}

export function normalizeRequest(raw) {
  if (!isPlainObject(raw)) throw new ScenarioError('工作负载创建请求必须是 JSON 对象');
  assertKeys(raw, REQUEST_KEYS, '工作负载创建请求');
  if (!isNonEmptyString(raw.submitter)) throw new ScenarioError('工作负载创建请求的 submitter 必须是非空字符串');
  if (!isNonEmptyString(raw.namespace)) throw new ScenarioError('工作负载创建请求的 namespace 必须是非空字符串');
  if (!isNonEmptyString(raw.name)) throw new ScenarioError('工作负载创建请求的 name 必须是非空字符串');
  let runtimeClassName = null;
  if (raw.runtimeClassName !== undefined && raw.runtimeClassName !== null) {
    if (!isNonEmptyString(raw.runtimeClassName)) {
      throw new ScenarioError('工作负载创建请求的 runtimeClassName 必须是非空字符串或 null');
    }
    runtimeClassName = raw.runtimeClassName;
  }
  if (raw.pod === undefined) throw new ScenarioError('工作负载创建请求缺少 pod');
  return {
    submitter: raw.submitter,
    namespace: raw.namespace,
    name: raw.name,
    runtimeClassName,
    pod: normalizePod(raw.pod),
  };
}

// ── 18 项 Pod Security Standards 检查（键与 pss.CHECK_GATES 一一对应）──────────
// 每个函数返回违反说明字符串（违反）或 null（通过）。
const CHECK_FNS = {
  'baseline/host-process': (pod) => (
    pod.hostProcess ? 'hostProcess: true（Windows HostProcess 容器被禁止）' : null
  ),
  'baseline/host-namespaces': (pod) => {
    const hit = [];
    if (pod.hostNetwork) hit.push('hostNetwork');
    if (pod.hostPID) hit.push('hostPID');
    if (pod.hostIPC) hit.push('hostIPC');
    return hit.length > 0 ? `共享宿主机命名空间：${hit.join('、')}` : null;
  },
  'baseline/privileged-containers': (pod) => {
    const c = pod.containers.find((x) => x.privileged);
    return c ? `容器 ${c.name} 设置 privileged: true` : null;
  },
  'baseline/capabilities': (pod) => {
    for (const c of pod.containers) {
      const bad = c.capabilities.add.filter((cap) => !isBaselineCapability(cap));
      if (bad.length > 0) return `容器 ${c.name} 添加了 baseline 允许列表之外的 capability：${bad.join('、')}`;
    }
    return null;
  },
  'baseline/hostpath-volumes': (pod) => {
    const v = pod.volumes.find((x) => x.type === 'hostPath');
    return v ? `卷 ${v.name} 使用 hostPath` : null;
  },
  'baseline/host-ports': (pod) => {
    const c = pod.containers.find((x) => typeof x.hostPort === 'number' && x.hostPort > 0);
    return c ? `容器 ${c.name} 使用 hostPort: ${c.hostPort}` : null;
  },
  'baseline/host-probes': (pod) => {
    for (const c of pod.containers) {
      const p = c.probeHosts.find((x) => x.host.length > 0);
      if (p) return `容器 ${c.name} 的 ${p.hook} 把 host 设为 ${JSON.stringify(p.host)}`;
    }
    return null;
  },
  'baseline/apparmor': (pod) => {
    for (const c of pod.containers) {
      const t = c.appArmorProfile?.type;
      if (t !== undefined && t !== 'RuntimeDefault' && t !== 'Localhost') {
        return `容器 ${c.name} 的 appArmorProfile.type=${JSON.stringify(t)}（只允许 RuntimeDefault / Localhost）`;
      }
    }
    return null;
  },
  'baseline/selinux': (pod, version) => {
    const allowed = allowedSeLinuxTypes(version);
    for (const c of pod.containers) {
      const s = c.seLinuxOptions;
      if (!s) continue;
      if (s.type && !allowed.includes(s.type)) return `容器 ${c.name} 的 seLinuxOptions.type=${JSON.stringify(s.type)} 不在 ${version} 允许的列表里`;
      if (s.user) return `容器 ${c.name} 设置了 seLinuxOptions.user=${JSON.stringify(s.user)}`;
      if (s.role) return `容器 ${c.name} 设置了 seLinuxOptions.role=${JSON.stringify(s.role)}`;
    }
    return null;
  },
  'baseline/proc-mount': (pod) => {
    const c = pod.containers.find((x) => x.procMount !== null && x.procMount !== 'Default');
    return c ? `容器 ${c.name} 的 procMount=${JSON.stringify(c.procMount)}（只允许 Default）` : null;
  },
  'baseline/seccomp': (pod) => {
    if (pod.seccompProfile?.type === 'Unconfined') return 'Pod 的 seccompProfile.type=Unconfined（baseline 禁止显式 Unconfined）';
    for (const c of pod.containers) {
      if (c.seccompProfile?.type === 'Unconfined') return `容器 ${c.name} 的 seccompProfile.type=Unconfined（baseline 禁止显式 Unconfined）`;
    }
    return null;
  },
  'baseline/sysctls': (pod, version) => {
    const allowed = allowedSysctls(version);
    const bad = pod.sysctls.find((s) => !allowed.includes(s.name));
    return bad ? `sysctl ${bad.name} 不在 ${version} 的安全子集里` : null;
  },
  'restricted/volume-types': (pod) => {
    const bad = pod.volumes.find((v) => !isRestrictedVolumeType(v.type));
    return bad ? `卷 ${bad.name} 的类型 ${bad.type} 不在 restricted 允许的卷类型里` : null;
  },
  'restricted/allow-privilege-escalation': (pod) => {
    const c = pod.containers.find((x) => x.allowPrivilegeEscalation !== false);
    return c ? `容器 ${c.name} 的 allowPrivilegeEscalation 不是 false（收到 ${JSON.stringify(c.allowPrivilegeEscalation)}）` : null;
  },
  'restricted/run-as-non-root': (pod) => {
    for (const c of pod.containers) {
      const eff = c.runAsNonRoot !== null ? c.runAsNonRoot : pod.runAsNonRoot;
      if (eff !== true) return `容器 ${c.name} 的有效 runAsNonRoot 不是 true（收到 ${JSON.stringify(eff)}）`;
    }
    return null;
  },
  'restricted/run-as-non-root-user': (pod) => {
    for (const c of pod.containers) {
      const eff = c.runAsUser !== null ? c.runAsUser : pod.runAsUser;
      if (eff === 0) return `容器 ${c.name} 的有效 runAsUser 为 0（restricted 不允许 root 用户）`;
    }
    return null;
  },
  'restricted/seccomp': (pod) => {
    for (const c of pod.containers) {
      const type = c.seccompProfile?.type ?? pod.seccompProfile?.type ?? null;
      if (type !== 'RuntimeDefault' && type !== 'Localhost') {
        return `容器 ${c.name} 的有效 seccompProfile.type 不是 RuntimeDefault / Localhost（收到 ${JSON.stringify(type)}）`;
      }
    }
    return null;
  },
  'restricted/capabilities': (pod) => {
    for (const c of pod.containers) {
      if (!c.capabilities.drop.includes('ALL')) return `容器 ${c.name} 的 capabilities.drop 未包含 ALL`;
      const bad = c.capabilities.add.filter((cap) => !RESTRICTED_ADD_CAPABILITIES.includes(cap));
      if (bad.length > 0) return `容器 ${c.name} 在 drop ALL 之外添加了 ${bad.join('、')}（只允许 NET_BIND_SERVICE）`;
    }
    return null;
  },
};

export const CHECK_ORDER = Object.keys(CHECK_GATES);

export function evaluateChecks(pod, level, version) {
  const checksEvaluated = [];
  const violations = [];
  if (level === 'privileged') return { checksEvaluated, violations };
  for (const check of CHECK_ORDER) {
    if (check.startsWith('restricted/') && level !== 'restricted') continue;
    const gate = CHECK_GATES[check];
    if (gate !== null && !versionAtLeast(version, gate)) continue;
    if (LINUX_ONLY_CHECKS.includes(check) && versionAtLeast(version, 'v1.25') && pod.os === 'windows') continue;
    checksEvaluated.push(check);
    const detail = CHECK_FNS[check](pod, version);
    if (detail !== null) violations.push({ check, detail });
  }
  return { checksEvaluated, violations };
}

// 一行决策描述（见证与报告共用，顺序固定）。
export function decisionLabel(res) {
  if (res.exempt) return `豁免命中 ${res.exempt.kind}=${res.exempt.value} → 完全跳过 Pod Security 检查`;
  const src = res.effective.source === 'namespace-label'
    ? '命名空间 enforce 标签'
    : 'AdmissionConfiguration 默认值（命名空间无 enforce 标签）';
  return `生效级别 ${res.effective.level}（enforce-version ${res.effective.version}，来源：${src}）→ 执行 ${res.checksEvaluated.length} 项检查，违反 ${res.violations.length} 项`;
}

export function admit(env, psa, request) {
  const req = normalizeRequest(request);
  if (!hasNamespace(env, req.namespace)) {
    throw new ScenarioError(`规范准入环境里没有命名空间 ${req.namespace}（可用：${env.namespaces.join('、')}）`);
  }
  resolveSubmitter(env, req.submitter);

  const nsEntry = psa.namespaces.find((n) => n.name === req.namespace);
  const labels = nsEntry ? { ...nsEntry.labels } : {};
  const exemptions = psa.admissionConfiguration.exemptions;

  // ① 豁免先于一切检查
  let exempt = null;
  if (exemptions.usernames.includes(req.submitter)) {
    exempt = { kind: 'username', value: req.submitter };
  } else if (req.runtimeClassName !== null && exemptions.runtimeClasses.includes(req.runtimeClassName)) {
    exempt = { kind: 'runtimeClass', value: req.runtimeClassName };
  } else if (exemptions.namespaces.includes(req.namespace)) {
    exempt = { kind: 'namespace', value: req.namespace };
  }
  if (exempt) {
    return { request: req, labels, effective: null, exempt, allowed: true, checksEvaluated: [], violations: [] };
  }

  // ② 生效级别与版本：命名空间 enforce 标签优先，缺失则回落 AdmissionConfiguration 默认值
  const defaults = psa.admissionConfiguration.defaults ?? {};
  let effective;
  if (typeof labels[ENFORCE_LABEL] === 'string' && labels[ENFORCE_LABEL].length > 0) {
    const level = labels[ENFORCE_LABEL];
    const version = normalizeVersion(labels[ENFORCE_VERSION_LABEL] ?? 'latest');
    if (!isKnownLevel(level)) throw new ManifestError(`命名空间 ${req.namespace} 的 enforce 标签不是已知级别：${JSON.stringify(level)}`);
    if (!version) throw new ManifestError(`命名空间 ${req.namespace} 的 enforce-version 标签无法解析：${JSON.stringify(labels[ENFORCE_VERSION_LABEL])}`);
    effective = { level, version, source: 'namespace-label' };
  } else {
    const level = defaults.enforce ?? 'privileged';
    const version = normalizeVersion(defaults['enforce-version'] ?? 'latest');
    if (!isKnownLevel(level)) throw new ManifestError(`AdmissionConfiguration 的 defaults.enforce 不是已知级别：${JSON.stringify(level)}`);
    if (!version) throw new ManifestError(`AdmissionConfiguration 的 defaults.enforce-version 无法解析：${JSON.stringify(defaults['enforce-version'])}`);
    effective = { level, version, source: 'admission-default' };
  }

  // ③ 逐项检查
  const { checksEvaluated, violations } = evaluateChecks(req.pod, effective.level, effective.version);
  return {
    request: req,
    labels,
    effective,
    exempt: null,
    allowed: violations.length === 0,
    checksEvaluated,
    violations,
  };
}

// ── 渲染清单校验（ManifestError）────────────────────────────────
const PSA_KEYS = ['namespaces', 'admissionConfiguration'];
const NAMESPACE_KEYS = ['name', 'labels'];
const ADMISSION_KEYS = ['apiVersion', 'kind', 'defaults', 'exemptions'];
const DEFAULTS_KEYS = ['enforce', 'enforce-version', 'audit', 'audit-version', 'warn', 'warn-version'];
const EXEMPTION_KEYS = ['usernames', 'runtimeClasses', 'namespaces'];

export function validatePsa(psa) {
  if (!isPlainObject(psa)) throw new ManifestError('PSA 清单必须是 JSON 对象');
  for (const k of Object.keys(psa)) {
    if (!PSA_KEYS.includes(k)) throw new ManifestError(`PSA 清单里不认识的字段：${k}`);
  }
  if (!Array.isArray(psa.namespaces) || psa.namespaces.length === 0) throw new ManifestError('PSA 清单的 namespaces 必须是非空数组');
  psa.namespaces.forEach((ns, i) => {
    const w = `namespaces[${i}]`;
    if (!isPlainObject(ns)) throw new ManifestError(`${w} 必须是 JSON 对象`);
    for (const k of Object.keys(ns)) {
      if (!NAMESPACE_KEYS.includes(k)) throw new ManifestError(`${w} 里不认识的字段：${k}`);
    }
    if (!isNonEmptyString(ns.name)) throw new ManifestError(`${w}.name 必须是非空字符串`);
    if (!isPlainObject(ns.labels)) throw new ManifestError(`${w}.labels 必须是 JSON 对象`);
    for (const [k, v] of Object.entries(ns.labels)) {
      if (typeof v !== 'string') throw new ManifestError(`${w}.labels.${k} 必须是字符串`);
    }
  });
  const ac = psa.admissionConfiguration;
  if (!isPlainObject(ac)) throw new ManifestError('PSA 清单的 admissionConfiguration 必须是 JSON 对象');
  for (const k of Object.keys(ac)) {
    if (!ADMISSION_KEYS.includes(k)) throw new ManifestError(`admissionConfiguration 里不认识的字段：${k}`);
  }
  if (ac.apiVersion !== ADMISSION_CONFIG_API_VERSION) {
    throw new ManifestError(`admissionConfiguration.apiVersion 必须是 "${ADMISSION_CONFIG_API_VERSION}"（收到 ${JSON.stringify(ac.apiVersion)}）`);
  }
  if (ac.kind !== 'AdmissionConfiguration') throw new ManifestError(`admissionConfiguration.kind 必须是 "AdmissionConfiguration"（收到 ${JSON.stringify(ac.kind)}）`);
  const d = ac.defaults;
  if (!isPlainObject(d)) throw new ManifestError('admissionConfiguration.defaults 必须是 JSON 对象');
  for (const k of Object.keys(d)) {
    if (!DEFAULTS_KEYS.includes(k)) throw new ManifestError(`admissionConfiguration.defaults 里不认识的字段：${k}`);
  }
  if (!LEVELS.includes(d.enforce)) throw new ManifestError(`admissionConfiguration.defaults.enforce 必须是 ${LEVELS.join(' / ')}（收到 ${JSON.stringify(d.enforce)}）`);
  if (!normalizeVersion(d['enforce-version'])) {
    throw new ManifestError(`admissionConfiguration.defaults.enforce-version 无法解析：${JSON.stringify(d['enforce-version'])}`);
  }
  const ex = ac.exemptions;
  if (!isPlainObject(ex)) throw new ManifestError('admissionConfiguration.exemptions 必须是 JSON 对象');
  for (const k of Object.keys(ex)) {
    if (!EXEMPTION_KEYS.includes(k)) throw new ManifestError(`admissionConfiguration.exemptions 里不认识的字段：${k}`);
  }
  for (const k of EXEMPTION_KEYS) {
    if (!isStringArray(ex[k])) throw new ManifestError(`admissionConfiguration.exemptions.${k} 必须是字符串数组`);
  }
  return true;
}
