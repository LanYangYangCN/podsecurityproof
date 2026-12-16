// L0：Kubernetes Pod Security Standards 领域原语 —— 级别表、版本门槛、检查项白名单常量、版本比较工具。零内部依赖。
//
// 本文件里的白名单与版本门槛逐条对照 Kubernetes 官方 Pod Security Standards 文档
// （content/en/docs/concepts/security/pod-security-standards.md）：
//   · baseline 允许的 capability 13 项；
//   · restricted 允许的卷类型 8 项；
//   · restricted 的 capabilities 必须 drop ALL、只允许加回 NET_BIND_SERVICE；
//   · SELinux type 允许 container_t / container_init_t / container_kvm_t，container_engine_t 自 v1.31 起；
//   · 安全 sysctl 子集：5 项基础 + v1.27 / v1.29 / v1.32 分批加入的项；
//   · Running as Non-root user（runAsUser != 0）自 v1.23 起；Host Probes / Lifecycle Hooks 自 v1.34 起；
//   · Privilege Escalation / Seccomp / Capabilities 三项在 v1.25+ 仅对非 windows 的 Pod 生效（Linux only policy）。
//
// 版本以 `v1.<minor>` 表示；`latest` 归一为 LATEST_VERSION（v1.34，即本工具建模的最新版本）。

export const LEVELS = ['privileged', 'baseline', 'restricted'];
export const LATEST_VERSION = 'v1.34';
export const SUPPORTED_VERSIONS = ['v1.22', 'v1.33', 'v1.34'];
export const ADMISSION_CONFIG_API_VERSION = 'pod-security.admission.config.k8s.io/v1';

export const BASELINE_CAPABILITIES = [
  'AUDIT_WRITE', 'CHOWN', 'DAC_OVERRIDE', 'FOWNER', 'FSETID', 'KILL', 'MKNOD',
  'NET_BIND_SERVICE', 'SETFCAP', 'SETGID', 'SETPCAP', 'SETUID', 'SYS_CHROOT',
];

export const RESTRICTED_ADD_CAPABILITIES = ['NET_BIND_SERVICE'];

export const RESTRICTED_VOLUME_TYPES = [
  'configMap', 'csi', 'downwardAPI', 'emptyDir', 'ephemeral', 'persistentVolumeClaim', 'projected', 'secret',
];

// 卷模型里认识的类型键（含 hostPath：它在 baseline 就被禁，restricted 的卷类型白名单里也没有它）。
export const VOLUME_TYPES = [...RESTRICTED_VOLUME_TYPES, 'hostPath'];

export const SELINUX_TYPES = ['container_t', 'container_init_t', 'container_kvm_t'];
export const SELINUX_TYPES_SINCE_1_31 = ['container_engine_t'];

// 安全 sysctl 子集：since 为 null 表示 v1.22 起就允许。
export const SAFE_SYSCTLS = [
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

// 检查项的版本门槛（null 表示全版本生效）。
export const CHECK_GATES = {
  'baseline/host-process': null,
  'baseline/host-namespaces': null,
  'baseline/privileged-containers': null,
  'baseline/capabilities': null,
  'baseline/hostpath-volumes': null,
  'baseline/host-ports': null,
  'baseline/host-probes': 'v1.34',
  'baseline/apparmor': null,
  'baseline/selinux': null,
  'baseline/proc-mount': null,
  'baseline/seccomp': null,
  'baseline/sysctls': null,
  'restricted/volume-types': null,
  'restricted/allow-privilege-escalation': null,
  'restricted/run-as-non-root': null,
  'restricted/run-as-non-root-user': 'v1.23',
  'restricted/seccomp': null,
  'restricted/capabilities': null,
};

// Linux only 的三项检查：v1.25+ 且 pod.spec.os.name === 'windows' 时跳过。
export const LINUX_ONLY_CHECKS = [
  'restricted/allow-privilege-escalation', 'restricted/seccomp', 'restricted/capabilities',
];

export const PROBE_NAMES = ['livenessProbe', 'readinessProbe', 'startupProbe'];
export const LIFECYCLE_HOOKS = ['postStart', 'preStop'];

export function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function isStringArray(value) {
  return Array.isArray(value) && value.every((x) => typeof x === 'string');
}

export function isNonEmptyString(value) {
  return typeof value === 'string' && value.length > 0;
}

// 解析 `v1.<minor>`；非法返回 null。
export function parseVersion(value) {
  if (typeof value !== 'string') return null;
  const m = /^v(\d+)\.(\d+)$/.exec(value);
  if (!m) return null;
  return { major: Number(m[1]), minor: Number(m[2]) };
}

// a ≥ b（版本号语义比较）；任一无法解析返回 false。
export function versionAtLeast(a, b) {
  const pa = parseVersion(a);
  const pb = parseVersion(b);
  if (!pa || !pb) return false;
  if (pa.major !== pb.major) return pa.major > pb.major;
  return pa.minor >= pb.minor;
}

// a < b。
export function versionLessThan(a, b) {
  return versionAtLeast(b, a) && a !== b;
}

// 'latest' → LATEST_VERSION；合法 v1.x 原样返回；其余返回 null。
export function normalizeVersion(value) {
  if (value === 'latest') return LATEST_VERSION;
  return parseVersion(value) ? value : null;
}

export function isKnownLevel(value) {
  return LEVELS.includes(value);
}

export function isBaselineCapability(cap) {
  return BASELINE_CAPABILITIES.includes(cap);
}

export function isRestrictedVolumeType(type) {
  return RESTRICTED_VOLUME_TYPES.includes(type);
}

// 给定版本下允许的 SELinux type 列表。
export function allowedSeLinuxTypes(version) {
  return versionAtLeast(version, 'v1.31') ? [...SELINUX_TYPES, ...SELINUX_TYPES_SINCE_1_31] : [...SELINUX_TYPES];
}

// 给定版本下允许的 sysctl 名列表。
export function allowedSysctls(version) {
  return SAFE_SYSCTLS.filter((s) => s.since === null || versionAtLeast(version, s.since)).map((s) => s.name);
}
