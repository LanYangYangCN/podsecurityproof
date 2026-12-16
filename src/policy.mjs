// L1：策略校验与归一 —— 把「一份被声明的 Kubernetes Pod Security Admission 策略」变成带默认值的规范对象。
// 结构不合法一律 PolicyError（CLI 退出 2），不静默回落到默认值。
//
// 被审对象是一份「Pod Security Admission 策略」声明：3 个 section、7 个 dial：
//   enforce.level              命名空间 enforce 标签的级别（restricted / baseline / privileged）
//   enforce.mode               是否写 enforce 标签（enforce / audit-warn：只写 audit / warn 标签）
//   enforce.version            enforce-version 标签固定到哪个版本（v1.34 / v1.33 / v1.22）
//   scope.namespaces           哪些命名空间被打上标签（all = apps+payments+sandbox / tenants = apps+payments / apps-only = 仅 apps）
//   exemptions.usernames       AdmissionConfiguration 的 exemptions.usernames（list，可含 break-glass、system:serviceaccount:apps:ci-runner）
//   exemptions.runtimeClasses  AdmissionConfiguration 的 exemptions.runtimeClasses（list，可含 kata-containers）
//   exemptions.namespaces      AdmissionConfiguration 的 exemptions.namespaces（list，可含 payments）
// 任何 dial 都可以写成字符串 "opaque" —— 表示该处行为不在模型内（弃权，不冒充 sound）。
import { PolicyError } from './errors.mjs';
import { isPlainObject } from './pss.mjs';

export const SCHEMA = 'podsecurityproof.policy.v1';

export const SECTIONS = ['enforce', 'scope', 'exemptions'];

export const OPAQUE = 'opaque';

// 全部 dial 的登记表（顺序固定：按 section 分组；枚举 → 列表）。
// 默认值是一份严格策略：restricted 级别、enforce 标签、v1.34、覆盖全部三个命名空间、无任何豁免。
export const DIAL_SPECS = [
  { name: 'enforce.level', section: 'enforce', key: 'level', type: 'enum', values: ['restricted', 'baseline', 'privileged'], default: 'restricted' },
  { name: 'enforce.mode', section: 'enforce', key: 'mode', type: 'enum', values: ['enforce', 'audit-warn'], default: 'enforce' },
  { name: 'enforce.version', section: 'enforce', key: 'version', type: 'enum', values: ['v1.34', 'v1.33', 'v1.22'], default: 'v1.34' },
  { name: 'scope.namespaces', section: 'scope', key: 'namespaces', type: 'enum', values: ['all', 'tenants', 'apps-only'], default: 'all' },
  { name: 'exemptions.usernames', section: 'exemptions', key: 'usernames', type: 'list', items: ['break-glass', 'system:serviceaccount:apps:ci-runner'], default: [] },
  { name: 'exemptions.runtimeClasses', section: 'exemptions', key: 'runtimeClasses', type: 'list', items: ['kata-containers'], default: [] },
  { name: 'exemptions.namespaces', section: 'exemptions', key: 'namespaces', type: 'list', items: ['payments'], default: [] },
];

export const DEFAULTS = Object.fromEntries(DIAL_SPECS.map((d) => [d.name, d.default]));
export const DIAL_NAMES = DIAL_SPECS.map((d) => d.name);
export const ENUM_DIAL_NAMES = DIAL_SPECS.filter((d) => d.type === 'enum').map((d) => d.name);
export const LIST_DIAL_NAMES = DIAL_SPECS.filter((d) => d.type === 'list').map((d) => d.name);

const TOP_KEYS = ['schema', 'name', ...SECTIONS];

export function copyDialValue(value) {
  return Array.isArray(value) ? [...value] : value;
}

function pickEnum(value, name, spec) {
  if (value === undefined) return spec.default;
  if (value === OPAQUE) return OPAQUE;
  if (typeof value !== 'string' || !spec.values.includes(value)) {
    throw new PolicyError(`${name} 必须是 ${spec.values.join(' / ')} 或 "opaque"（收到 ${JSON.stringify(value)}）`);
  }
  return value;
}

function pickList(value, name, spec) {
  if (value === undefined) return [...spec.default];
  if (value === OPAQUE) return OPAQUE;
  if (!Array.isArray(value)) {
    throw new PolicyError(`${name} 必须是字符串数组或 "opaque"（收到 ${JSON.stringify(value)}）`);
  }
  const out = [];
  for (const item of value) {
    if (typeof item !== 'string' || !spec.items.includes(item)) {
      throw new PolicyError(`${name} 的取值必须来自 ${spec.items.join(' / ')} 或 "opaque"（收到 ${JSON.stringify(item)}）`);
    }
    if (out.includes(item)) throw new PolicyError(`${name} 出现重复项：${JSON.stringify(item)}`);
    out.push(item);
  }
  return out;
}

const PICKERS = { enum: pickEnum, list: pickList };

export function validatePolicy(raw) {
  if (!isPlainObject(raw)) throw new PolicyError('策略必须是 JSON 对象');
  for (const k of Object.keys(raw)) {
    if (!TOP_KEYS.includes(k)) throw new PolicyError(`策略里不认识的字段：${k}`);
  }
  if (raw.schema !== SCHEMA) {
    throw new PolicyError(`schema 必须是 "${SCHEMA}"（收到 ${JSON.stringify(raw.schema)}）`);
  }
  const name = raw.name === undefined ? 'unnamed' : raw.name;
  if (typeof name !== 'string' || name.length === 0) throw new PolicyError('name 必须是非空字符串');

  const sections = {};
  for (const section of SECTIONS) {
    const rawSection = raw[section];
    if (rawSection === undefined) {
      sections[section] = {};
    } else if (!isPlainObject(rawSection)) {
      throw new PolicyError(`${section} 必须是 JSON 对象`);
    } else {
      sections[section] = { ...rawSection };
    }
  }

  for (const section of SECTIONS) {
    const allowed = DIAL_SPECS.filter((s) => s.section === section).map((s) => s.key);
    for (const k of Object.keys(sections[section])) {
      if (!allowed.includes(k)) throw new PolicyError(`${section} 里不认识的字段：${k}`);
    }
  }

  for (const spec of DIAL_SPECS) {
    const rawValue = sections[spec.section][spec.key];
    sections[spec.section][spec.key] = PICKERS[spec.type](rawValue, spec.name, spec);
  }

  return {
    schema: SCHEMA,
    name,
    enforce: { level: sections.enforce.level, mode: sections.enforce.mode, version: sections.enforce.version },
    scope: { namespaces: sections.scope.namespaces },
    exemptions: {
      usernames: copyDialValue(sections.exemptions.usernames),
      runtimeClasses: copyDialValue(sections.exemptions.runtimeClasses),
      namespaces: copyDialValue(sections.exemptions.namespaces),
    },
  };
}

// 哪些 dial 被声明为 opaque —— 顺序固定（按 DIAL_SPECS 登记顺序），供 PS112 与结构证明的义务使用。
export function opaqueDials(policy) {
  const out = [];
  for (const spec of DIAL_SPECS) {
    if (policy?.[spec.section]?.[spec.key] === OPAQUE) out.push(spec.name);
  }
  return out;
}

export function getDial(policy, name) {
  const [section, key] = name.split('.');
  return policy?.[section]?.[key];
}

export function setDial(policy, name, value) {
  const [section, key] = name.split('.');
  if (!SECTIONS.includes(section) || !DIAL_NAMES.includes(name)) throw new Error(`未知 dial：${name}`);
  return {
    ...policy,
    [section]: { ...policy[section], [key]: copyDialValue(value) },
  };
}

export function clonePolicy(policy) {
  return {
    ...policy,
    enforce: { ...policy.enforce },
    scope: { ...policy.scope },
    exemptions: {
      usernames: copyDialValue(policy.exemptions.usernames),
      runtimeClasses: copyDialValue(policy.exemptions.runtimeClasses),
      namespaces: copyDialValue(policy.exemptions.namespaces),
    },
  };
}
