// L1：参考渲染器 —— 把一份 Pod Security Admission 策略声明（dial 集合）渲染成规范的 Kubernetes 准入清单：
//   { namespaces: [{ name, labels }], admissionConfiguration: { apiVersion, kind, defaults, exemptions } }
// 渲染结果是确定性 JSON（无时间戳、无随机），供求值器（engine.mjs）做准入判定。
//
// 被渲染的声明对象（固定名字、固定顺序）：
//   命名空间 apps / payments / sandbox：在 scope.namespaces 覆盖范围内才打标签；
//     enforce.mode=enforce   → enforce / enforce-version / audit / audit-version / warn / warn-version 六个标签；
//     enforce.mode=audit-warn → 只写 audit / audit-version / warn / warn-version 四个标签（没有 enforce 标签）。
//   AdmissionConfiguration：defaults 恒为 Kubernetes 的默认值（enforce: privileged、*-version: latest），
//     exemptions 逐项来自 exemptions.usernames / runtimeClasses / namespaces。
import { getDial, DEFAULTS } from './policy.mjs';
import { CLUSTER } from './cluster.mjs';
import { ADMISSION_CONFIG_API_VERSION } from './pss.mjs';

const eff = (policy, name) => {
  const v = getDial(policy, name);
  return v === undefined || v === 'opaque' ? DEFAULTS[name] : v;
};

export const LABEL_PREFIX = 'pod-security.kubernetes.io/';
export const ENFORCE_LABEL = `${LABEL_PREFIX}enforce`;
export const ENFORCE_VERSION_LABEL = `${LABEL_PREFIX}enforce-version`;
export const AUDIT_LABEL = `${LABEL_PREFIX}audit`;
export const AUDIT_VERSION_LABEL = `${LABEL_PREFIX}audit-version`;
export const WARN_LABEL = `${LABEL_PREFIX}warn`;
export const WARN_VERSION_LABEL = `${LABEL_PREFIX}warn-version`;

export { ADMISSION_CONFIG_API_VERSION };

export const SCOPE_NAMESPACES = {
  all: [...CLUSTER.namespaces],
  tenants: ['apps', 'payments'],
  'apps-only': ['apps'],
};

export function renderPsa(policy) {
  const level = eff(policy, 'enforce.level');
  const mode = eff(policy, 'enforce.mode');
  const version = eff(policy, 'enforce.version');
  const scope = eff(policy, 'scope.namespaces');
  const inScope = SCOPE_NAMESPACES[scope] ?? [];

  const namespaces = CLUSTER.namespaces.map((name) => {
    const labels = {};
    if (inScope.includes(name)) {
      if (mode === 'enforce') {
        labels[ENFORCE_LABEL] = level;
        labels[ENFORCE_VERSION_LABEL] = version;
      }
      labels[AUDIT_LABEL] = level;
      labels[AUDIT_VERSION_LABEL] = version;
      labels[WARN_LABEL] = level;
      labels[WARN_VERSION_LABEL] = version;
    }
    return { name, labels };
  });

  const usernames = eff(policy, 'exemptions.usernames');
  const runtimeClasses = eff(policy, 'exemptions.runtimeClasses');
  const exemptNamespaces = eff(policy, 'exemptions.namespaces');

  return {
    namespaces,
    admissionConfiguration: {
      apiVersion: ADMISSION_CONFIG_API_VERSION,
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

// 渲染出的命名空间总数（恒为规范准入环境的三个）。
export function renderedNamespaceCount(psa) {
  return psa.namespaces.length;
}

// 渲染出的标签总数（各命名空间 labels 的键数之和）。
export function renderedLabelCount(psa) {
  let n = 0;
  for (const ns of psa.namespaces) n += Object.keys(ns.labels).length;
  return n;
}

// 渲染出的豁免项总数（usernames + runtimeClasses + namespaces 三个列表的长度之和）。
export function renderedExemptionCount(psa) {
  const e = psa.admissionConfiguration.exemptions;
  return e.usernames.length + e.runtimeClasses.length + e.namespaces.length;
}
