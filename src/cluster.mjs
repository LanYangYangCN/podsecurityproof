// L1：规范准入环境 —— 一份固定的、确定性的集群模型：命名空间目录（apps / payments / sandbox）与提交者目录。
// 它不随策略变化；工作负载创建请求里的 submitter 与 namespace 必须是这里登记的。
// 提交者引用就是 Kubernetes 用户名：普通用户是名字本身（alice / break-glass），
// ServiceAccount 是 system:serviceaccount:<namespace>:<name>。
import { ManifestError, ScenarioError } from './errors.mjs';
import { isPlainObject, isStringArray, isNonEmptyString } from './pss.mjs';

export const SUBMITTER_KINDS = ['User', 'ServiceAccount'];

export const CLUSTER = {
  name: 'acme-prod',
  namespaces: ['apps', 'payments', 'sandbox'],
  submitters: [
    { ref: 'alice', kind: 'User', name: 'alice', label: '应用开发者（apps 命名空间的常规提交者）' },
    { ref: 'break-glass', kind: 'User', name: 'break-glass', label: '应急破窗账号（只在被列入 exemptions.usernames 时跳过检查）' },
    { ref: 'system:serviceaccount:apps:ci-runner', kind: 'ServiceAccount', namespace: 'apps', name: 'ci-runner', label: 'apps 命名空间的 CI 构建 ServiceAccount' },
    { ref: 'system:serviceaccount:apps:deployer', kind: 'ServiceAccount', namespace: 'apps', name: 'deployer', label: 'apps 命名空间的部署 ServiceAccount' },
  ],
};

export function clusterFor() {
  return {
    name: CLUSTER.name,
    namespaces: [...CLUSTER.namespaces],
    submitters: CLUSTER.submitters.map((s) => ({ ...s })),
  };
}

export function validateCluster(cluster) {
  if (!isPlainObject(cluster)) throw new ManifestError('规范准入环境必须是 JSON 对象');
  if (!isStringArray(cluster.namespaces) || cluster.namespaces.length === 0) {
    throw new ManifestError('规范准入环境的 namespaces 必须是非空字符串数组');
  }
  if (!Array.isArray(cluster.submitters) || cluster.submitters.length === 0) {
    throw new ManifestError('规范准入环境的 submitters 必须是非空数组');
  }
  const refs = new Set();
  for (const s of cluster.submitters) {
    if (!isPlainObject(s)) throw new ManifestError('规范准入环境的 submitter 必须是 JSON 对象');
    if (!isNonEmptyString(s.ref)) throw new ManifestError('规范准入环境的 submitter.ref 必须是非空字符串');
    if (!SUBMITTER_KINDS.includes(s.kind)) {
      throw new ManifestError(`规范准入环境的 submitter.kind 必须是 ${SUBMITTER_KINDS.join(' / ')}（收到 ${JSON.stringify(s.kind)}）`);
    }
    if (!isNonEmptyString(s.name)) throw new ManifestError('规范准入环境的 submitter.name 必须是非空字符串');
    if (s.kind === 'ServiceAccount') {
      if (!isNonEmptyString(s.namespace)) throw new ManifestError('ServiceAccount 类型的 submitter 必须有 namespace');
      if (!cluster.namespaces.includes(s.namespace)) {
        throw new ManifestError(`ServiceAccount 的 namespace 不在规范准入环境的命名空间里：${s.namespace}`);
      }
      if (s.ref !== `system:serviceaccount:${s.namespace}:${s.name}`) {
        throw new ManifestError(`ServiceAccount 的 ref 必须是 system:serviceaccount:${s.namespace}:${s.name}（收到 ${JSON.stringify(s.ref)}）`);
      }
    } else if (s.ref !== s.name) {
      throw new ManifestError(`User 的 ref 必须是用户名本身 ${JSON.stringify(s.name)}（收到 ${JSON.stringify(s.ref)}）`);
    }
    if (refs.has(s.ref)) throw new ManifestError(`规范准入环境的 submitter.ref 重复：${s.ref}`);
    refs.add(s.ref);
  }
  return true;
}

export function resolveSubmitter(cluster, ref) {
  const s = cluster.submitters.find((x) => x.ref === ref);
  if (!s) throw new ScenarioError(`规范准入环境里没有提交者 ${ref}（可用：${cluster.submitters.map((x) => x.ref).join('、')}）`);
  return { ...s };
}

export function hasNamespace(cluster, ns) {
  return cluster.namespaces.includes(ns);
}
