import test from 'node:test';
import assert from 'node:assert/strict';
import { SUBMITTER_KINDS, CLUSTER, clusterFor, validateCluster, resolveSubmitter, hasNamespace } from '../src/cluster.mjs';
import { ManifestError, ScenarioError } from '../src/errors.mjs';

test('cluster：常量 CLUSTER（命名空间与 4 个提交者）固定', () => {
  assert.deepEqual(SUBMITTER_KINDS, ['User', 'ServiceAccount']);
  assert.equal(CLUSTER.name, 'acme-prod');
  assert.deepEqual(CLUSTER.namespaces, ['apps', 'payments', 'sandbox']);
  assert.equal(CLUSTER.submitters.length, 4);
  assert.deepEqual(CLUSTER.submitters.map((s) => s.ref), [
    'alice', 'break-glass', 'system:serviceaccount:apps:ci-runner', 'system:serviceaccount:apps:deployer',
  ]);
  assert.deepEqual(CLUSTER.submitters.map((s) => s.kind), ['User', 'User', 'ServiceAccount', 'ServiceAccount']);
  assert.equal(CLUSTER.submitters[0].name, 'alice');
  assert.equal(CLUSTER.submitters[1].name, 'break-glass');
  assert.equal(CLUSTER.submitters[2].namespace, 'apps');
  assert.equal(CLUSTER.submitters[2].name, 'ci-runner');
  assert.equal(CLUSTER.submitters[3].name, 'deployer');
  for (const s of CLUSTER.submitters) {
    assert.equal(typeof s.label, 'string');
    assert.ok(s.label.length > 0);
  }
});

test('cluster：clusterFor 返回深拷贝（改结果不影响常量与下一次调用）', () => {
  const a = clusterFor();
  assert.deepEqual(a, CLUSTER);
  assert.notEqual(a, CLUSTER);
  assert.notEqual(a.namespaces, CLUSTER.namespaces);
  assert.notEqual(a.submitters, CLUSTER.submitters);
  assert.notEqual(a.submitters[0], CLUSTER.submitters[0]);
  a.namespaces.push('evil');
  a.submitters[0].name = 'mallory';
  a.submitters[2].namespace = 'payments';
  assert.deepEqual(CLUSTER.namespaces, ['apps', 'payments', 'sandbox']);
  assert.equal(CLUSTER.submitters[0].name, 'alice');
  assert.equal(CLUSTER.submitters[2].namespace, 'apps');
  const b = clusterFor();
  assert.deepEqual(b.namespaces, ['apps', 'payments', 'sandbox']);
  assert.equal(b.submitters[0].name, 'alice');
  assert.equal(b.submitters[2].namespace, 'apps');
});

test('cluster：validateCluster 拒绝非法集群（ManifestError）', () => {
  assert.equal(validateCluster(clusterFor()), true);
  assert.throws(() => validateCluster(null), ManifestError);
  assert.throws(() => validateCluster([]), ManifestError);
  assert.throws(() => validateCluster({ namespaces: [], submitters: CLUSTER.submitters }), /namespaces 必须是非空字符串数组/);
  assert.throws(() => validateCluster({ namespaces: ['apps'], submitters: [] }), /submitters 必须是非空数组/);
  assert.throws(() => validateCluster({ namespaces: ['apps'], submitters: ['alice'] }), /submitter 必须是 JSON 对象/);
  assert.throws(() => validateCluster({ namespaces: ['apps'], submitters: [{ kind: 'User', name: 'alice' }] }), /submitter\.ref 必须是非空字符串/);
  assert.throws(() => validateCluster({ namespaces: ['apps'], submitters: [{ ref: 'alice', kind: 'Group', name: 'alice' }] }), /submitter\.kind 必须是 User \/ ServiceAccount/);
  assert.throws(() => validateCluster({ namespaces: ['apps'], submitters: [{ ref: 'alice', kind: 'User', name: '' }] }), /submitter\.name 必须是非空字符串/);
  assert.throws(() => validateCluster({ namespaces: ['apps'], submitters: [{ ref: 'alice', kind: 'User', name: 'alice' }, { ref: 'alice', kind: 'User', name: 'alice' }] }), /submitter\.ref 重复：alice/);
  assert.throws(() => validateCluster({ namespaces: ['apps'], submitters: [{ ref: 'user:alice', kind: 'User', name: 'alice' }] }), /User 的 ref 必须是用户名本身/);
  assert.throws(() => validateCluster({ namespaces: ['apps'], submitters: [{ ref: 'sa:apps:ci', kind: 'ServiceAccount', name: 'ci' }] }), /ServiceAccount 类型的 submitter 必须有 namespace/);
  assert.throws(() => validateCluster({ namespaces: ['apps'], submitters: [{ ref: 'system:serviceaccount:payments:ci', kind: 'ServiceAccount', namespace: 'payments', name: 'ci' }] }), /namespace 不在规范准入环境的命名空间里/);
  assert.throws(() => validateCluster({ namespaces: ['apps'], submitters: [{ ref: 'system:serviceaccount:apps:ci', kind: 'ServiceAccount', namespace: 'apps', name: 'runner' }] }), /ServiceAccount 的 ref 必须是 system:serviceaccount:apps:runner/);
  // 合法的最小集群（ref / namespace / name 三者一致）通过校验
  assert.equal(validateCluster({ namespaces: ['apps'], submitters: [{ ref: 'system:serviceaccount:apps:ci', kind: 'ServiceAccount', namespace: 'apps', name: 'ci' }] }), true);
});

test('cluster：resolveSubmitter 解析提交者，未知引用抛 ScenarioError', () => {
  const env = clusterFor();
  assert.deepEqual(resolveSubmitter(env, 'alice'), {
    ref: 'alice', kind: 'User', name: 'alice', label: '应用开发者（apps 命名空间的常规提交者）',
  });
  const sa = resolveSubmitter(env, 'system:serviceaccount:apps:ci-runner');
  assert.equal(sa.kind, 'ServiceAccount');
  assert.equal(sa.namespace, 'apps');
  const copy = resolveSubmitter(env, 'break-glass');
  copy.name = 'x';
  assert.equal(env.submitters[1].name, 'break-glass');
  assert.throws(() => resolveSubmitter(env, 'bob'), ScenarioError);
  assert.throws(() => resolveSubmitter(env, 'bob'), /规范准入环境里没有提交者 bob（可用：alice、break-glass、system:serviceaccount:apps:ci-runner、system:serviceaccount:apps:deployer）/);
  assert.throws(() => resolveSubmitter(env, 'user:alice'), ScenarioError);
});

test('cluster：hasNamespace 判断命名空间是否登记', () => {
  const env = clusterFor();
  assert.equal(hasNamespace(env, 'apps'), true);
  assert.equal(hasNamespace(env, 'payments'), true);
  assert.equal(hasNamespace(env, 'sandbox'), true);
  assert.equal(hasNamespace(env, 'kube-system'), false);
  assert.equal(hasNamespace(env, 'APPS'), false);
  assert.equal(hasNamespace({ namespaces: [] }, 'apps'), false);
});
