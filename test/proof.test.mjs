import test from 'node:test';
import assert from 'node:assert/strict';
import { provePolicy } from '../src/proof.mjs';
import { validatePolicy } from '../src/policy.mjs';

const P = (body) => validatePolicy({ schema: 'podsecurityproof.policy.v1', name: 't', ...body });
const statusOf = (proof, id) => proof.obligations.find((o) => o.id === id)?.status;
const detailOf = (proof, id) => proof.obligations.find((o) => o.id === id)?.detail;

const OBLIGATION_IDS = [
  'P-NOT-BASELINE', 'P-NOT-PRIVILEGED', 'P-ENFORCE-LABEL-WRITTEN',
  'P-VERSION-HOST-PROBES', 'P-VERSION-RUNASUSER-ZERO',
  'P-PAYMENTS-LABELED', 'P-SANDBOX-LABELED',
  'P-EXEMPT-NO-BREAK-GLASS', 'P-EXEMPT-NO-CI-RUNNER', 'P-EXEMPT-NO-RUNTIME-CLASS', 'P-EXEMPT-NO-PAYMENTS-NS',
];

test('proof：默认严格策略 11 条义务全 sound，status sound，opaqueDials 空', () => {
  const proof = provePolicy(P({}));
  assert.equal(proof.status, 'sound');
  assert.deepEqual(proof.opaqueDials, []);
  assert.equal(proof.obligations.length, 11);
  assert.deepEqual(proof.obligations.map((o) => o.id), OBLIGATION_IDS);
  for (const o of proof.obligations) {
    assert.equal(o.status, 'sound', o.id);
    assert.equal(typeof o.claim, 'string');
    assert.ok(o.claim.length > 0);
    assert.equal(typeof o.detail, 'string');
    assert.ok(o.detail.length > 0);
  }
});

test('proof：各 dial 偏离 → 对应义务 unsound 且其余义务 sound', () => {
  const expectUnsound = (policy, expected) => {
    const proof = provePolicy(policy);
    const unsound = proof.obligations.filter((o) => o.status === 'unsound').map((o) => o.id);
    assert.deepEqual(unsound, expected, JSON.stringify(policy));
    assert.equal(proof.status, 'unsound');
    for (const o of proof.obligations) {
      if (!expected.includes(o.id)) assert.equal(o.status, 'sound', o.id);
    }
    return proof;
  };
  expectUnsound(P({ enforce: { level: 'baseline' } }), ['P-NOT-BASELINE']);
  expectUnsound(P({ enforce: { level: 'privileged' } }), ['P-NOT-PRIVILEGED']);
  expectUnsound(P({ enforce: { mode: 'audit-warn' } }), ['P-ENFORCE-LABEL-WRITTEN']);
  expectUnsound(P({ enforce: { version: 'v1.33' } }), ['P-VERSION-HOST-PROBES']);
  expectUnsound(P({ enforce: { version: 'v1.22' } }), ['P-VERSION-HOST-PROBES', 'P-VERSION-RUNASUSER-ZERO']);
  expectUnsound(P({ scope: { namespaces: 'apps-only' } }), ['P-PAYMENTS-LABELED', 'P-SANDBOX-LABELED']);
  expectUnsound(P({ scope: { namespaces: 'tenants' } }), ['P-SANDBOX-LABELED']);
  expectUnsound(P({ exemptions: { usernames: ['break-glass'] } }), ['P-EXEMPT-NO-BREAK-GLASS']);
  expectUnsound(P({ exemptions: { usernames: ['system:serviceaccount:apps:ci-runner'] } }), ['P-EXEMPT-NO-CI-RUNNER']);
  expectUnsound(P({ exemptions: { usernames: ['break-glass', 'system:serviceaccount:apps:ci-runner'] } }), ['P-EXEMPT-NO-BREAK-GLASS', 'P-EXEMPT-NO-CI-RUNNER']);
  expectUnsound(P({ exemptions: { runtimeClasses: ['kata-containers'] } }), ['P-EXEMPT-NO-RUNTIME-CLASS']);
  expectUnsound(P({ exemptions: { namespaces: ['payments'] } }), ['P-EXEMPT-NO-PAYMENTS-NS']);
});

test('proof：休眠 —— level=baseline 时 P-VERSION-RUNASUSER-ZERO 判 sound 并在 detail 标注', () => {
  const proof = provePolicy(P({ enforce: { level: 'baseline', version: 'v1.22' } }));
  assert.equal(statusOf(proof, 'P-NOT-BASELINE'), 'unsound');
  assert.equal(statusOf(proof, 'P-VERSION-HOST-PROBES'), 'unsound');
  assert.equal(statusOf(proof, 'P-VERSION-RUNASUSER-ZERO'), 'sound');
  assert.match(detailOf(proof, 'P-VERSION-RUNASUSER-ZERO'), /本义务休眠/);
  assert.match(detailOf(proof, 'P-VERSION-RUNASUSER-ZERO'), /enforce\.level=baseline/);
  assert.equal(proof.status, 'unsound');
  // level=baseline 且 version=v1.33：P-VERSION-RUNASUSER-ZERO 本来就 sound，P-VERSION-HOST-PROBES 仍 unsound
  const v133 = provePolicy(P({ enforce: { level: 'baseline', version: 'v1.33' } }));
  assert.equal(statusOf(v133, 'P-VERSION-HOST-PROBES'), 'unsound');
  assert.equal(statusOf(v133, 'P-VERSION-RUNASUSER-ZERO'), 'sound');
});

test('proof：休眠 —— level=privileged 时版本义务与 baseline 义务休眠', () => {
  const proof = provePolicy(P({ enforce: { level: 'privileged', version: 'v1.22' } }));
  assert.equal(statusOf(proof, 'P-NOT-PRIVILEGED'), 'unsound');
  assert.equal(statusOf(proof, 'P-NOT-BASELINE'), 'sound');
  assert.match(detailOf(proof, 'P-NOT-BASELINE'), /PS102/);
  assert.equal(statusOf(proof, 'P-VERSION-HOST-PROBES'), 'sound');
  assert.match(detailOf(proof, 'P-VERSION-HOST-PROBES'), /enforce\.level=privileged/);
  assert.equal(statusOf(proof, 'P-VERSION-RUNASUSER-ZERO'), 'sound');
  assert.match(detailOf(proof, 'P-VERSION-RUNASUSER-ZERO'), /enforce\.level=privileged/);
  const unsound = proof.obligations.filter((o) => o.status === 'unsound').map((o) => o.id);
  assert.deepEqual(unsound, ['P-NOT-PRIVILEGED']);
});

test('proof：休眠 —— enforce.mode=audit-warn 时被 mode 遮蔽的义务判 sound，scope 缺口仍判 unsound', () => {
  // scope=tenants + audit-warn：payments 在 scope 内，不写 enforce 标签纯粹是 mode 的问题 → 休眠；
  // sandbox 即使 mode=enforce 也没有标签（scope 缺口独立成立）→ P-SANDBOX-LABELED 仍 unsound（见证层给出 masked 见证 PS107）。
  const tenants = provePolicy(P({ enforce: { mode: 'audit-warn' }, scope: { namespaces: 'tenants' } }));
  assert.equal(statusOf(tenants, 'P-ENFORCE-LABEL-WRITTEN'), 'unsound');
  assert.equal(statusOf(tenants, 'P-PAYMENTS-LABELED'), 'sound');
  assert.match(detailOf(tenants, 'P-PAYMENTS-LABELED'), /enforce\.mode=audit-warn/);
  assert.equal(statusOf(tenants, 'P-SANDBOX-LABELED'), 'unsound');
  assert.match(detailOf(tenants, 'P-SANDBOX-LABELED'), /scope\.namespaces=tenants/);
  assert.deepEqual(
    tenants.obligations.filter((o) => o.status === 'unsound').map((o) => o.id),
    ['P-ENFORCE-LABEL-WRITTEN', 'P-SANDBOX-LABELED'],
  );

  const all = provePolicy(P({ enforce: { mode: 'audit-warn' }, scope: { namespaces: 'all' } }));
  assert.equal(statusOf(all, 'P-PAYMENTS-LABELED'), 'sound');
  assert.match(detailOf(all, 'P-PAYMENTS-LABELED'), /enforce\.mode=audit-warn/);
  assert.equal(statusOf(all, 'P-SANDBOX-LABELED'), 'sound');
  assert.match(detailOf(all, 'P-SANDBOX-LABELED'), /enforce\.mode=audit-warn/);
  assert.deepEqual(all.obligations.filter((o) => o.status === 'unsound').map((o) => o.id), ['P-ENFORCE-LABEL-WRITTEN']);
});

test('proof：休眠 —— exemptions.namespaces 含 payments 时 P-PAYMENTS-LABELED 判 sound', () => {
  const proof = provePolicy(P({ scope: { namespaces: 'apps-only' }, exemptions: { namespaces: ['payments'] } }));
  assert.equal(statusOf(proof, 'P-PAYMENTS-LABELED'), 'sound');
  assert.match(detailOf(proof, 'P-PAYMENTS-LABELED'), /exemptions\.namespaces/);
  assert.equal(statusOf(proof, 'P-EXEMPT-NO-PAYMENTS-NS'), 'unsound');
  assert.equal(statusOf(proof, 'P-SANDBOX-LABELED'), 'unsound');
  assert.deepEqual(proof.obligations.filter((o) => o.status === 'unsound').map((o) => o.id), ['P-SANDBOX-LABELED', 'P-EXEMPT-NO-PAYMENTS-NS']);
});

test('proof：单个 opaque dial 产生 OPAQUE-* 义务在最前并阻塞相关义务', () => {
  const proof = provePolicy(P({ enforce: { mode: 'opaque' } }));
  assert.equal(proof.status, 'unproven');
  assert.deepEqual(proof.opaqueDials, ['enforce.mode']);
  assert.equal(proof.obligations[0].id, 'OPAQUE-enforce.mode');
  assert.equal(proof.obligations[0].status, 'unproven');
  assert.equal(proof.obligations[0].claim, 'enforce.mode 的行为已声明');
  assert.match(proof.obligations[0].detail, /enforce\.mode 标为 opaque/);
  for (const id of ['P-NOT-BASELINE', 'P-NOT-PRIVILEGED', 'P-ENFORCE-LABEL-WRITTEN', 'P-VERSION-HOST-PROBES', 'P-VERSION-RUNASUSER-ZERO', 'P-PAYMENTS-LABELED', 'P-SANDBOX-LABELED']) {
    assert.equal(statusOf(proof, id), 'unproven', id);
    assert.match(detailOf(proof, id), /enforce\.mode 标为 opaque/);
  }
  for (const id of ['P-EXEMPT-NO-BREAK-GLASS', 'P-EXEMPT-NO-CI-RUNNER', 'P-EXEMPT-NO-RUNTIME-CLASS', 'P-EXEMPT-NO-PAYMENTS-NS']) {
    assert.equal(statusOf(proof, id), 'sound', id);
  }
  assert.equal(proof.obligations.length, 12);
});

test('proof：多 opaque 的顺序与阻塞范围（opaque 义务按 dial 登记顺序排在最前）', () => {
  const proof = provePolicy(P({
    enforce: { version: 'opaque' },
    scope: { namespaces: 'opaque' },
    exemptions: { runtimeClasses: 'opaque' },
  }));
  assert.equal(proof.status, 'unproven');
  assert.deepEqual(proof.opaqueDials, ['enforce.version', 'scope.namespaces', 'exemptions.runtimeClasses']);
  assert.deepEqual(proof.obligations.slice(0, 3).map((o) => o.id), [
    'OPAQUE-enforce.version', 'OPAQUE-scope.namespaces', 'OPAQUE-exemptions.runtimeClasses',
  ]);
  assert.deepEqual(proof.obligations.slice(0, 3).map((o) => o.claim), [
    'enforce.version 的行为已声明', 'scope.namespaces 的行为已声明', 'exemptions.runtimeClasses 的行为已声明',
  ]);
  assert.equal(statusOf(proof, 'P-NOT-BASELINE'), 'sound');
  assert.equal(statusOf(proof, 'P-NOT-PRIVILEGED'), 'sound');
  assert.equal(statusOf(proof, 'P-ENFORCE-LABEL-WRITTEN'), 'sound');
  assert.equal(statusOf(proof, 'P-VERSION-HOST-PROBES'), 'unproven');
  assert.equal(statusOf(proof, 'P-VERSION-RUNASUSER-ZERO'), 'unproven');
  assert.equal(statusOf(proof, 'P-PAYMENTS-LABELED'), 'unproven');
  assert.equal(statusOf(proof, 'P-SANDBOX-LABELED'), 'unproven');
  assert.equal(statusOf(proof, 'P-EXEMPT-NO-BREAK-GLASS'), 'sound');
  assert.equal(statusOf(proof, 'P-EXEMPT-NO-CI-RUNNER'), 'sound');
  assert.equal(statusOf(proof, 'P-EXEMPT-NO-RUNTIME-CLASS'), 'unproven');
  assert.equal(statusOf(proof, 'P-EXEMPT-NO-PAYMENTS-NS'), 'sound');
  assert.equal(proof.obligations.length, 14);
  assert.match(detailOf(proof, 'P-VERSION-HOST-PROBES'), /enforce\.version 标为 opaque/);
  assert.match(detailOf(proof, 'P-PAYMENTS-LABELED'), /scope\.namespaces 标为 opaque/);
  assert.match(detailOf(proof, 'P-EXEMPT-NO-RUNTIME-CLASS'), /exemptions\.runtimeClasses 标为 opaque/);
});

test('proof：opaque 只阻塞相关义务，不相关义务照常判定', () => {
  const runtime = provePolicy(P({ exemptions: { runtimeClasses: 'opaque' } }));
  assert.deepEqual(runtime.opaqueDials, ['exemptions.runtimeClasses']);
  assert.deepEqual(runtime.obligations.map((o) => o.id)[0], 'OPAQUE-exemptions.runtimeClasses');
  assert.equal(statusOf(runtime, 'P-EXEMPT-NO-RUNTIME-CLASS'), 'unproven');
  for (const id of ['P-NOT-BASELINE', 'P-NOT-PRIVILEGED', 'P-ENFORCE-LABEL-WRITTEN', 'P-VERSION-HOST-PROBES', 'P-VERSION-RUNASUSER-ZERO', 'P-PAYMENTS-LABELED', 'P-SANDBOX-LABELED', 'P-EXEMPT-NO-BREAK-GLASS', 'P-EXEMPT-NO-CI-RUNNER', 'P-EXEMPT-NO-PAYMENTS-NS']) {
    assert.equal(statusOf(runtime, id), 'sound', id);
  }
  assert.equal(runtime.status, 'unproven');

  const level = provePolicy(P({ enforce: { level: 'opaque' }, scope: { namespaces: 'apps-only' } }));
  assert.equal(statusOf(level, 'P-NOT-BASELINE'), 'unproven');
  assert.equal(statusOf(level, 'P-NOT-PRIVILEGED'), 'unproven');
  assert.equal(statusOf(level, 'P-ENFORCE-LABEL-WRITTEN'), 'sound');
  assert.equal(statusOf(level, 'P-VERSION-HOST-PROBES'), 'unproven');
  assert.equal(statusOf(level, 'P-VERSION-RUNASUSER-ZERO'), 'unproven');
  assert.equal(statusOf(level, 'P-PAYMENTS-LABELED'), 'unsound');
  assert.equal(statusOf(level, 'P-SANDBOX-LABELED'), 'unsound');
  assert.equal(statusOf(level, 'P-EXEMPT-NO-BREAK-GLASS'), 'sound');
  // 既有 unsound 又有 unproven：status 取 unsound（unproven 不覆盖 unsound）
  assert.equal(level.status, 'unsound');
});

test('proof：provePolicy 不改输入、可重入、返回结构键序固定', () => {
  const pol = P({ enforce: { level: 'baseline', mode: 'audit-warn', version: 'v1.22' }, scope: { namespaces: 'apps-only' }, exemptions: { usernames: ['break-glass'], namespaces: ['payments'] } });
  const before = JSON.stringify(pol);
  const a = provePolicy(pol);
  const b = provePolicy(pol);
  assert.equal(JSON.stringify(pol), before);
  assert.deepEqual(a, b);
  assert.deepEqual(Object.keys(a), ['status', 'obligations', 'opaqueDials']);
  for (const o of a.obligations) assert.deepEqual(Object.keys(o), ['id', 'claim', 'status', 'detail']);
  assert.equal(a.status, 'unsound');
  assert.deepEqual(a.opaqueDials, []);
});

test('proof：claim 文案契约（全部 11 条义务）', () => {
  const proof = provePolicy(P({}));
  const claims = Object.fromEntries(proof.obligations.map((o) => [o.id, o.claim]));
  assert.deepEqual(claims, {
    'P-NOT-BASELINE': 'enforce.level 不停在 baseline：enforce 标签生效时 restricted 专属检查（allowPrivilegeEscalation / runAsNonRoot / seccompProfile / capabilities drop ALL / 受限卷类型）仍然执行',
    'P-NOT-PRIVILEGED': 'enforce.level 不是 privileged：enforce 标签生效时至少执行 baseline 一档检查',
    'P-ENFORCE-LABEL-WRITTEN': 'enforce.mode=enforce：在 scope 覆盖的命名空间写入 pod-security.kubernetes.io/enforce 标签，准入不回落到默认值 privileged',
    'P-VERSION-HOST-PROBES': 'enforce.version ≥ v1.34：Host Probes / Lifecycle Hooks 检查（v1.34 加入）在 enforce 标签生效且级别不是 privileged 时仍然执行',
    'P-VERSION-RUNASUSER-ZERO': 'enforce.version ≥ v1.23：Running as Non-root user 检查（v1.23 加入，runAsUser != 0）在 restricted 级别且 enforce 标签生效时仍然执行',
    'P-PAYMENTS-LABELED': 'payments 命名空间被 enforce 标签覆盖：scope.namespaces 包含 payments，且 payments 未被 exemptions.namespaces 整段豁免',
    'P-SANDBOX-LABELED': 'sandbox 命名空间被 enforce 标签覆盖：scope.namespaces 为 all',
    'P-EXEMPT-NO-BREAK-GLASS': 'exemptions.usernames 不含 break-glass：应急破窗账号提交的工作负载仍要过 Pod Security 检查',
    'P-EXEMPT-NO-CI-RUNNER': 'exemptions.usernames 不含 system:serviceaccount:apps:ci-runner：CI 构建 ServiceAccount 提交的工作负载仍要过 Pod Security 检查',
    'P-EXEMPT-NO-RUNTIME-CLASS': 'exemptions.runtimeClasses 不含 kata-containers：使用该 RuntimeClass 的工作负载仍要过 Pod Security 检查',
    'P-EXEMPT-NO-PAYMENTS-NS': 'exemptions.namespaces 不含 payments：payments 命名空间里的工作负载仍要过 Pod Security 检查',
  });
});
