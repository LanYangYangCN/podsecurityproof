import test from 'node:test';
import assert from 'node:assert/strict';
import {
  LABEL_PREFIX, ENFORCE_LABEL, ENFORCE_VERSION_LABEL, AUDIT_LABEL, AUDIT_VERSION_LABEL, WARN_LABEL, WARN_VERSION_LABEL,
  ADMISSION_CONFIG_API_VERSION, SCOPE_NAMESPACES, renderPsa, renderedNamespaceCount, renderedLabelCount, renderedExemptionCount,
} from '../src/render.mjs';
import { validatePolicy } from '../src/policy.mjs';
import { CLUSTER } from '../src/cluster.mjs';

const P = (body) => validatePolicy({ schema: 'podsecurityproof.policy.v1', name: 't', ...body });

test('render：标签常量固定（pod-security.kubernetes.io/ 前缀六个标签）', () => {
  assert.equal(LABEL_PREFIX, 'pod-security.kubernetes.io/');
  assert.equal(ENFORCE_LABEL, 'pod-security.kubernetes.io/enforce');
  assert.equal(ENFORCE_VERSION_LABEL, 'pod-security.kubernetes.io/enforce-version');
  assert.equal(AUDIT_LABEL, 'pod-security.kubernetes.io/audit');
  assert.equal(AUDIT_VERSION_LABEL, 'pod-security.kubernetes.io/audit-version');
  assert.equal(WARN_LABEL, 'pod-security.kubernetes.io/warn');
  assert.equal(WARN_VERSION_LABEL, 'pod-security.kubernetes.io/warn-version');
  assert.equal(ADMISSION_CONFIG_API_VERSION, 'pod-security.admission.config.k8s.io/v1');
});

test('render：SCOPE_NAMESPACES 三种范围', () => {
  assert.deepEqual(SCOPE_NAMESPACES, {
    all: ['apps', 'payments', 'sandbox'],
    tenants: ['apps', 'payments'],
    'apps-only': ['apps'],
  });
  assert.deepEqual(SCOPE_NAMESPACES.all, CLUSTER.namespaces);
});

test('render：默认严格策略渲染 —— 3 个命名空间各 6 个标签、豁免为空', () => {
  const psa = renderPsa(P({}));
  assert.equal(psa.namespaces.length, 3);
  assert.deepEqual(psa.namespaces.map((n) => n.name), ['apps', 'payments', 'sandbox']);
  for (const ns of psa.namespaces) {
    assert.deepEqual(Object.keys(ns.labels), [
      ENFORCE_LABEL, ENFORCE_VERSION_LABEL, AUDIT_LABEL, AUDIT_VERSION_LABEL, WARN_LABEL, WARN_VERSION_LABEL,
    ]);
    assert.equal(ns.labels[ENFORCE_LABEL], 'restricted');
    assert.equal(ns.labels[ENFORCE_VERSION_LABEL], 'v1.34');
    assert.equal(ns.labels[AUDIT_LABEL], 'restricted');
    assert.equal(ns.labels[AUDIT_VERSION_LABEL], 'v1.34');
    assert.equal(ns.labels[WARN_LABEL], 'restricted');
    assert.equal(ns.labels[WARN_VERSION_LABEL], 'v1.34');
  }
  assert.deepEqual(psa.admissionConfiguration, {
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
    exemptions: { usernames: [], runtimeClasses: [], namespaces: [] },
  });
});

test('render：各 dial 偏离映射到标签与 AdmissionConfiguration', () => {
  const baseline = renderPsa(P({ enforce: { level: 'baseline', version: 'v1.33' } }));
  for (const ns of baseline.namespaces) {
    assert.equal(ns.labels[ENFORCE_LABEL], 'baseline');
    assert.equal(ns.labels[ENFORCE_VERSION_LABEL], 'v1.33');
    assert.equal(ns.labels[AUDIT_LABEL], 'baseline');
  }

  const auditWarn = renderPsa(P({ enforce: { mode: 'audit-warn' } }));
  for (const ns of auditWarn.namespaces) {
    assert.equal(ENFORCE_LABEL in ns.labels, false);
    assert.equal(ENFORCE_VERSION_LABEL in ns.labels, false);
    assert.deepEqual(Object.keys(ns.labels), [AUDIT_LABEL, AUDIT_VERSION_LABEL, WARN_LABEL, WARN_VERSION_LABEL]);
    assert.equal(ns.labels[AUDIT_LABEL], 'restricted');
    assert.equal(ns.labels[WARN_VERSION_LABEL], 'v1.34');
  }
  assert.equal(auditWarn.admissionConfiguration.defaults.enforce, 'privileged');

  const tenants = renderPsa(P({ scope: { namespaces: 'tenants' } }));
  assert.deepEqual(tenants.namespaces.map((n) => [n.name, Object.keys(n.labels).length]), [['apps', 6], ['payments', 6], ['sandbox', 0]]);
  assert.deepEqual(tenants.namespaces[2].labels, {});

  const appsOnly = renderPsa(P({ scope: { namespaces: 'apps-only' } }));
  assert.deepEqual(appsOnly.namespaces.map((n) => [n.name, Object.keys(n.labels).length]), [['apps', 6], ['payments', 0], ['sandbox', 0]]);
  assert.deepEqual(appsOnly.namespaces[1].labels, {});

  const exempt = renderPsa(P({
    exemptions: { usernames: ['break-glass', 'system:serviceaccount:apps:ci-runner'], runtimeClasses: ['kata-containers'], namespaces: ['payments'] },
  }));
  assert.deepEqual(exempt.admissionConfiguration.exemptions, {
    usernames: ['break-glass', 'system:serviceaccount:apps:ci-runner'],
    runtimeClasses: ['kata-containers'],
    namespaces: ['payments'],
  });
});

test('render：opaque 按默认值渲染，不修改策略', () => {
  const pol = P({ enforce: { level: 'opaque', mode: 'opaque', version: 'opaque' }, scope: { namespaces: 'opaque' }, exemptions: { usernames: 'opaque', runtimeClasses: 'opaque', namespaces: 'opaque' } });
  const before = JSON.stringify(pol);
  const psa = renderPsa(pol);
  assert.equal(JSON.stringify(pol), before);
  for (const ns of psa.namespaces) {
    assert.equal(ns.labels[ENFORCE_LABEL], 'restricted');
    assert.equal(ns.labels[ENFORCE_VERSION_LABEL], 'v1.34');
    assert.equal(Object.keys(ns.labels).length, 6);
  }
  assert.deepEqual(psa.admissionConfiguration.exemptions, { usernames: [], runtimeClasses: [], namespaces: [] });
  const partial = P({ enforce: { mode: 'opaque' } });
  assert.equal(renderPsa(partial).namespaces[0].labels[ENFORCE_LABEL], 'restricted');
  assert.deepEqual(renderPsa(P({ scope: { namespaces: 'opaque' } })).namespaces.map((n) => Object.keys(n.labels).length), [6, 6, 6]);
});

test('render：renderedNamespaceCount / renderedLabelCount / renderedExemptionCount 计数', () => {
  const strict = renderPsa(P({}));
  assert.equal(renderedNamespaceCount(strict), 3);
  assert.equal(renderedLabelCount(strict), 18);
  assert.equal(renderedExemptionCount(strict), 0);

  const auditWarn = renderPsa(P({ enforce: { mode: 'audit-warn' } }));
  assert.equal(renderedNamespaceCount(auditWarn), 3);
  assert.equal(renderedLabelCount(auditWarn), 12);
  assert.equal(renderedExemptionCount(auditWarn), 0);

  const appsOnly = renderPsa(P({ scope: { namespaces: 'apps-only' } }));
  assert.equal(renderedNamespaceCount(appsOnly), 3);
  assert.equal(renderedLabelCount(appsOnly), 6);
  assert.equal(renderedExemptionCount(appsOnly), 0);

  const exempt = renderPsa(P({
    exemptions: { usernames: ['break-glass'], runtimeClasses: ['kata-containers'], namespaces: ['payments'] },
  }));
  assert.equal(renderedExemptionCount(exempt), 3);
  const multi = renderPsa(P({
    exemptions: { usernames: ['break-glass', 'system:serviceaccount:apps:ci-runner'], runtimeClasses: ['kata-containers'], namespaces: ['payments'] },
  }));
  assert.equal(renderedExemptionCount(multi), 4);
});
