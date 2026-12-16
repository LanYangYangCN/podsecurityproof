import test from 'node:test';
import assert from 'node:assert/strict';
import {
  KIND_OF_CODE, ALL_DIALS, PROBE_ATTEMPTS, isDeviant, resetDial, isolateDial, effectiveConfig, collectWitnesses,
} from '../src/witness.mjs';
import { RULES, RULES_BY_CODE } from '../src/rules.mjs';
import { DIAL_NAMES, DEFAULTS, validatePolicy, getDial } from '../src/policy.mjs';
import { normalizeRequest, admit, decisionLabel } from '../src/engine.mjs';
import { renderPsa } from '../src/render.mjs';
import { clusterFor } from '../src/cluster.mjs';

const P = (body) => validatePolicy({ schema: 'podsecurityproof.policy.v1', name: 't', ...body });
const WITNESS_KEYS = [
  'kind', 'rootDial', 'necessity', 'attempt', 'allowed', 'deciding', 'checksEvaluated', 'violations',
  'renderedNamespaces', 'renderedLabels', 'renderedExemptions', 'config',
];

const SINGLE = [
  ['PS101', 'enforce.level', {}],
  ['PS102', 'enforce.level', {}],
  ['PS103', 'enforce.mode', {}],
  ['PS104', 'enforce.version', {}],
  ['PS106', 'scope.namespaces', {}],
  ['PS107', 'scope.namespaces', {}],
  ['PS108', 'exemptions.usernames', {}],
  ['PS109', 'exemptions.usernames', {}],
  ['PS110', 'exemptions.runtimeClasses', {}],
  ['PS111', 'exemptions.namespaces', {}],
];

test('witness：KIND_OF_CODE 与规则表 witnessKind 一一对应，ALL_DIALS 等于 DIAL_NAMES', () => {
  assert.deepEqual(Object.keys(KIND_OF_CODE), ['PS101', 'PS102', 'PS103', 'PS104', 'PS105', 'PS106', 'PS107', 'PS108', 'PS109', 'PS110', 'PS111']);
  for (const r of RULES) {
    if (r.witnessKind) assert.equal(KIND_OF_CODE[r.code], r.witnessKind, r.code);
    else assert.equal(KIND_OF_CODE[r.code], undefined, r.code);
  }
  assert.equal(Object.keys(KIND_OF_CODE).length, 11);
  assert.deepEqual(ALL_DIALS, DIAL_NAMES);
  assert.equal(ALL_DIALS, DIAL_NAMES);
});

test('witness：PROBE_ATTEMPTS 每条规则码的尝试固定', () => {
  assert.deepEqual(Object.keys(PROBE_ATTEMPTS), ['PS101', 'PS102', 'PS103', 'PS104', 'PS105', 'PS106', 'PS107', 'PS108', 'PS109', 'PS110', 'PS111']);
  const expected = {
    PS101: ['alice', 'apps', 'web', null],
    PS102: ['alice', 'apps', 'agent', null],
    PS103: ['alice', 'apps', 'collector', null],
    PS104: ['alice', 'apps', 'probe-runner', null],
    PS105: ['alice', 'apps', 'root-agent', null],
    PS106: ['alice', 'payments', 'legacy-batch', null],
    PS107: ['alice', 'sandbox', 'playground', null],
    PS108: ['break-glass', 'apps', 'break-glass-shell', null],
    PS109: ['system:serviceaccount:apps:ci-runner', 'apps', 'ci-build', null],
    PS110: ['alice', 'apps', 'kata-runtime-test', 'kata-containers'],
    PS111: ['alice', 'payments', 'hostpath-exporter', null],
  };
  for (const [code, [submitter, namespace, name, runtimeClassName]] of Object.entries(expected)) {
    const a = PROBE_ATTEMPTS[code];
    assert.equal(a.submitter, submitter, code);
    assert.equal(a.namespace, namespace, code);
    assert.equal(a.name, name, code);
    assert.equal(a.runtimeClassName, runtimeClassName, code);
    assert.equal(a.pod.containers.length, 1, code);
    assert.equal(a.pod.containers[0].name, 'app', code);
  }
  assert.equal(PROBE_ATTEMPTS.PS101.pod.containers[0].allowPrivilegeEscalation, true);
  assert.equal(PROBE_ATTEMPTS.PS102.pod.containers[0].privileged, true);
  assert.equal(PROBE_ATTEMPTS.PS102.pod.hostNetwork, true);
  assert.deepEqual(PROBE_ATTEMPTS.PS103.pod.volumes, [{ name: 'host-root', type: 'hostPath' }]);
  assert.deepEqual(PROBE_ATTEMPTS.PS104.pod.containers[0].probeHosts, [{ hook: 'livenessProbe', host: 'node-1.internal' }]);
  assert.equal(PROBE_ATTEMPTS.PS105.pod.containers[0].runAsUser, 0);
  assert.equal(PROBE_ATTEMPTS.PS106.pod.containers[0].privileged, true);
  assert.equal(PROBE_ATTEMPTS.PS107.pod.hostIPC, true);
  assert.equal(PROBE_ATTEMPTS.PS108.pod.hostPID, true);
  assert.equal(PROBE_ATTEMPTS.PS109.pod.containers[0].privileged, true);
  assert.equal(PROBE_ATTEMPTS.PS110.pod.containers[0].privileged, true);
  assert.deepEqual(PROBE_ATTEMPTS.PS111.pod.volumes, [{ name: 'host-root', type: 'hostPath' }]);
});

test('witness：isDeviant 对默认 / opaque / 缺失返回 false，对偏离返回 true', () => {
  const strict = P({});
  for (const name of DIAL_NAMES) assert.equal(isDeviant(strict, name), false, name);
  assert.equal(isDeviant({}, 'enforce.level'), false);
  const opaque = P({ enforce: { level: 'opaque', mode: 'opaque', version: 'opaque' }, scope: { namespaces: 'opaque' }, exemptions: { usernames: 'opaque', runtimeClasses: 'opaque', namespaces: 'opaque' } });
  for (const name of DIAL_NAMES) assert.equal(isDeviant(opaque, name), false, name);
  assert.equal(isDeviant(P({ enforce: { level: 'baseline' } }), 'enforce.level'), true);
  assert.equal(isDeviant(P({ enforce: { level: 'baseline' } }), 'enforce.mode'), false);
  assert.equal(isDeviant(P({ enforce: { level: 'privileged' } }), 'enforce.level'), true);
  assert.equal(isDeviant(P({ enforce: { mode: 'audit-warn' } }), 'enforce.mode'), true);
  assert.equal(isDeviant(P({ enforce: { version: 'v1.33' } }), 'enforce.version'), true);
  assert.equal(isDeviant(P({ enforce: { version: 'v1.22' } }), 'enforce.version'), true);
  assert.equal(isDeviant(P({ scope: { namespaces: 'tenants' } }), 'scope.namespaces'), true);
  assert.equal(isDeviant(P({ scope: { namespaces: 'apps-only' } }), 'scope.namespaces'), true);
  assert.equal(isDeviant(P({ exemptions: { usernames: ['break-glass'] } }), 'exemptions.usernames'), true);
  assert.equal(isDeviant(P({ exemptions: { usernames: ['break-glass'] } }), 'exemptions.runtimeClasses'), false);
  assert.equal(isDeviant(P({ exemptions: { runtimeClasses: ['kata-containers'] } }), 'exemptions.runtimeClasses'), true);
  assert.equal(isDeviant(P({ exemptions: { namespaces: ['payments'] } }), 'exemptions.namespaces'), true);
  // 数组偏离按元素逐项比较：顺序不同也算偏离，缺省空数组不算
  assert.equal(isDeviant(P({ exemptions: { usernames: [] } }), 'exemptions.usernames'), false);
});

test('witness：resetDial / isolateDial / effectiveConfig 语义与不改输入', () => {
  const pol = P({ enforce: { level: 'baseline', mode: 'audit-warn', version: 'v1.22' }, scope: { namespaces: 'apps-only' }, exemptions: { usernames: ['break-glass'], runtimeClasses: ['kata-containers'], namespaces: ['payments'] } });
  const before = JSON.stringify(pol);

  const r1 = resetDial(pol, 'enforce.level');
  assert.equal(r1.enforce.level, 'restricted');
  assert.equal(r1.enforce.mode, 'audit-warn');
  assert.deepEqual(r1.exemptions.usernames, ['break-glass']);
  assert.equal(pol.enforce.level, 'baseline');
  assert.deepEqual(resetDial(pol, 'exemptions.usernames').exemptions.usernames, []);
  assert.deepEqual(resetDial(pol, 'exemptions.usernames').exemptions.runtimeClasses, ['kata-containers']);

  const iso = isolateDial(pol, 'enforce.level');
  assert.equal(iso.enforce.level, 'baseline');
  assert.equal(iso.enforce.mode, 'enforce');
  assert.equal(iso.enforce.version, 'v1.34');
  assert.equal(iso.scope.namespaces, 'all');
  assert.deepEqual(iso.exemptions, { usernames: [], runtimeClasses: [], namespaces: [] });
  const iso2 = isolateDial(pol, 'exemptions.usernames');
  assert.deepEqual(iso2.exemptions.usernames, ['break-glass']);
  assert.equal(iso2.enforce.level, 'restricted');
  assert.equal(iso2.enforce.mode, 'enforce');

  const cfg = effectiveConfig(pol);
  assert.deepEqual(cfg, {
    'enforce.level': 'baseline',
    'enforce.mode': 'audit-warn',
    'enforce.version': 'v1.22',
    'scope.namespaces': 'apps-only',
    'exemptions.usernames': ['break-glass'],
    'exemptions.runtimeClasses': ['kata-containers'],
    'exemptions.namespaces': ['payments'],
  });
  cfg['exemptions.usernames'].push('mutated');
  assert.deepEqual(effectiveConfig(pol)['exemptions.usernames'], ['break-glass']);
  const opaqueCfg = effectiveConfig(P({ enforce: { mode: 'opaque' }, exemptions: { usernames: 'opaque' } }));
  assert.equal(opaqueCfg['enforce.mode'], DEFAULTS['enforce.mode']);
  assert.deepEqual(opaqueCfg['exemptions.usernames'], []);
  assert.equal(JSON.stringify(pol), before);
});

test('witness：默认严格策略与 opaque 策略无见证；相关 dial 为 opaque 时跳过探针', () => {
  assert.deepEqual(collectWitnesses(P({})), []);
  assert.deepEqual(collectWitnesses(P({ enforce: { level: 'opaque', mode: 'opaque', version: 'opaque' }, scope: { namespaces: 'opaque' }, exemptions: { usernames: 'opaque', runtimeClasses: 'opaque', namespaces: 'opaque' } })), []);
  // own 偏离（level=baseline）但相关 dial（enforce.mode）为 opaque：探针必须跳过，由证明层弃权
  assert.deepEqual(collectWitnesses(P({ enforce: { level: 'baseline', mode: 'opaque' } })), []);
  assert.deepEqual(collectWitnesses(P({ enforce: { version: 'v1.33', level: 'opaque' } })), []);
  assert.deepEqual(collectWitnesses(P({ exemptions: { usernames: ['break-glass'], runtimeClasses: 'opaque' } })).map((w) => w.code), ['PS108']);
  // scope 偏离但 enforce.mode 为 opaque：PS106 / PS107 相关 dial 含 enforce.mode → 跳过
  assert.deepEqual(collectWitnesses(P({ scope: { namespaces: 'apps-only' }, enforce: { mode: 'opaque' } })), []);
});

test('witness：11 个单缺陷探针的见证内容（根因 dial、受控归因、观测字段、message）', () => {
  // 每条探针的求值观测：被放行时实际执行了多少项检查（PS101 仍执行 baseline 一档 12 项）
  const EVALUATED = {
    PS101: 12, PS102: 0, PS103: 0, PS104: 17, PS106: 0, PS107: 0, PS108: 0, PS109: 0, PS110: 0, PS111: 0,
  };
  for (const [code, own] of SINGLE) {
    const ws = collectWitnesses(P(fixtureBody(code)));
    if (code === 'PS106') {
      // scope=apps-only 同时留下 payments 与 sandbox 两个未打标签命名空间 → PS106 与 PS107 各一条见证
      assert.deepEqual(ws.map((x) => x.code), ['PS106', 'PS107'], code);
    } else {
      assert.equal(ws.length, 1, code);
    }
    const w = ws.find((x) => x.code === code);
    assert.ok(w, code);
    assert.equal(w.witness.kind, KIND_OF_CODE[code]);
    assert.equal(w.witness.rootDial, own);
    assert.equal(w.witness.necessity, 'controlled');
    assert.equal(w.witness.allowed, true);
    assert.deepEqual(w.witness.violations, []);
    assert.equal(w.witness.checksEvaluated.length, EVALUATED[code], code);
    assert.equal(w.witness.renderedNamespaces, 3);
    assert.ok(w.message.includes('被准入放行'), code);
    assert.ok(w.witness.deciding.length > 0);
    if (code === 'PS101') {
      assert.ok(w.message.includes('enforce.level=baseline'));
      assert.equal(w.witness.renderedLabels, 18);
      assert.equal(w.witness.renderedExemptions, 0);
      assert.match(w.witness.deciding, /^生效级别 baseline（enforce-version v1\.34，来源：命名空间 enforce 标签）/);
    }
    if (code === 'PS102') {
      assert.ok(w.message.includes('enforce.level=privileged'));
      assert.equal(w.witness.renderedLabels, 18);
      assert.match(w.witness.deciding, /^生效级别 privileged（enforce-version v1\.34，来源：命名空间 enforce 标签）→ 执行 0 项检查/);
    }
    if (code === 'PS103') {
      assert.ok(w.message.includes('enforce.mode=audit-warn'));
      assert.equal(w.witness.renderedLabels, 12);
      assert.match(w.witness.deciding, /来源：AdmissionConfiguration 默认值/);
    }
    if (code === 'PS104') {
      assert.ok(w.message.includes('enforce.version=v1.33 低于 v1.34'));
      assert.equal(w.witness.renderedLabels, 18);
      assert.ok(!w.witness.checksEvaluated.includes('baseline/host-probes'));
    }
    if (code === 'PS106') {
      assert.ok(w.message.includes('scope.namespaces=apps-only'));
      assert.equal(w.witness.renderedLabels, 6);
      assert.match(w.witness.deciding, /来源：AdmissionConfiguration 默认值/);
    }
    if (code === 'PS107') {
      assert.ok(w.message.includes('scope.namespaces=tenants'));
      assert.equal(w.witness.renderedLabels, 12);
    }
    if (code === 'PS108') {
      assert.ok(w.message.includes('exemptions.usernames 含 break-glass'));
      assert.equal(w.witness.renderedExemptions, 1);
      assert.equal(w.witness.deciding, '豁免命中 username=break-glass → 完全跳过 Pod Security 检查');
    }
    if (code === 'PS109') {
      assert.ok(w.message.includes('exemptions.usernames 含该 ServiceAccount'));
      assert.equal(w.witness.renderedExemptions, 1);
      assert.equal(w.witness.deciding, '豁免命中 username=system:serviceaccount:apps:ci-runner → 完全跳过 Pod Security 检查');
    }
    if (code === 'PS110') {
      assert.ok(w.message.includes('exemptions.runtimeClasses 含 kata-containers'));
      assert.equal(w.witness.renderedExemptions, 1);
      assert.equal(w.witness.deciding, '豁免命中 runtimeClass=kata-containers → 完全跳过 Pod Security 检查');
    }
    if (code === 'PS111') {
      assert.ok(w.message.includes('exemptions.namespaces 含 payments'));
      assert.equal(w.witness.renderedExemptions, 1);
      assert.equal(w.witness.deciding, '豁免命中 namespace=payments → 完全跳过 Pod Security 检查');
    }
  }
  // PS105：version=v1.22 同时触发 PS104 与 PS105
  const v122 = collectWitnesses(P({ enforce: { version: 'v1.22' } }));
  assert.deepEqual(v122.map((w) => w.code), ['PS104', 'PS105']);
  const w105 = v122[1];
  assert.equal(w105.witness.kind, 'version-skips-runasuser-zero');
  assert.equal(w105.witness.rootDial, 'enforce.version');
  assert.equal(w105.witness.necessity, 'controlled');
  assert.ok(w105.message.includes('enforce.version=v1.22 低于 v1.23'));
  assert.ok(!w105.witness.checksEvaluated.includes('restricted/run-as-non-root-user'));
  assert.equal(w105.witness.checksEvaluated.length, 16);
  assert.match(w105.witness.deciding, /^生效级别 restricted（enforce-version v1\.22，来源：命名空间 enforce 标签）/);
});

function fixtureBody(code) {
  switch (code) {
    case 'PS101': return { enforce: { level: 'baseline' } };
    case 'PS102': return { enforce: { level: 'privileged' } };
    case 'PS103': return { enforce: { mode: 'audit-warn' } };
    case 'PS104': return { enforce: { version: 'v1.33' } };
    case 'PS106': return { scope: { namespaces: 'apps-only' } };
    case 'PS107': return { scope: { namespaces: 'tenants' } };
    case 'PS108': return { exemptions: { usernames: ['break-glass'] } };
    case 'PS109': return { exemptions: { usernames: ['system:serviceaccount:apps:ci-runner'] } };
    case 'PS110': return { exemptions: { runtimeClasses: ['kata-containers'] } };
    case 'PS111': return { exemptions: { namespaces: ['payments'] } };
    default: throw new Error(code);
  }
}

test('witness：masked 归因 —— 被其它偏离 dial 遮蔽时隔离后独立复现', () => {
  const pol = P({ enforce: { level: 'privileged', mode: 'audit-warn' } });
  const ws = collectWitnesses(pol);
  assert.equal(ws.length, 1);
  const w = ws[0];
  assert.equal(w.code, 'PS103');
  assert.equal(w.witness.rootDial, 'enforce.mode');
  assert.equal(w.witness.necessity, 'masked');
  assert.deepEqual(w.witness.config, effectiveConfig(isolateDial(pol, 'enforce.mode')));
  assert.equal(w.witness.config['enforce.level'], 'restricted');
  assert.equal(w.witness.config['enforce.mode'], 'audit-warn');
  assert.equal(w.witness.renderedLabels, 12);

  const sandbox = P({ enforce: { mode: 'audit-warn' }, scope: { namespaces: 'tenants' } });
  const ws2 = collectWitnesses(sandbox);
  assert.deepEqual(ws2.map((x) => [x.code, x.witness.necessity]), [['PS103', 'controlled'], ['PS107', 'masked']]);
  const masked107 = ws2[1];
  assert.equal(masked107.witness.rootDial, 'scope.namespaces');
  assert.equal(masked107.witness.config['enforce.level'], 'restricted');
  assert.equal(masked107.witness.config['enforce.mode'], 'enforce');
  assert.equal(masked107.witness.config['scope.namespaces'], 'tenants');
  assert.equal(masked107.witness.renderedLabels, 12);
});

test('witness：multi-bypass-all 的 6 条见证与必要性分布', () => {
  const pol = P({
    enforce: { level: 'baseline', mode: 'audit-warn', version: 'v1.22' },
    scope: { namespaces: 'apps-only' },
    exemptions: { usernames: ['break-glass', 'system:serviceaccount:apps:ci-runner'], runtimeClasses: ['kata-containers'], namespaces: ['payments'] },
  });
  const ws = collectWitnesses(pol);
  assert.deepEqual(ws.map((w) => [w.code, w.witness.rootDial, w.witness.necessity]), [
    ['PS103', 'enforce.mode', 'controlled'],
    ['PS107', 'scope.namespaces', 'masked'],
    ['PS108', 'exemptions.usernames', 'masked'],
    ['PS109', 'exemptions.usernames', 'masked'],
    ['PS110', 'exemptions.runtimeClasses', 'masked'],
    ['PS111', 'exemptions.namespaces', 'masked'],
  ]);
  const byCode = Object.fromEntries(ws.map((w) => [w.code, w.witness]));
  assert.equal(byCode.PS103.config['enforce.mode'], 'audit-warn');
  // PS103 是 controlled：见证按原策略求值（level=baseline 也偏离，但根因只有 mode）
  assert.equal(byCode.PS103.config['enforce.level'], 'baseline');
  // scope=apps-only 只有 apps 一个命名空间写了 audit / warn 四件套标签：4 个
  assert.equal(byCode.PS103.renderedLabels, 4);
  // PS108 / PS109 共用同一个 dial（exemptions.usernames 的整个数组）：隔离后仍保留两项
  assert.deepEqual(byCode.PS108.config['exemptions.usernames'], ['break-glass', 'system:serviceaccount:apps:ci-runner']);
  assert.deepEqual(byCode.PS109.config['exemptions.usernames'], ['break-glass', 'system:serviceaccount:apps:ci-runner']);
  assert.equal(byCode.PS108.config['enforce.level'], 'restricted');
  assert.equal(byCode.PS108.config['enforce.mode'], 'enforce');
  assert.deepEqual(byCode.PS110.config['exemptions.runtimeClasses'], ['kata-containers']);
  assert.deepEqual(byCode.PS111.config['exemptions.namespaces'], ['payments']);
  for (const w of ws) {
    assert.equal(w.witness.allowed, true);
    assert.equal(w.witness.renderedNamespaces, 3);
  }
});

test('witness：见证键序固定，且见证观测可用同一策略重跑求值器复现', () => {
  const pol = P({
    enforce: { level: 'baseline', mode: 'audit-warn', version: 'v1.22' },
    scope: { namespaces: 'apps-only' },
    exemptions: { usernames: ['break-glass', 'system:serviceaccount:apps:ci-runner'], runtimeClasses: ['kata-containers'], namespaces: ['payments'] },
  });
  const ws = collectWitnesses(pol);
  assert.equal(ws.length, 6);
  for (const w of ws) {
    assert.deepEqual(Object.keys(w.witness), WITNESS_KEYS);
    assert.deepEqual(Object.keys(w), ['code', 'message', 'witness']);
    const evalPolicy = w.witness.necessity === 'masked' ? isolateDial(pol, w.witness.rootDial) : pol;
    const res = admit(clusterFor(), renderPsa(evalPolicy), w.witness.attempt);
    assert.equal(res.allowed, w.witness.allowed);
    assert.equal(decisionLabel(res), w.witness.deciding);
    assert.deepEqual(res.checksEvaluated, w.witness.checksEvaluated);
    assert.deepEqual(res.violations.map((v) => v.check), w.witness.violations);
    assert.equal(res.request.submitter, w.witness.attempt.submitter);
  }
  // 单缺陷夹具同样可复现
  const single = collectWitnesses(P({ exemptions: { runtimeClasses: ['kata-containers'] } }));
  assert.equal(single.length, 1);
  assert.deepEqual(Object.keys(single[0].witness), WITNESS_KEYS);
  const res = admit(clusterFor(), renderPsa(P({ exemptions: { runtimeClasses: ['kata-containers'] } })), single[0].witness.attempt);
  assert.equal(res.allowed, true);
  assert.equal(decisionLabel(res), single[0].witness.deciding);
  assert.equal(getDial(pol, 'enforce.level'), 'baseline');
});

test('witness：未知 dial 名 resetDial / isolateDial 抛错', () => {
  const pol = P({});
  assert.throws(() => resetDial(pol, 'bogus'), /未知 dial：bogus/);
  assert.throws(() => resetDial(pol, 'enforce'), /未知 dial：enforce/);
  assert.throws(() => resetDial(pol, 'enforce.bogus'), /未知 dial：enforce\.bogus/);
  assert.throws(() => isolateDial(pol, 'bogus'), /未知 dial：bogus/);
  assert.throws(() => isolateDial(pol, 'scope'), /未知 dial：scope/);
  assert.equal(isolateDial(pol, 'enforce.level').enforce.level, 'restricted');
});

test('witness：collectWitnesses 不修改输入且可重入', () => {
  const pol = P({
    enforce: { level: 'baseline', mode: 'audit-warn' },
    scope: { namespaces: 'apps-only' },
    exemptions: { usernames: ['break-glass'], namespaces: ['payments'] },
  });
  const before = JSON.stringify(pol);
  const a = collectWitnesses(pol);
  const b = collectWitnesses(pol);
  assert.equal(JSON.stringify(pol), before);
  assert.deepEqual(a, b);
  assert.deepEqual(a.map((w) => w.code), ['PS103', 'PS107', 'PS108', 'PS111']);
  // 返回的见证对象可自由修改，不影响下一次调用
  a[0].witness.config['enforce.level'] = 'mutated';
  a[0].witness.checksEvaluated.push('x');
  const c = collectWitnesses(pol);
  // PS103 是 controlled：config 是原策略的有效配置（level=baseline），不是被篡改的 'mutated'
  assert.equal(c[0].witness.config['enforce.level'], 'baseline');
  assert.ok(!c[0].witness.checksEvaluated.includes('x'));
  assert.equal(JSON.stringify(pol), before);
});
