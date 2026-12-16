import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { validatePolicy, auditPolicy, PolicyError } from '../src/index.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const FIX = join(ROOT, 'examples', 'fixtures');
const ALL = readdirSync(FIX).filter((n) => n.endsWith('.json')).sort();
const VALID = ALL.filter((n) => !n.startsWith('invalid-'));
const INVALID = ALL.filter((n) => n.startsWith('invalid-'));
const rawOf = (name) => JSON.parse(readFileSync(join(FIX, name), 'utf8'));
const auditOf = (name) => auditPolicy(validatePolicy(rawOf(name)));

test('夹具矩阵：42 份夹具 = 23 合法 + 19 非法，文件名与 name 一致', () => {
  assert.equal(ALL.length, 42);
  assert.equal(VALID.length, 23);
  assert.equal(INVALID.length, 19);
  assert.deepEqual(VALID, [
    'dormant-runasuser-by-privileged.json', 'dormant-sandbox-by-exempt.json', 'dormant-version-v1-22-baseline.json',
    'masked-mode-by-privileged.json', 'masked-sandbox-by-mode.json', 'minimal.json', 'multi-bypass-all.json', 'multi-bypass.json',
    'ps101-baseline-level.json', 'ps102-privileged-level.json', 'ps103-audit-warn-mode.json', 'ps104-version-v1-33.json',
    'ps105-version-v1-22.json', 'ps106-scope-apps-only.json', 'ps107-scope-tenants.json', 'ps108-exempt-break-glass.json',
    'ps109-exempt-ci-runner.json', 'ps110-exempt-runtime-class.json', 'ps111-exempt-namespace-payments.json',
    'ps112-opaque-multi.json', 'ps112-opaque-single.json', 'sound-strict.json', 'unsafe-plus-opaque.json',
  ]);
  for (const f of VALID) {
    const raw = rawOf(f);
    assert.equal(raw.schema, 'podsecurityproof.policy.v1', f);
    assert.equal(raw.name, f.replace(/\.json$/, ''), f);
    const text = readFileSync(join(FIX, f), 'utf8');
    assert.ok(text.endsWith('\n'), f);
    assert.ok(!text.endsWith('\n\n'), f);
  }
  for (const f of INVALID) {
    assert.ok(!VALID.includes(f), f);
    assert.match(f, /^invalid-[a-z0-9-]+\.json$/);
  }
  // 两份严格 / 最小合法夹具都是 sound，0 见证 0 发现
  for (const f of ['minimal.json', 'sound-strict.json']) {
    const res = auditOf(f);
    assert.equal(res.verdict, 'sound', f);
    assert.equal(res.proof.status, 'sound', f);
    assert.deepEqual(res.findings, [], f);
    assert.deepEqual(res.witnesses, [], f);
    assert.deepEqual(res.opaqueDials, [], f);
    assert.equal(res.proof.obligations.length, 11, f);
    assert.deepEqual(res.proof.obligations.map((o) => o.status), Array(11).fill('sound'), f);
  }
});

test('夹具矩阵：单缺陷夹具 ps101..ps111 只命中对应规则码（ps105 连带 ps104、ps106 连带 ps107）', () => {
  const map = [
    ['ps101-baseline-level.json', ['PS101'], 'enforce.level', ['P-NOT-BASELINE']],
    ['ps102-privileged-level.json', ['PS102'], 'enforce.level', ['P-NOT-PRIVILEGED']],
    ['ps103-audit-warn-mode.json', ['PS103'], 'enforce.mode', ['P-ENFORCE-LABEL-WRITTEN']],
    ['ps104-version-v1-33.json', ['PS104'], 'enforce.version', ['P-VERSION-HOST-PROBES']],
    ['ps105-version-v1-22.json', ['PS104', 'PS105'], 'enforce.version', ['P-VERSION-HOST-PROBES', 'P-VERSION-RUNASUSER-ZERO']],
    ['ps106-scope-apps-only.json', ['PS106', 'PS107'], 'scope.namespaces', ['P-PAYMENTS-LABELED', 'P-SANDBOX-LABELED']],
    ['ps107-scope-tenants.json', ['PS107'], 'scope.namespaces', ['P-SANDBOX-LABELED']],
    ['ps108-exempt-break-glass.json', ['PS108'], 'exemptions.usernames', ['P-EXEMPT-NO-BREAK-GLASS']],
    ['ps109-exempt-ci-runner.json', ['PS109'], 'exemptions.usernames', ['P-EXEMPT-NO-CI-RUNNER']],
    ['ps110-exempt-runtime-class.json', ['PS110'], 'exemptions.runtimeClasses', ['P-EXEMPT-NO-RUNTIME-CLASS']],
    ['ps111-exempt-namespace-payments.json', ['PS111'], 'exemptions.namespaces', ['P-EXEMPT-NO-PAYMENTS-NS']],
  ];
  for (const [f, codes, rootDial, expectedUnsound] of map) {
    const res = auditOf(f);
    assert.equal(res.verdict, 'bypassable', f);
    assert.equal(res.proof.status, 'unsound', f);
    assert.deepEqual(res.findings.map((x) => x.code), codes, f);
    assert.deepEqual(res.witnesses.map((w) => w.code), codes, f);
    for (const x of res.findings) {
      assert.equal(x.subject, rootDial, `${f}/${x.code}`);
      assert.equal(x.witness.necessity, 'controlled', `${f}/${x.code}`);
      assert.equal(x.witness.allowed, true, `${f}/${x.code}`);
    }
    assert.deepEqual(res.opaqueDials, [], f);
    assert.equal(res.proof.obligations.filter((o) => o.status === 'unproven').length, 0, f);
    // 只有直接对应这些规则码的义务才是 unsound
    const unsound = res.proof.obligations.filter((o) => o.status === 'unsound').map((o) => o.id);
    assert.deepEqual(unsound, expectedUnsound, f);
  }
});

test('夹具矩阵：multi-bypass / multi-bypass-all 的发现码与必要性分布', () => {
  const a = auditOf('multi-bypass.json');
  assert.equal(a.verdict, 'bypassable');
  assert.deepEqual(a.findings.map((x) => x.code), ['PS101', 'PS104', 'PS107', 'PS108']);
  assert.deepEqual(a.findings.map((x) => x.witness.necessity), ['controlled', 'controlled', 'controlled', 'controlled']);
  assert.deepEqual(a.witnesses.map((w) => w.code), ['PS101', 'PS104', 'PS107', 'PS108']);
  const b = auditOf('multi-bypass-all.json');
  assert.equal(b.verdict, 'bypassable');
  assert.deepEqual(b.findings.map((x) => x.code), ['PS103', 'PS107', 'PS108', 'PS109', 'PS110', 'PS111']);
  const nec = Object.fromEntries(b.findings.map((x) => [x.code, x.witness.necessity]));
  assert.deepEqual(nec, {
    PS103: 'controlled', PS107: 'masked', PS108: 'masked', PS109: 'masked', PS110: 'masked', PS111: 'masked',
  });
  assert.equal(b.witnesses.length, 6);
  // PS101 / PS102 / PS104 / PS105 / PS106 被 mode=audit-warn 的 PS103 遮蔽或休眠吸收
  for (const code of ['PS101', 'PS102', 'PS104', 'PS105', 'PS106']) {
    assert.equal(b.findings.some((x) => x.code === code), false, code);
  }
});

test('夹具矩阵：masked-mode-by-privileged 的 PS103 被 level=privileged 遮蔽（masked）', () => {
  const res = auditOf('masked-mode-by-privileged.json');
  assert.equal(res.verdict, 'bypassable');
  assert.equal(res.proof.status, 'unsound');
  assert.deepEqual(res.findings.map((x) => x.code), ['PS103']);
  assert.deepEqual(res.witnesses.map((w) => w.code), ['PS103']);
  const w = res.witnesses[0].witness;
  assert.equal(w.necessity, 'masked');
  assert.equal(w.rootDial, 'enforce.mode');
  // 隔离后只剩 enforce.mode 偏离：level 回到默认 restricted，mode 保持 audit-warn
  assert.equal(w.config['enforce.level'], 'restricted');
  assert.equal(w.config['enforce.mode'], 'audit-warn');
  assert.equal(w.renderedLabels, 12);
  assert.deepEqual(res.proof.obligations.filter((o) => o.status === 'unsound').map((o) => o.id), ['P-ENFORCE-LABEL-WRITTEN']);
});

test('夹具矩阵：masked-sandbox-by-mode 的 PS103 controlled / PS107 masked', () => {
  const res = auditOf('masked-sandbox-by-mode.json');
  assert.equal(res.verdict, 'bypassable');
  assert.equal(res.proof.status, 'unsound');
  assert.deepEqual(res.findings.map((x) => x.code), ['PS103', 'PS107']);
  assert.deepEqual(res.witnesses.map((w) => w.code), ['PS103', 'PS107']);
  assert.equal(res.witnesses[0].witness.necessity, 'controlled');
  assert.equal(res.witnesses[0].witness.rootDial, 'enforce.mode');
  assert.equal(res.witnesses[0].witness.config['enforce.level'], 'restricted');
  assert.equal(res.witnesses[0].witness.config['scope.namespaces'], 'tenants');
  assert.equal(res.witnesses[0].witness.renderedLabels, 8);
  assert.equal(res.witnesses[1].witness.necessity, 'masked');
  assert.equal(res.witnesses[1].witness.rootDial, 'scope.namespaces');
  assert.equal(res.witnesses[1].witness.config['scope.namespaces'], 'tenants');
  assert.equal(res.witnesses[1].witness.config['enforce.mode'], 'enforce');
  assert.equal(res.witnesses[1].witness.renderedLabels, 12);
  // P-PAYMENTS-LABELED 休眠（payments 在 tenants 覆盖内，缺标签纯粹是 mode 的问题）；P-SANDBOX-LABELED 仍 unsound
  const obs = Object.fromEntries(res.proof.obligations.map((o) => [o.id, o.status]));
  assert.equal(obs['P-PAYMENTS-LABELED'], 'sound');
  assert.equal(obs['P-SANDBOX-LABELED'], 'unsound');
  assert.deepEqual(res.proof.obligations.filter((o) => o.status === 'unsound').map((o) => o.id), ['P-ENFORCE-LABEL-WRITTEN', 'P-SANDBOX-LABELED']);
});

test('夹具矩阵：休眠夹具 —— PS105 / PS104+PS105 / PS111 休眠，只命中上游规则码', () => {
  const a = auditOf('dormant-version-v1-22-baseline.json');
  assert.equal(a.verdict, 'bypassable');
  assert.equal(a.proof.status, 'unsound');
  assert.deepEqual(a.findings.map((x) => x.code), ['PS101', 'PS104']);
  assert.deepEqual(a.witnesses.map((w) => w.code), ['PS101', 'PS104']);
  const obsA = Object.fromEntries(a.proof.obligations.map((o) => [o.id, o.status]));
  assert.equal(obsA['P-NOT-BASELINE'], 'unsound');
  assert.equal(obsA['P-VERSION-HOST-PROBES'], 'unsound');
  assert.equal(obsA['P-VERSION-RUNASUSER-ZERO'], 'sound');
  assert.match(a.proof.obligations.find((o) => o.id === 'P-VERSION-RUNASUSER-ZERO').detail, /enforce\.level=baseline/);

  const b = auditOf('dormant-runasuser-by-privileged.json');
  assert.equal(b.verdict, 'bypassable');
  assert.deepEqual(b.findings.map((x) => x.code), ['PS102']);
  assert.deepEqual(b.witnesses.map((w) => w.code), ['PS102']);
  const obsB = Object.fromEntries(b.proof.obligations.map((o) => [o.id, o.status]));
  assert.equal(obsB['P-VERSION-HOST-PROBES'], 'sound');
  assert.equal(obsB['P-VERSION-RUNASUSER-ZERO'], 'sound');
  assert.match(b.proof.obligations.find((o) => o.id === 'P-VERSION-HOST-PROBES').detail, /enforce\.level=privileged/);
  assert.equal(b.proof.obligations.filter((o) => o.status === 'unsound').length, 1);

  const c = auditOf('dormant-sandbox-by-exempt.json');
  assert.equal(c.verdict, 'bypassable');
  assert.deepEqual(c.findings.map((x) => x.code), ['PS107', 'PS111']);
  assert.deepEqual(c.findings.map((x) => x.witness.necessity), ['controlled', 'masked']);
  const obsC = Object.fromEntries(c.proof.obligations.map((o) => [o.id, o.status]));
  assert.equal(obsC['P-PAYMENTS-LABELED'], 'sound');
  assert.match(c.proof.obligations.find((o) => o.id === 'P-PAYMENTS-LABELED').detail, /exemptions\.namespaces/);
  assert.equal(obsC['P-EXEMPT-NO-PAYMENTS-NS'], 'unsound');
});

test('夹具矩阵：opaque 夹具（ps112-opaque-*）只命中 PS112 且 unproven', () => {
  const cases = [
    ['ps112-opaque-single.json', ['enforce.mode'], ['OPAQUE-enforce.mode']],
    ['ps112-opaque-multi.json', ['enforce.version', 'exemptions.runtimeClasses'], ['OPAQUE-enforce.version', 'OPAQUE-exemptions.runtimeClasses']],
  ];
  for (const [f, opaque, obIds] of cases) {
    const res = auditOf(f);
    assert.equal(res.verdict, 'unproven', f);
    assert.equal(res.proof.status, 'unproven', f);
    assert.deepEqual(res.opaqueDials, opaque, f);
    assert.deepEqual(res.findings.map((x) => x.code), ['PS112'], f);
    assert.equal(res.findings[0].message, `策略声明了模型外行为：${opaque.join('、')}`, f);
    assert.equal('witness' in res.findings[0], false, f);
    assert.deepEqual(res.witnesses, [], f);
    assert.deepEqual(res.proof.obligations.slice(0, opaque.length).map((o) => o.id), obIds, f);
    assert.ok(res.proof.obligations.slice(0, opaque.length).every((o) => o.status === 'unproven'), f);
    assert.equal(res.proof.obligations.length, 11 + opaque.length, f);
    assert.equal(res.proof.obligations.filter((o) => o.status === 'unsound').length, 0, f);
  }
});

test('夹具矩阵：unsafe-plus-opaque 结论 bypassable 且发现 PS106 / PS107 / PS112', () => {
  const res = auditOf('unsafe-plus-opaque.json');
  assert.equal(res.verdict, 'bypassable');
  assert.equal(res.proof.status, 'unsound');
  assert.deepEqual(res.findings.map((x) => x.code), ['PS106', 'PS107', 'PS112']);
  assert.deepEqual(res.witnesses.map((w) => w.code), ['PS106', 'PS107']);
  assert.deepEqual(res.opaqueDials, ['enforce.level']);
  assert.equal(res.findings[0].subject, 'scope.namespaces');
  assert.equal(res.findings[1].subject, 'scope.namespaces');
  assert.equal(res.findings[2].subject, 'policy');
  assert.equal(res.findings[2].message, '策略声明了模型外行为：enforce.level');
  const obs = Object.fromEntries(res.proof.obligations.map((o) => [o.id, o.status]));
  assert.equal(obs['OPAQUE-enforce.level'], 'unproven');
  assert.equal(obs['P-NOT-BASELINE'], 'unproven');
  assert.equal(obs['P-NOT-PRIVILEGED'], 'unproven');
  assert.equal(obs['P-PAYMENTS-LABELED'], 'unsound');
  assert.equal(obs['P-SANDBOX-LABELED'], 'unsound');
  assert.equal(obs['P-ENFORCE-LABEL-WRITTEN'], 'sound');
  assert.equal(obs['P-EXEMPT-NO-BREAK-GLASS'], 'sound');
});

test('夹具矩阵：非法夹具全部抛 PolicyError（坏 JSON 由 JSON.parse 抛 SyntaxError）', () => {
  const expectMsg = {
    'invalid-enum-type.json': 'enforce.mode 必须是 enforce / audit-warn 或 "opaque"（收到 1）',
    'invalid-enum-value.json': 'enforce.level 必须是 restricted / baseline / privileged 或 "opaque"（收到 "strict"）',
    'invalid-list-duplicate.json': 'exemptions.usernames 出现重复项："break-glass"',
    'invalid-list-item-type.json': 'exemptions.namespaces 的取值必须来自 payments 或 "opaque"（收到 1）',
    'invalid-list-item.json': 'exemptions.runtimeClasses 的取值必须来自 kata-containers 或 "opaque"（收到 "gvisor"）',
    'invalid-list-type.json': 'exemptions.usernames 必须是字符串数组或 "opaque"（收到 "break-glass"）',
    'invalid-name-empty.json': 'name 必须是非空字符串',
    'invalid-name-type.json': 'name 必须是非空字符串',
    'invalid-null.json': '策略必须是 JSON 对象',
    'invalid-opaque-list-typo.json': 'exemptions.runtimeClasses 必须是字符串数组或 "opaque"（收到 "opaque2"）',
    'invalid-opaque-typo.json': 'enforce.level 必须是 restricted / baseline / privileged 或 "opaque"（收到 "opqaue"）',
    'invalid-schema.json': 'schema 必须是 "podsecurityproof.policy.v1"（收到 "podsecurityproof.policy.v2"）',
    'invalid-scope-enum.json': 'scope.namespaces 必须是 all / tenants / apps-only 或 "opaque"（收到 "team"）',
    'invalid-section-type.json': 'enforce 必须是 JSON 对象',
    'invalid-top-level-array.json': '策略必须是 JSON 对象',
    'invalid-unknown-section-field.json': 'enforce 里不认识的字段：mode2',
    'invalid-unknown-top.json': '策略里不认识的字段：team',
    'invalid-version-enum.json': 'enforce.version 必须是 v1.34 / v1.33 / v1.22 或 "opaque"（收到 "latest"）',
  };
  assert.deepEqual(Object.keys(expectMsg).sort(), INVALID.filter((f) => f !== 'invalid-bad-json.json'));
  assert.throws(() => JSON.parse(readFileSync(join(FIX, 'invalid-bad-json.json'), 'utf8')), SyntaxError);
  for (const [f, msg] of Object.entries(expectMsg)) {
    const raw = rawOf(f);
    assert.throws(() => validatePolicy(raw), (e) => e instanceof PolicyError && e.message === msg, f);
  }
});
