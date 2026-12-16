import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  SCHEMA, validatePolicy, auditPolicy, crossCheck, collectWitnesses, provePolicy,
  OBLIGATION_CODES, CODE_TO_OBLIGATION, RULES, RULES_BY_CODE, RULE_ORDER, verdictFromFindings, exitCodeForVerdict, EXIT_CODES,
} from '../src/index.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const FIX = join(ROOT, 'examples', 'fixtures');
const pol = (extra = {}) => validatePolicy({ schema: SCHEMA, name: 't', ...extra });
const load = (name) => validatePolicy(JSON.parse(readFileSync(join(FIX, name), 'utf8')));
const VALID = readdirSync(FIX).filter((n) => n.endsWith('.json') && !n.startsWith('invalid-')).sort();
// 每个策略体 → 期望的规则码序列 + 根因 dial
const SINGLE = [
  ['PS101', { enforce: { level: 'baseline' } }, ['PS101'], 'enforce.level'],
  ['PS102', { enforce: { level: 'privileged' } }, ['PS102'], 'enforce.level'],
  ['PS103', { enforce: { mode: 'audit-warn' } }, ['PS103'], 'enforce.mode'],
  ['PS104', { enforce: { version: 'v1.33' } }, ['PS104'], 'enforce.version'],
  ['PS105', { enforce: { version: 'v1.22' } }, ['PS104', 'PS105'], 'enforce.version'],
  ['PS106', { scope: { namespaces: 'apps-only' } }, ['PS106', 'PS107'], 'scope.namespaces'],
  ['PS107', { scope: { namespaces: 'tenants' } }, ['PS107'], 'scope.namespaces'],
  ['PS108', { exemptions: { usernames: ['break-glass'] } }, ['PS108'], 'exemptions.usernames'],
  ['PS109', { exemptions: { usernames: ['system:serviceaccount:apps:ci-runner'] } }, ['PS109'], 'exemptions.usernames'],
  ['PS110', { exemptions: { runtimeClasses: ['kata-containers'] } }, ['PS110'], 'exemptions.runtimeClasses'],
  ['PS111', { exemptions: { namespaces: ['payments'] } }, ['PS111'], 'exemptions.namespaces'],
];

test('audit：OBLIGATION_CODES 与 CODE_TO_OBLIGATION 覆盖 11 条义务与 11 条规则码', () => {
  assert.deepEqual(Object.keys(OBLIGATION_CODES), [
    'P-NOT-BASELINE', 'P-NOT-PRIVILEGED', 'P-ENFORCE-LABEL-WRITTEN',
    'P-VERSION-HOST-PROBES', 'P-VERSION-RUNASUSER-ZERO',
    'P-PAYMENTS-LABELED', 'P-SANDBOX-LABELED',
    'P-EXEMPT-NO-BREAK-GLASS', 'P-EXEMPT-NO-CI-RUNNER', 'P-EXEMPT-NO-RUNTIME-CLASS', 'P-EXEMPT-NO-PAYMENTS-NS',
  ]);
  assert.deepEqual(Object.values(OBLIGATION_CODES).flat(), [
    'PS101', 'PS102', 'PS103', 'PS104', 'PS105', 'PS106', 'PS107', 'PS108', 'PS109', 'PS110', 'PS111',
  ]);
  assert.equal(Object.keys(CODE_TO_OBLIGATION).length, 11);
  for (const [obligation, codes] of Object.entries(OBLIGATION_CODES)) {
    assert.equal(codes.length, 1);
    assert.equal(CODE_TO_OBLIGATION[codes[0]], obligation);
  }
  assert.deepEqual(Object.keys(CODE_TO_OBLIGATION), [
    'PS101', 'PS102', 'PS103', 'PS104', 'PS105', 'PS106', 'PS107', 'PS108', 'PS109', 'PS110', 'PS111',
  ]);
});

test('audit：默认严格策略 —— sound，键序固定，0 见证 0 发现', () => {
  const res = auditPolicy(pol());
  assert.deepEqual(Object.keys(res), ['policy', 'proof', 'witnesses', 'findings', 'opaqueDials', 'verdict']);
  assert.deepEqual(Object.keys(res.proof), ['status', 'obligations']);
  assert.equal(res.policy, 't');
  assert.equal(res.verdict, 'sound');
  assert.equal(res.proof.status, 'sound');
  assert.equal(res.proof.obligations.length, 11);
  assert.deepEqual(res.witnesses, []);
  assert.deepEqual(res.findings, []);
  assert.deepEqual(res.opaqueDials, []);
  assert.equal(exitCodeForVerdict(res.verdict), EXIT_CODES.SOUND);
});

test('audit：单缺陷策略 —— bypassable，发现与见证一一对应，subject 等于根因 dial', () => {
  for (const [label, extra, codes, rootDial] of SINGLE) {
    const res = auditPolicy(pol(extra));
    assert.equal(res.verdict, 'bypassable', label);
    assert.equal(res.proof.status, 'unsound', label);
    assert.deepEqual(res.opaqueDials, [], label);
    assert.equal(res.witnesses.length, codes.length, label);
    assert.equal(res.findings.length, codes.length, label);
    assert.deepEqual(res.findings.map((f) => f.code), codes, label);
    assert.deepEqual(res.witnesses.map((w) => w.code), codes, label);
    for (const f of res.findings) {
      assert.deepEqual(Object.keys(f), ['code', 'layer', 'severity', 'title', 'subject', 'message', 'witness'], label);
      assert.equal(f.subject, rootDial, `${label}/${f.code}`);
      assert.equal(f.layer, RULES_BY_CODE.get(f.code).layer, f.code);
      assert.equal(f.severity, RULES_BY_CODE.get(f.code).severity, f.code);
      assert.equal(f.title, RULES_BY_CODE.get(f.code).title, f.code);
      const w = res.witnesses.find((x) => x.code === f.code);
      assert.equal(f.message, w.message, f.code);
      assert.equal(f.witness, w.witness, f.code);
      assert.equal(f.witness.rootDial, rootDial, f.code);
      assert.equal(f.witness.necessity, 'controlled', f.code);
    }
    assert.equal(exitCodeForVerdict(res.verdict), EXIT_CODES.BYPASSABLE, label);
  }
});

test('audit：multi-bypass —— 4 条发现按规则表顺序排列，全部 controlled', () => {
  const res = auditPolicy(load('multi-bypass.json'));
  assert.equal(res.verdict, 'bypassable');
  assert.equal(res.proof.status, 'unsound');
  assert.deepEqual(res.findings.map((f) => f.code), ['PS101', 'PS104', 'PS107', 'PS108']);
  assert.deepEqual(res.witnesses.map((w) => w.code), ['PS101', 'PS104', 'PS107', 'PS108']);
  assert.deepEqual(res.findings.map((f) => f.witness.necessity), ['controlled', 'controlled', 'controlled', 'controlled']);
  for (const f of res.findings) {
    assert.equal(f.subject, f.witness.rootDial, f.code);
    assert.equal(f.witness.allowed, true, f.code);
  }
  assert.deepEqual(res.findings.map((f) => f.subject), [
    'enforce.level', 'enforce.version', 'scope.namespaces', 'exemptions.usernames',
  ]);
  assert.deepEqual(res.opaqueDials, []);
});

test('audit：multi-bypass-all —— 6 条发现，PS103 controlled 其余 masked，PS101/102/104/105/106 休眠吸收', () => {
  const res = auditPolicy(load('multi-bypass-all.json'));
  assert.equal(res.verdict, 'bypassable');
  assert.equal(res.proof.status, 'unsound');
  assert.deepEqual(res.findings.map((f) => f.code), ['PS103', 'PS107', 'PS108', 'PS109', 'PS110', 'PS111']);
  const nec = Object.fromEntries(res.findings.map((f) => [f.code, f.witness.necessity]));
  assert.deepEqual(nec, {
    PS103: 'controlled', PS107: 'masked', PS108: 'masked', PS109: 'masked', PS110: 'masked', PS111: 'masked',
  });
  assert.equal(res.witnesses.length, 6);
  for (const code of ['PS101', 'PS102', 'PS104', 'PS105', 'PS106']) {
    assert.equal(res.findings.some((f) => f.code === code), false, code);
  }
  const w103 = res.findings.find((f) => f.code === 'PS103').witness;
  assert.equal(w103.config['enforce.level'], 'baseline');
  assert.equal(w103.config['enforce.mode'], 'audit-warn');
  assert.equal(w103.renderedLabels, 4);
  const w107 = res.findings.find((f) => f.code === 'PS107').witness;
  assert.equal(w107.config['scope.namespaces'], 'apps-only');
  assert.equal(w107.config['enforce.mode'], 'enforce');
  assert.equal(w107.config['enforce.level'], 'restricted');
  const w108 = res.findings.find((f) => f.code === 'PS108').witness;
  assert.deepEqual(w108.config['exemptions.usernames'], ['break-glass', 'system:serviceaccount:apps:ci-runner']);
  assert.deepEqual(res.proof.obligations.filter((o) => o.status !== 'sound').map((o) => o.id), [
    'P-ENFORCE-LABEL-WRITTEN', 'P-SANDBOX-LABELED', 'P-EXEMPT-NO-BREAK-GLASS',
    'P-EXEMPT-NO-CI-RUNNER', 'P-EXEMPT-NO-RUNTIME-CLASS', 'P-EXEMPT-NO-PAYMENTS-NS',
  ]);
});

test('audit：masked 夹具 —— masked-mode-by-privileged 与 masked-sandbox-by-mode', () => {
  const a = auditPolicy(load('masked-mode-by-privileged.json'));
  assert.equal(a.verdict, 'bypassable');
  assert.deepEqual(a.findings.map((f) => f.code), ['PS103']);
  assert.deepEqual(a.findings.map((f) => f.witness.necessity), ['masked']);
  assert.equal(a.findings[0].witness.rootDial, 'enforce.mode');
  assert.equal(a.findings[0].witness.renderedLabels, 12);
  assert.equal(a.findings[0].witness.config['enforce.level'], 'restricted');
  assert.equal(a.findings[0].witness.config['enforce.mode'], 'audit-warn');
  assert.deepEqual(a.proof.obligations.filter((o) => o.status !== 'sound').map((o) => o.id), ['P-ENFORCE-LABEL-WRITTEN']);

  const b = auditPolicy(load('masked-sandbox-by-mode.json'));
  assert.equal(b.verdict, 'bypassable');
  assert.deepEqual(b.findings.map((f) => f.code), ['PS103', 'PS107']);
  assert.deepEqual(b.findings.map((f) => f.witness.necessity), ['controlled', 'masked']);
  assert.equal(b.findings[0].witness.rootDial, 'enforce.mode');
  assert.equal(b.findings[0].witness.config['enforce.level'], 'restricted');
  assert.equal(b.findings[0].witness.config['scope.namespaces'], 'tenants');
  assert.equal(b.findings[0].witness.renderedLabels, 8);
  assert.equal(b.findings[1].witness.rootDial, 'scope.namespaces');
  assert.equal(b.findings[1].witness.config['scope.namespaces'], 'tenants');
  assert.equal(b.findings[1].witness.config['enforce.mode'], 'enforce');
  assert.equal(b.findings[1].witness.renderedLabels, 12);
  assert.deepEqual(b.proof.obligations.filter((o) => o.status !== 'sound').map((o) => o.id), [
    'P-ENFORCE-LABEL-WRITTEN', 'P-SANDBOX-LABELED',
  ]);
});

test('audit：休眠夹具 dormant-version-v1-22-baseline 只命中 PS101 + PS104，PS105 义务休眠判 sound', () => {
  const res = auditPolicy(load('dormant-version-v1-22-baseline.json'));
  assert.equal(res.verdict, 'bypassable');
  assert.equal(res.proof.status, 'unsound');
  assert.deepEqual(res.findings.map((f) => f.code), ['PS101', 'PS104']);
  assert.deepEqual(res.witnesses.map((w) => w.code), ['PS101', 'PS104']);
  const obs = Object.fromEntries(res.proof.obligations.map((o) => [o.id, o.status]));
  assert.equal(obs['P-NOT-BASELINE'], 'unsound');
  assert.equal(obs['P-VERSION-HOST-PROBES'], 'unsound');
  assert.equal(obs['P-VERSION-RUNASUSER-ZERO'], 'sound');
  assert.equal(res.proof.obligations.find((o) => o.id === 'P-VERSION-RUNASUSER-ZERO').detail.includes('enforce.level=baseline'), true);
  assert.equal(res.proof.obligations.filter((o) => o.status !== 'sound').length, 2);
});

test('audit：opaque 策略 —— 仅 PS112，无见证，message 列出全部 opaque dial，结论 unproven', () => {
  const a = auditPolicy(load('ps112-opaque-single.json'));
  assert.equal(a.verdict, 'unproven');
  assert.equal(a.proof.status, 'unproven');
  assert.deepEqual(a.opaqueDials, ['enforce.mode']);
  assert.deepEqual(a.witnesses, []);
  assert.equal(a.findings.length, 1);
  assert.deepEqual(a.findings[0], {
    code: 'PS112', layer: 'meta', severity: 'unproven', title: 'opaque-dial', subject: 'policy',
    message: '策略声明了模型外行为：enforce.mode',
  });
  assert.equal('witness' in a.findings[0], false);
  assert.equal(exitCodeForVerdict(a.verdict), EXIT_CODES.UNPROVEN);
  assert.equal(a.proof.obligations.length, 12);
  assert.equal(a.proof.obligations[0].id, 'OPAQUE-enforce.mode');
  assert.equal(a.proof.obligations[0].status, 'unproven');
  const obsA = Object.fromEntries(a.proof.obligations.map((o) => [o.id, o.status]));
  assert.equal(obsA['P-ENFORCE-LABEL-WRITTEN'], 'unproven');
  assert.equal(obsA['P-SANDBOX-LABELED'], 'unproven');
  assert.equal(obsA['P-EXEMPT-NO-BREAK-GLASS'], 'sound');
  assert.equal(obsA['P-EXEMPT-NO-PAYMENTS-NS'], 'sound');

  const m = auditPolicy(load('ps112-opaque-multi.json'));
  assert.equal(m.verdict, 'unproven');
  assert.deepEqual(m.opaqueDials, ['enforce.version', 'exemptions.runtimeClasses']);
  assert.deepEqual(m.findings.map((f) => f.code), ['PS112']);
  assert.equal(m.findings[0].message, '策略声明了模型外行为：enforce.version、exemptions.runtimeClasses');
  assert.equal(m.proof.obligations.length, 13);
  assert.deepEqual(m.proof.obligations.slice(0, 2).map((o) => o.id), ['OPAQUE-enforce.version', 'OPAQUE-exemptions.runtimeClasses']);
  const obsM = Object.fromEntries(m.proof.obligations.map((o) => [o.id, o.status]));
  assert.equal(obsM['P-VERSION-HOST-PROBES'], 'unproven');
  assert.equal(obsM['P-VERSION-RUNASUSER-ZERO'], 'unproven');
  assert.equal(obsM['P-EXEMPT-NO-RUNTIME-CLASS'], 'unproven');
  assert.equal(obsM['P-NOT-BASELINE'], 'sound');
  assert.equal(obsM['P-ENFORCE-LABEL-WRITTEN'], 'sound');
  assert.equal(m.proof.obligations.filter((o) => o.status === 'unsound').length, 0);
});

test('audit：opaque 与真实缺陷并存 —— bypassable（unsound 优先），发现排序 PS106 / PS107 / PS112', () => {
  const res = auditPolicy(load('unsafe-plus-opaque.json'));
  assert.equal(res.verdict, 'bypassable');
  assert.equal(res.proof.status, 'unsound');
  assert.deepEqual(res.opaqueDials, ['enforce.level']);
  assert.deepEqual(res.findings.map((f) => f.code), ['PS106', 'PS107', 'PS112']);
  assert.deepEqual(res.witnesses.map((w) => w.code), ['PS106', 'PS107']);
  assert.equal(res.findings[0].subject, 'scope.namespaces');
  assert.equal(res.findings[1].subject, 'scope.namespaces');
  assert.equal(res.findings[2].subject, 'policy');
  assert.equal(res.findings[2].message, '策略声明了模型外行为：enforce.level');
  assert.equal('witness' in res.findings[2], false);
  assert.equal(exitCodeForVerdict(res.verdict), EXIT_CODES.BYPASSABLE);
  assert.equal(verdictFromFindings(res.findings), 'bypassable');
  const obs = Object.fromEntries(res.proof.obligations.map((o) => [o.id, o.status]));
  assert.equal(obs['OPAQUE-enforce.level'], 'unproven');
  assert.equal(obs['P-NOT-BASELINE'], 'unproven');
  assert.equal(obs['P-NOT-PRIVILEGED'], 'unproven');
  assert.equal(obs['P-PAYMENTS-LABELED'], 'unsound');
  assert.equal(obs['P-SANDBOX-LABELED'], 'unsound');
  assert.equal(obs['P-ENFORCE-LABEL-WRITTEN'], 'sound');
  assert.equal(obs['P-EXEMPT-NO-BREAK-GLASS'], 'sound');
});

test('audit：crossCheck 四条判据各自触发并给出矛盾说明', () => {
  const soundProof = provePolicy(pol());
  const w = (code, kind, rootDial = 'enforce.level') => ({ code, message: 'm', witness: { kind, rootDial, necessity: 'controlled' } });
  const unsoundObl = (id) => ({ status: 'unsound', obligations: soundProof.obligations.map((o) => (o.id === id ? { ...o, status: 'unsound' } : o)) });
  // ① 证明 unsound 但造不出见证
  assert.equal(crossCheck(unsoundObl('P-NOT-BASELINE'), [], []),
    '结构证明判定 P-NOT-BASELINE 不成立（应发 PS101 之一），但见证搜索未构造出任何复现：两层证据矛盾');
  assert.equal(crossCheck(unsoundObl('P-EXEMPT-NO-PAYMENTS-NS'), [], []),
    '结构证明判定 P-EXEMPT-NO-PAYMENTS-NS 不成立（应发 PS111 之一），但见证搜索未构造出任何复现：两层证据矛盾');
  // ② 见证复现了违规但证明判定 sound
  assert.equal(crossCheck(soundProof, [w('PS101', 'baseline-level')], []),
    '见证搜索复现了违规（PS101），但结构证明判定 sound：两层证据矛盾');
  assert.equal(crossCheck(soundProof, [w('PS101', 'baseline-level'), w('PS108', 'exempt-break-glass-username', 'exemptions.usernames')], []),
    '见证搜索复现了违规（PS101、PS108），但结构证明判定 sound：两层证据矛盾');
  // ③ 发现没有对应见证 / 见证形态不一致
  assert.equal(crossCheck(soundProof, [], [{ code: 'PS101', layer: 'level', severity: 'critical', title: 'baseline-level', subject: 'enforce.level', message: 'm' }]),
    'PS101 被判为缺陷（baseline-level），但见证搜索未构造出任何复现');
  const p4 = unsoundObl('P-NOT-BASELINE');
  assert.equal(crossCheck(p4, [w('PS101', 'privileged-level')], [{ code: 'PS101', layer: 'level', severity: 'critical', title: 'baseline-level', subject: 'enforce.level', message: 'm' }]),
    'PS101（baseline-level）要求 baseline-level 形态的见证，实际只有 privileged-level：两层证据形态不一致');
  // ④ 见证复现但对应义务不是 unsound（无 unsound 义务、status 为 unproven，避开判据①②）
  const p5 = { status: 'unproven', obligations: soundProof.obligations };
  assert.equal(crossCheck(p5, [w('PS101', 'baseline-level')], [{ code: 'PS101', layer: 'level', severity: 'critical', title: 'baseline-level', subject: 'enforce.level', message: 'm' }]),
    '见证搜索复现了 PS101，但结构证明对应义务 P-NOT-BASELINE 判定 sound：两层证据矛盾');
  // 一致时返回 null；元层发现不需要见证
  const p6 = unsoundObl('P-NOT-BASELINE');
  assert.equal(crossCheck(p6, [w('PS101', 'baseline-level')], [{ code: 'PS101', layer: 'level', severity: 'critical', title: 'baseline-level', subject: 'enforce.level', message: 'm' }]), null);
  assert.equal(crossCheck(soundProof, [], [{ code: 'PS112', layer: 'meta', severity: 'unproven', title: 'opaque-dial', subject: 'policy', message: 'm' }]), null);
  assert.equal(crossCheck(soundProof, [], [{ code: 'PS113', layer: 'meta', severity: 'unproven', title: 'proof-witness-contradiction', subject: 'crosscheck', message: 'm' }]), null);
  assert.equal(crossCheck(soundProof, [], []), null);
});

test('audit：两层证据一致性 —— 所有合法夹具 crossCheck 为 null，无 PS113，发现与见证不矛盾', () => {
  assert.equal(VALID.length, 23);
  for (const f of VALID) {
    const p = load(f);
    const res = auditPolicy(p);
    assert.equal(crossCheck(res.proof, res.witnesses, res.findings), null, f);
    assert.equal(res.findings.some((x) => x.code === 'PS113'), false, f);
    const witnessCodes = res.witnesses.map((w) => w.code);
    const breachCodes = res.findings.filter((x) => x.code !== 'PS112' && x.code !== 'PS113').map((x) => x.code);
    // 发现按规则表顺序；见证按规则码数值顺序收集，两者应一一对应
    const witnessCodesInRuleOrder = [...witnessCodes].sort((a, b) => RULE_ORDER.get(a) - RULE_ORDER.get(b));
    assert.deepEqual(breachCodes, witnessCodesInRuleOrder, f);
    for (const x of res.findings) {
      if (x.code === 'PS112' || x.code === 'PS113') {
        assert.equal('witness' in x, false, `${f}/${x.code}`);
      } else {
        assert.ok(x.witness, `${f}/${x.code}`);
        assert.equal(x.witness.kind, RULES_BY_CODE.get(x.code).witnessKind, `${f}/${x.code}`);
        assert.equal(x.subject, x.witness.rootDial, `${f}/${x.code}`);
        assert.equal(x.witness.allowed, true, `${f}/${x.code}`);
      }
    }
    assert.deepEqual(res.findings.map((x) => x.code), [...res.findings.map((x) => x.code)].sort((a, b) => RULE_ORDER.get(a) - RULE_ORDER.get(b)), f);
    assert.equal(res.verdict, verdictFromFindings(res.findings), f);
    assert.equal(res.verdict, res.findings.length === 0 ? 'sound' : res.findings.some((x) => x.severity === 'critical' || x.severity === 'error') ? 'bypassable' : 'unproven', f);
    const expectExit = { sound: 0, bypassable: 1, unproven: 3 }[res.verdict];
    assert.equal(exitCodeForVerdict(res.verdict), expectExit, f);
    assert.deepEqual(res.witnesses, collectWitnesses(p), f);
    const pp = provePolicy(p);
    assert.equal(res.proof.status, pp.status, f);
    assert.deepEqual(res.proof.obligations, pp.obligations, f);
    assert.deepEqual(res.opaqueDials, pp.opaqueDials, f);
    if (res.opaqueDials.length > 0) {
      assert.ok(res.findings.some((x) => x.code === 'PS112'), f);
    } else {
      assert.equal(res.findings.some((x) => x.code === 'PS112'), false, f);
    }
    assert.equal(RULES.filter((r) => r.code === 'PS113').length, 1);
  }
});
