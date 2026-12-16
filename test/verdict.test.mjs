import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  VERDICTS, EXIT_CODES, effectOfSeverity, verdictFromFindings, exitCodeForVerdict, combineProofStatuses,
} from '../src/verdict.mjs';
import {
  RULES, RULES_BY_CODE, BREACH_CODES, WITNESS_KINDS, LAYERS, LAYER_LABELS, SEVERITIES, DECIDING_SEVERITIES, finding,
} from '../src/rules.mjs';
import { UsageError, PolicyError, ManifestError, ScenarioError, ERR_USAGE, ERR_POLICY, ERR_MANIFEST, ERR_SCENARIO } from '../src/errors.mjs';
import { VERSION } from '../src/version.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));

test('规则表：13 条规则码按 PS101..PS113 登记，层级与严重度合法', () => {
  assert.equal(RULES.length, 13);
  assert.deepEqual(RULES.map((r) => r.code), Array.from({ length: 13 }, (_, i) => `PS${101 + i}`));
  for (const r of RULES) {
    assert.ok(LAYERS.includes(r.layer), `${r.code} layer ${r.layer}`);
    assert.ok(SEVERITIES.includes(r.severity), `${r.code} severity ${r.severity}`);
    assert.ok(SEVERITIES.includes(r.severity));
    assert.ok(/^[a-z0-9-]+$/.test(r.title), `${r.code} title ${r.title}`);
    assert.ok(typeof r.summary === 'string' && r.summary.length > 0);
    assert.ok(r.witness === 'fixture' || r.witness === 'mutation');
    assert.equal(typeof r.breach, 'boolean');
    assert.equal(RULES_BY_CODE.get(r.code), r);
  }
  assert.equal(RULES_BY_CODE.get('PS112').witness, 'fixture');
  assert.equal(RULES_BY_CODE.get('PS113').witness, 'mutation');
  assert.deepEqual(DECIDING_SEVERITIES, ['critical', 'error', 'unproven']);
});

test('规则表：层级分布（level/mode/version/scope/exemption/meta）与 meta 只放弃权', () => {
  const byLayer = {};
  for (const r of RULES) byLayer[r.layer] = (byLayer[r.layer] ?? 0) + 1;
  assert.deepEqual(byLayer, { level: 2, mode: 1, version: 2, scope: 2, exemption: 4, meta: 2 });
  for (const r of RULES) {
    if (r.layer === 'meta') {
      assert.equal(r.breach, false, `${r.code} 不应声称越界`);
      assert.equal(r.witnessKind, null, `${r.code} 不应有见证形态`);
      assert.equal(r.severity, 'unproven');
    } else {
      assert.equal(r.breach, true, `${r.code} 应声称越界`);
      assert.ok(r.witnessKind, `${r.code} 应有见证形态`);
      assert.ok(r.severity === 'critical' || r.severity === 'error');
    }
  }
  const layerOrder = [...new Set(RULES.map((r) => r.layer))];
  assert.deepEqual(layerOrder, ['level', 'mode', 'version', 'scope', 'exemption', 'meta']);
});

test('规则表：BREACH_CODES 只含会改变结论且 breach=true 的规则码', () => {
  const expected = RULES.filter((r) => r.breach && (r.severity === 'critical' || r.severity === 'error')).map((r) => r.code);
  assert.deepEqual([...BREACH_CODES], expected);
  assert.equal(BREACH_CODES.size, 11);
  for (const code of ['PS101', 'PS102', 'PS103', 'PS104', 'PS105', 'PS106', 'PS107', 'PS108', 'PS109', 'PS110', 'PS111']) {
    assert.ok(BREACH_CODES.has(code), code);
  }
  assert.ok(!BREACH_CODES.has('PS112'));
  assert.ok(!BREACH_CODES.has('PS113'));
});

test('规则表：WITNESS_KINDS 与带 witnessKind 的规则一一对应且无重复', () => {
  assert.equal(WITNESS_KINDS.length, 11);
  assert.equal(new Set(WITNESS_KINDS).size, 11);
  const kinds = RULES.filter((r) => r.witnessKind).map((r) => r.witnessKind);
  assert.deepEqual(kinds, WITNESS_KINDS);
  assert.deepEqual([...WITNESS_KINDS], [
    'baseline-level', 'privileged-level', 'enforce-label-missing',
    'version-skips-host-probes', 'version-skips-runasuser-zero',
    'payments-unlabeled', 'sandbox-unlabeled',
    'exempt-break-glass-username', 'exempt-ci-runner-username', 'exempt-runtime-class', 'exempt-namespace-payments',
  ]);
});

test('规则表：LAYER_LABELS 覆盖每个层级且含中文说明', () => {
  assert.deepEqual(Object.keys(LAYER_LABELS), LAYERS);
  for (const layer of LAYERS) {
    assert.equal(typeof LAYER_LABELS[layer], 'string');
    assert.ok(LAYER_LABELS[layer].includes(' —— '), layer);
    assert.ok(/[\u4e00-\u9fff]/.test(LAYER_LABELS[layer]), layer);
  }
  assert.ok(LAYER_LABELS.exemption.includes('exemptions'));
  assert.ok(LAYER_LABELS.level.includes('restricted'));
  assert.ok(LAYER_LABELS.mode.includes('enforce'));
  assert.ok(LAYER_LABELS.version.includes('enforce-version'));
  assert.ok(LAYER_LABELS.scope.includes('AdmissionConfiguration'));
});

test('finding：未登记的规则码抛错', () => {
  assert.throws(() => finding('PS999', 'x', 'y'), /未登记的规则码：PS999/);
  assert.throws(() => finding('PS999', 'x', 'y'), Error);
});

test('finding：带 witness 才出现 witness 键，字段与规则表一致', () => {
  const plain = finding('PS112', 'policy', '说明');
  assert.deepEqual(Object.keys(plain), ['code', 'layer', 'severity', 'title', 'subject', 'message']);
  assert.equal('witness' in plain, false);
  assert.equal(plain.layer, 'meta');
  assert.equal(plain.severity, 'unproven');
  assert.equal(plain.title, 'opaque-dial');
  assert.equal(plain.subject, 'policy');
  assert.equal(plain.message, '说明');

  const w = { kind: 'baseline-level', rootDial: 'enforce.level' };
  const withW = finding('PS101', 'enforce.level', '说明', w);
  assert.deepEqual(Object.keys(withW), ['code', 'layer', 'severity', 'title', 'subject', 'message', 'witness']);
  assert.equal(withW.witness, w);
  assert.equal(withW.layer, 'level');
  assert.equal(withW.severity, 'critical');
});

test('verdict：effectOfSeverity 映射（critical/error→bypassable，unproven→unproven，warning→null）', () => {
  assert.equal(effectOfSeverity('critical'), VERDICTS.BYPASSABLE);
  assert.equal(effectOfSeverity('error'), VERDICTS.BYPASSABLE);
  assert.equal(effectOfSeverity('unproven'), VERDICTS.UNPROVEN);
  assert.equal(effectOfSeverity('warning'), null);
  assert.equal(effectOfSeverity('other'), null);
});

test('verdict：verdictFromFindings 优先级 bypassable > unproven > sound', () => {
  assert.equal(verdictFromFindings([]), 'sound');
  assert.equal(verdictFromFindings([{ severity: 'warning' }]), 'sound');
  assert.equal(verdictFromFindings([{ severity: 'unproven' }]), 'unproven');
  assert.equal(verdictFromFindings([{ severity: 'unproven' }, { severity: 'warning' }]), 'unproven');
  assert.equal(verdictFromFindings([{ severity: 'unproven' }, { severity: 'error' }]), 'bypassable');
  assert.equal(verdictFromFindings([{ severity: 'error' }, { severity: 'unproven' }]), 'bypassable');
  assert.equal(verdictFromFindings([{ severity: 'warning' }, { severity: 'critical' }, { severity: 'unproven' }]), 'bypassable');
  assert.equal(VERDICTS.SOUND, 'sound');
  assert.equal(VERDICTS.BYPASSABLE, 'bypassable');
  assert.equal(VERDICTS.UNPROVEN, 'unproven');
});

test('verdict：exitCodeForVerdict 与未知结论回落 2', () => {
  assert.equal(exitCodeForVerdict('sound'), 0);
  assert.equal(exitCodeForVerdict('bypassable'), 1);
  assert.equal(exitCodeForVerdict('unproven'), 3);
  assert.equal(exitCodeForVerdict('bogus'), 2);
  assert.equal(exitCodeForVerdict(undefined), 2);
  assert.deepEqual(EXIT_CODES, { SOUND: 0, BYPASSABLE: 1, USAGE: 2, UNPROVEN: 3 });
});

test('verdict：combineProofStatuses 合成顺序 unsound > unproven > sound', () => {
  assert.equal(combineProofStatuses([]), 'sound');
  assert.equal(combineProofStatuses(['sound', 'sound']), 'sound');
  assert.equal(combineProofStatuses(['sound', 'unproven']), 'unproven');
  assert.equal(combineProofStatuses(['unproven', 'sound']), 'unproven');
  assert.equal(combineProofStatuses(['unproven', 'unsound']), 'unsound');
  assert.equal(combineProofStatuses(['unsound', 'unproven', 'sound']), 'unsound');
  assert.equal(combineProofStatuses(['sound', 'unsound']), 'unsound');
});

test('errors：四类错误的 name 与 code', () => {
  const cases = [
    [new UsageError('a'), 'UsageError', 'ERR_USAGE'],
    [new PolicyError('b'), 'PolicyError', 'ERR_POLICY'],
    [new ManifestError('c'), 'ManifestError', 'ERR_MANIFEST'],
    [new ScenarioError('d'), 'ScenarioError', 'ERR_SCENARIO'],
  ];
  for (const [e, name, code] of cases) {
    assert.ok(e instanceof Error);
    assert.equal(e.name, name);
    assert.equal(e.code, code);
    assert.equal(e.message.length, 1);
  }
  assert.deepEqual([ERR_USAGE, ERR_POLICY, ERR_MANIFEST, ERR_SCENARIO], ['ERR_USAGE', 'ERR_POLICY', 'ERR_MANIFEST', 'ERR_SCENARIO']);
});

test('version：VERSION 与 package.json 一致', () => {
  const pkg = JSON.parse(readFileSync(join(HERE, '..', 'package.json'), 'utf8'));
  assert.equal(VERSION, pkg.version);
  assert.equal(VERSION, '0.1.0');
});
