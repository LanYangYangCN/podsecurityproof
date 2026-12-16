import test from 'node:test';
import assert from 'node:assert/strict';
import {
  RULES, RULES_BY_CODE, RULE_ORDER, BREACH_CODES, WITNESS_KINDS, LAYERS, LAYER_LABELS,
  SEVERITIES, DECIDING_SEVERITIES, finding,
} from '../src/rules.mjs';

test('rules：13 条规则码 PS101..PS113 按登记顺序排列', () => {
  assert.equal(RULES.length, 13);
  assert.deepEqual(RULES.map((r) => r.code), [
    'PS101', 'PS102', 'PS103', 'PS104', 'PS105', 'PS106', 'PS107', 'PS108', 'PS109', 'PS110', 'PS111', 'PS112', 'PS113',
  ]);
  assert.equal(RULES_BY_CODE.size, 13);
  assert.equal(RULE_ORDER.size, 13);
  RULES.forEach((r, i) => {
    assert.equal(RULE_ORDER.get(r.code), i);
    assert.equal(RULES_BY_CODE.get(r.code), r);
    assert.equal(typeof r.title, 'string');
    assert.ok(r.title.length > 0);
    assert.equal(typeof r.summary, 'string');
    assert.ok(r.summary.length > 0);
    assert.equal(LAYERS.includes(r.layer), true, r.code);
    assert.equal(SEVERITIES.includes(r.severity), true, r.code);
    assert.equal(typeof r.breach, 'boolean', r.code);
    assert.ok(r.witness === 'fixture' || r.witness === 'mutation', r.code);
  });
});

test('rules：层级 / 严重度分布固定', () => {
  assert.deepEqual(LAYERS, ['level', 'mode', 'version', 'scope', 'exemption', 'meta']);
  assert.deepEqual(SEVERITIES, ['critical', 'error', 'warning', 'unproven']);
  assert.deepEqual(DECIDING_SEVERITIES, ['critical', 'error', 'unproven']);
  const byLayer = Object.fromEntries(LAYERS.map((l) => [l, RULES.filter((r) => r.layer === l).map((r) => r.code)]));
  assert.deepEqual(byLayer, {
    level: ['PS101', 'PS102'],
    mode: ['PS103'],
    version: ['PS104', 'PS105'],
    scope: ['PS106', 'PS107'],
    exemption: ['PS108', 'PS109', 'PS110', 'PS111'],
    meta: ['PS112', 'PS113'],
  });
  const bySeverity = Object.fromEntries(SEVERITIES.map((s) => [s, RULES.filter((r) => r.severity === s).map((r) => r.code)]));
  assert.deepEqual(bySeverity, {
    critical: ['PS101', 'PS102', 'PS103', 'PS106', 'PS108', 'PS109', 'PS110', 'PS111'],
    error: ['PS104', 'PS105', 'PS107'],
    warning: [],
    unproven: ['PS112', 'PS113'],
  });
  for (const layer of LAYERS) {
    assert.equal(typeof LAYER_LABELS[layer], 'string');
    assert.ok(LAYER_LABELS[layer].includes(' —— '), layer);
  }
  assert.equal(Object.keys(LAYER_LABELS).length, 6);
});

test('rules：breach / witness / witnessKind 的对应关系', () => {
  const breach = RULES.filter((r) => r.breach).map((r) => r.code);
  assert.deepEqual(breach, ['PS101', 'PS102', 'PS103', 'PS104', 'PS105', 'PS106', 'PS107', 'PS108', 'PS109', 'PS110', 'PS111']);
  assert.deepEqual([...BREACH_CODES].sort(), breach.sort());
  assert.equal(BREACH_CODES.size, 11);
  // 每条 breach 规则都带 witnessKind 且 witness='fixture'
  for (const r of RULES.filter((x) => x.breach)) {
    assert.equal(typeof r.witnessKind, 'string', r.code);
    assert.equal(r.witness, 'fixture', r.code);
    assert.ok(r.severity === 'critical' || r.severity === 'error', r.code);
  }
  // 元层两条：PS112 由夹具触发（opaque 策略），PS113 只在变异 / 注入里触发
  const meta = RULES.filter((r) => r.layer === 'meta');
  assert.deepEqual(meta.map((r) => [r.code, r.severity, r.witness, r.breach, r.witnessKind]), [
    ['PS112', 'unproven', 'fixture', false, null],
    ['PS113', 'unproven', 'mutation', false, null],
  ]);
  assert.deepEqual(RULES.filter((r) => r.witnessKind).map((r) => r.witnessKind), WITNESS_KINDS);
  assert.equal(WITNESS_KINDS.length, 11);
  assert.equal(new Set(WITNESS_KINDS).size, 11);
});

test('rules：finding 构造 —— 键序固定、witness 条件展开、未知规则码抛错', () => {
  const bare = finding('PS101', 'enforce.level', '说明');
  assert.deepEqual(Object.keys(bare), ['code', 'layer', 'severity', 'title', 'subject', 'message']);
  assert.deepEqual(bare, {
    code: 'PS101', layer: 'level', severity: 'critical', title: 'baseline-level', subject: 'enforce.level', message: '说明',
  });
  assert.equal('witness' in bare, false);
  const w = { kind: 'baseline-level', rootDial: 'enforce.level' };
  const withW = finding('PS101', 'enforce.level', '说明', w);
  assert.deepEqual(Object.keys(withW), ['code', 'layer', 'severity', 'title', 'subject', 'message', 'witness']);
  assert.equal(withW.witness, w);
  const meta = finding('PS112', 'policy', '策略声明了模型外行为：enforce.mode');
  assert.deepEqual(meta, {
    code: 'PS112', layer: 'meta', severity: 'unproven', title: 'opaque-dial', subject: 'policy', message: '策略声明了模型外行为：enforce.mode',
  });
  const contradiction = finding('PS113', 'crosscheck', '矛盾');
  assert.equal(contradiction.severity, 'unproven');
  assert.equal(contradiction.title, 'proof-witness-contradiction');
  assert.throws(() => finding('PS999', 'x', 'y'), /未登记的规则码：PS999/);
  assert.throws(() => finding('ps101', 'x', 'y'), /未登记的规则码：ps101/);
  assert.throws(() => finding('', 'x', 'y'), /未登记的规则码：/);
});
