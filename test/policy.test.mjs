import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  SCHEMA, SECTIONS, OPAQUE, DIAL_SPECS, DEFAULTS, DIAL_NAMES, ENUM_DIAL_NAMES, LIST_DIAL_NAMES, copyDialValue,
  validatePolicy, opaqueDials, getDial, setDial, clonePolicy,
} from '../src/policy.mjs';
import { PolicyError } from '../src/errors.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const FIX = join(HERE, '..', 'examples', 'fixtures');
const load = (name) => JSON.parse(readFileSync(join(FIX, name), 'utf8'));

test('policy：常量 SCHEMA / SECTIONS / OPAQUE 固定', () => {
  assert.equal(SCHEMA, 'podsecurityproof.policy.v1');
  assert.deepEqual(SECTIONS, ['enforce', 'scope', 'exemptions']);
  assert.equal(OPAQUE, 'opaque');
});

test('policy：默认值是一份严格策略（DIAL_SPECS 7 项，默认与 DEFAULTS 一致）', () => {
  assert.equal(DIAL_SPECS.length, 7);
  assert.deepEqual(DIAL_SPECS.map((d) => d.name), [
    'enforce.level', 'enforce.mode', 'enforce.version', 'scope.namespaces',
    'exemptions.usernames', 'exemptions.runtimeClasses', 'exemptions.namespaces',
  ]);
  assert.deepEqual(DEFAULTS, {
    'enforce.level': 'restricted',
    'enforce.mode': 'enforce',
    'enforce.version': 'v1.34',
    'scope.namespaces': 'all',
    'exemptions.usernames': [],
    'exemptions.runtimeClasses': [],
    'exemptions.namespaces': [],
  });
  for (const spec of DIAL_SPECS) {
    assert.deepEqual(spec.default, DEFAULTS[spec.name]);
    assert.equal(spec.section in { enforce: 1, scope: 1, exemptions: 1 }, true);
    assert.ok(['enum', 'list'].includes(spec.type));
    if (spec.type === 'enum') assert.ok(spec.values.includes(spec.default));
    if (spec.type === 'list') assert.deepEqual(spec.default, []);
  }
  const p = validatePolicy({ schema: SCHEMA, name: 'defaults' });
  assert.deepEqual(p.enforce, { level: 'restricted', mode: 'enforce', version: 'v1.34' });
  assert.deepEqual(p.scope, { namespaces: 'all' });
  assert.deepEqual(p.exemptions, { usernames: [], runtimeClasses: [], namespaces: [] });
});

test('policy：DIAL_NAMES 顺序固定，ENUM / LIST 划分正确', () => {
  assert.deepEqual(DIAL_NAMES, [
    'enforce.level', 'enforce.mode', 'enforce.version', 'scope.namespaces',
    'exemptions.usernames', 'exemptions.runtimeClasses', 'exemptions.namespaces',
  ]);
  assert.deepEqual(ENUM_DIAL_NAMES, ['enforce.level', 'enforce.mode', 'enforce.version', 'scope.namespaces']);
  assert.deepEqual(LIST_DIAL_NAMES, ['exemptions.usernames', 'exemptions.runtimeClasses', 'exemptions.namespaces']);
  assert.equal(ENUM_DIAL_NAMES.length + LIST_DIAL_NAMES.length, DIAL_NAMES.length);
});

test('policy：minimal 归一为全默认值，缺 name 时为 unnamed，不修改输入', () => {
  const raw = { schema: SCHEMA };
  const before = JSON.stringify(raw);
  const p = validatePolicy(raw);
  assert.equal(JSON.stringify(raw), before);
  assert.equal(p.name, 'unnamed');
  assert.equal(p.schema, SCHEMA);
  assert.deepEqual(p.enforce, { level: 'restricted', mode: 'enforce', version: 'v1.34' });
  assert.deepEqual(p.scope, { namespaces: 'all' });
  assert.deepEqual(p.exemptions, { usernames: [], runtimeClasses: [], namespaces: [] });
  const named = validatePolicy({ schema: SCHEMA, name: 'acme-psa' });
  assert.equal(named.name, 'acme-psa');
  const partial = validatePolicy({ schema: SCHEMA, enforce: { level: 'baseline' } });
  assert.equal(partial.enforce.level, 'baseline');
  assert.equal(partial.enforce.mode, 'enforce');
  assert.equal(partial.enforce.version, 'v1.34');
});

test('policy：enum dial 非法取值 / 非字符串抛 PolicyError', () => {
  for (const bad of ['strict', 'BASELINE', '', 1, true, null, [], {}]) {
    assert.throws(() => validatePolicy({ schema: SCHEMA, enforce: { level: bad } }), PolicyError, JSON.stringify(bad));
  }
  assert.throws(() => validatePolicy({ schema: SCHEMA, enforce: { mode: 'enforce ' } }), PolicyError);
  assert.throws(() => validatePolicy({ schema: SCHEMA, enforce: { version: 'latest' } }), PolicyError);
  assert.throws(() => validatePolicy({ schema: SCHEMA, enforce: { version: 'v1.35' } }), PolicyError);
  assert.throws(() => validatePolicy({ schema: SCHEMA, scope: { namespaces: 'team' } }), PolicyError);
  assert.throws(() => validatePolicy({ schema: SCHEMA, scope: { namespaces: 0 } }), PolicyError);
  assert.throws(() => validatePolicy({ schema: SCHEMA, enforce: { level: 'strict' } }), /enforce\.level 必须是 restricted \/ baseline \/ privileged 或 "opaque"/);
  assert.throws(() => validatePolicy({ schema: SCHEMA, enforce: { level: 'strict' } }), (e) => e.code === 'ERR_POLICY');
});

test('policy：list dial 非数组 / 非法项 / 重复项抛 PolicyError', () => {
  assert.throws(() => validatePolicy({ schema: SCHEMA, exemptions: { usernames: 'break-glass' } }), PolicyError);
  assert.throws(() => validatePolicy({ schema: SCHEMA, exemptions: { usernames: null } }), PolicyError);
  assert.throws(() => validatePolicy({ schema: SCHEMA, exemptions: { usernames: {} } }), PolicyError);
  assert.throws(() => validatePolicy({ schema: SCHEMA, exemptions: { usernames: ['alice'] } }), PolicyError);
  assert.throws(() => validatePolicy({ schema: SCHEMA, exemptions: { runtimeClasses: ['gvisor'] } }), PolicyError);
  assert.throws(() => validatePolicy({ schema: SCHEMA, exemptions: { namespaces: [1] } }), PolicyError);
  assert.throws(() => validatePolicy({ schema: SCHEMA, exemptions: { usernames: ['break-glass', 'break-glass'] } }), /重复项/);
  assert.throws(() => validatePolicy({ schema: SCHEMA, exemptions: { namespaces: ['payments', 'payments'] } }), PolicyError);
  assert.throws(() => validatePolicy({ schema: SCHEMA, exemptions: { usernames: ['opaque'] } }), PolicyError);
  assert.throws(() => validatePolicy({ schema: SCHEMA, exemptions: { runtimeClasses: 'opaque2' } }), PolicyError);
  assert.throws(() => validatePolicy({ schema: SCHEMA, exemptions: { usernames: 'break-glass' } }), /必须是字符串数组或 "opaque"/);
  const ok = validatePolicy({ schema: SCHEMA, exemptions: { usernames: ['break-glass', 'system:serviceaccount:apps:ci-runner'], runtimeClasses: ['kata-containers'], namespaces: ['payments'] } });
  assert.deepEqual(ok.exemptions.usernames, ['break-glass', 'system:serviceaccount:apps:ci-runner']);
  assert.deepEqual(ok.exemptions.runtimeClasses, ['kata-containers']);
  assert.deepEqual(ok.exemptions.namespaces, ['payments']);
});

test('policy：opaque 对两类 dial 都合法，opaqueDials 按登记顺序', () => {
  const one = validatePolicy({ schema: SCHEMA, enforce: { mode: 'opaque' } });
  assert.equal(one.enforce.mode, 'opaque');
  assert.deepEqual(opaqueDials(one), ['enforce.mode']);
  const list = validatePolicy({ schema: SCHEMA, exemptions: { usernames: 'opaque', runtimeClasses: 'opaque', namespaces: 'opaque' } });
  assert.equal(list.exemptions.usernames, 'opaque');
  assert.equal(list.exemptions.runtimeClasses, 'opaque');
  assert.equal(list.exemptions.namespaces, 'opaque');
  assert.deepEqual(opaqueDials(list), ['exemptions.usernames', 'exemptions.runtimeClasses', 'exemptions.namespaces']);
  const multi = validatePolicy({ schema: SCHEMA, enforce: { level: 'opaque', version: 'opaque' }, scope: { namespaces: 'opaque' } });
  assert.deepEqual(opaqueDials(multi), ['enforce.level', 'enforce.version', 'scope.namespaces']);
  const none = validatePolicy({ schema: SCHEMA });
  assert.deepEqual(opaqueDials(none), []);
  assert.deepEqual(opaqueDials(null), []);
});

test('policy：未知顶层字段 / 未知节内字段 / 节类型不对 / 非对象抛 PolicyError', () => {
  assert.throws(() => validatePolicy({ schema: SCHEMA, team: {} }), /不认识的字段：team/);
  assert.throws(() => validatePolicy({ schema: SCHEMA, enforce: { mode2: 'enforce' } }), /enforce 里不认识的字段：mode2/);
  assert.throws(() => validatePolicy({ schema: SCHEMA, scope: { namespace: 'all' } }), /scope 里不认识的字段：namespace/);
  assert.throws(() => validatePolicy({ schema: SCHEMA, exemptions: { users: [] } }), /exemptions 里不认识的字段：users/);
  assert.throws(() => validatePolicy({ schema: SCHEMA, enforce: 'restricted' }), /enforce 必须是 JSON 对象/);
  assert.throws(() => validatePolicy({ schema: SCHEMA, enforce: [] }), PolicyError);
  assert.throws(() => validatePolicy({ schema: SCHEMA, scope: null }), PolicyError);
  assert.throws(() => validatePolicy(null), /策略必须是 JSON 对象/);
  assert.throws(() => validatePolicy([]), PolicyError);
  assert.throws(() => validatePolicy('x'), PolicyError);
  assert.throws(() => validatePolicy(undefined), PolicyError);
});

test('policy：schema 不符 / name 非空字符串校验', () => {
  assert.throws(() => validatePolicy({ schema: 'podsecurityproof.policy.v2' }), /schema 必须是 "podsecurityproof.policy.v1"/);
  assert.throws(() => validatePolicy({ name: 'x' }), /schema 必须是/);
  assert.throws(() => validatePolicy({ schema: SCHEMA, name: '' }), /name 必须是非空字符串/);
  assert.throws(() => validatePolicy({ schema: SCHEMA, name: 42 }), PolicyError);
  assert.throws(() => validatePolicy({ schema: SCHEMA, name: null }), PolicyError);
  assert.equal(validatePolicy({ schema: SCHEMA, name: 'ok' }).name, 'ok');
  assert.equal(validatePolicy({ schema: SCHEMA, name: undefined }).name, 'unnamed');
});

test('policy：getDial / setDial / clonePolicy 语义', () => {
  const p = validatePolicy(load('sound-strict.json'));
  assert.equal(getDial(p, 'enforce.level'), 'restricted');
  assert.equal(getDial(p, 'scope.namespaces'), 'all');
  assert.deepEqual(getDial(p, 'exemptions.usernames'), []);
  assert.equal(getDial(p, 'nope.x'), undefined);
  assert.equal(getDial(null, 'enforce.level'), undefined);

  const p2 = setDial(p, 'enforce.level', 'baseline');
  assert.equal(p2.enforce.level, 'baseline');
  assert.equal(p.enforce.level, 'restricted');
  assert.notEqual(p2.enforce, p.enforce);
  const p3 = setDial(p, 'exemptions.usernames', ['break-glass']);
  assert.deepEqual(p3.exemptions.usernames, ['break-glass']);
  assert.deepEqual(p.exemptions.usernames, []);
  assert.throws(() => setDial(p, 'nope.x', 1), /未知 dial：nope\.x/);
  assert.throws(() => setDial(p, 'enforce.bogus', 1), /未知 dial：enforce\.bogus/);
  assert.throws(() => setDial(p, 'level', 1), /未知 dial：level/);

  const raw = load('multi-bypass-all.json');
  const c = validatePolicy(raw);
  const clone = clonePolicy(c);
  assert.deepEqual(clone, c);
  assert.notEqual(clone, c);
  assert.notEqual(clone.enforce, c.enforce);
  assert.notEqual(clone.exemptions, c.exemptions);
  clone.enforce.level = 'restricted';
  clone.exemptions.usernames.push('x');
  clone.exemptions.namespaces.push('y');
  assert.equal(c.enforce.level, 'baseline');
  assert.deepEqual(c.exemptions.usernames, ['break-glass', 'system:serviceaccount:apps:ci-runner']);
  assert.deepEqual(c.exemptions.namespaces, ['payments']);
  assert.deepEqual(copyDialValue(['a']), ['a']);
  assert.notEqual(copyDialValue(['a']), copyDialValue(['a']));
  assert.equal(copyDialValue('opaque'), 'opaque');
});

test('policy：全部非法夹具在结构校验层抛 PolicyError', () => {
  const invalid = readdirSync(FIX).filter((n) => n.startsWith('invalid-') && n.endsWith('.json')).sort();
  assert.equal(invalid.length, 19);
  for (const f of invalid) {
    const text = readFileSync(join(FIX, f), 'utf8');
    if (f === 'invalid-bad-json.json') {
      assert.throws(() => JSON.parse(text), SyntaxError, f);
      continue;
    }
    const raw = JSON.parse(text);
    assert.throws(() => validatePolicy(raw), PolicyError, f);
  }
});
