import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as api from '../src/index.mjs';
import {
  USAGE, parseArgs, loadPolicy, run, renderRules, renderExplain, renderText, auditPolicy,
  RULES, RULES_BY_CODE, UsageError, PolicyError, validatePolicy, SCHEMA,
} from '../src/index.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const FIX = join(ROOT, 'examples', 'fixtures');
const BIN = join(ROOT, 'bin', 'podsecurityproof.mjs');
const ex = (name) => join(FIX, name);
const cleanEnv = () => {
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  return env;
};
const bin = (args) => spawnSync(process.execPath, [BIN, ...args], { cwd: ROOT, encoding: 'utf8', env: cleanEnv(), maxBuffer: 16 * 1024 * 1024 });

test('cli：USAGE 文本契约（用法 / 退出码 / schema / opaque 说明）', () => {
  const L = USAGE.split('\n');
  assert.equal(L[0], 'podsecurityproof — 审一份「Kubernetes Pod Security Admission 策略」声明');
  assert.ok(L.includes('用法：'));
  assert.ok(L.includes('  podsecurityproof audit <policy.json> [--format text|json|markdown] [--verbose] [--quiet]'));
  assert.ok(L.includes('  podsecurityproof explain <规则码>          # 解释某条规则码的含义与判据'));
  assert.ok(L.includes('  podsecurityproof rules [--format text|json|markdown]'));
  assert.ok(L.includes('  podsecurityproof --version | --help'));
  assert.ok(L.includes('退出码：'));
  assert.ok(L.includes('  0  健全（sound）        未发现被准入放行、却越过所声称 Pod 安全边界的工作负载'));
  assert.ok(L.includes('  1  可绕过（bypassable） 至少一个具体工作负载创建请求被准入放行，却越过了 enforce 级别 / enforce 标签 / enforce-version / 命名空间覆盖 / 豁免边界'));
  assert.ok(L.includes('  3  未决（unproven）     存在 opaque dial 或两层证据矛盾'));
  assert.ok(L.includes('  2  用法错误             参数 / 策略结构不合法'));
  assert.ok(L.includes('策略 schema（podsecurityproof.policy.v1）：'));
  assert.ok(L.includes('    "schema": "podsecurityproof.policy.v1",'));
  assert.ok(L.includes('    "name": "acme-psa",'));
  assert.ok(L.includes('    "enforce": { "level": "restricted", "mode": "enforce", "version": "v1.34" },'));
  assert.ok(L.includes('    "scope": { "namespaces": "all" },'));
  assert.ok(L.includes('    "exemptions": { "usernames": [], "runtimeClasses": [], "namespaces": [] }'));
  assert.ok(L.includes('任一 dial 都可写成 "opaque" —— 表示该处行为不在模型内，策略将被判 unproven。'));
  assert.ok(L.includes('默认值是一份严格策略：enforce.level=restricted / enforce.mode=enforce / enforce.version=v1.34 /'));
  assert.ok(L.includes('scope.namespaces=all / exemptions.usernames=[] / exemptions.runtimeClasses=[] / exemptions.namespaces=[]。'));
  assert.ok(L.at(-1).endsWith('exemptions.namespaces=[]。'));
  assert.equal(USAGE.endsWith('\n'), false);
});

test('cli：parseArgs 解析子命令、位置参数与选项', () => {
  assert.deepEqual(parseArgs([]), { command: null, file: null, format: 'text', verbose: false, quiet: false, code: null, help: false, version: false });
  assert.deepEqual(parseArgs(['audit', 'a.json']), { command: 'audit', file: 'a.json', format: 'text', verbose: false, quiet: false, code: null, help: false, version: false });
  assert.equal(parseArgs(['audit', 'a.json', '--format', 'json']).format, 'json');
  assert.equal(parseArgs(['audit', 'a.json', '--format=json']).format, 'json');
  assert.equal(parseArgs(['audit', 'a.json', '--format', 'markdown']).format, 'markdown');
  assert.equal(parseArgs(['audit', 'a.json', '--format', 'md']).format, 'md');
  assert.equal(parseArgs(['--format=md', 'audit', 'a.json']).format, 'md');
  assert.equal(parseArgs(['--format', 'json', 'audit', 'a.json']).format, 'json');
  const v = parseArgs(['audit', 'a.json', '--verbose', '--quiet']);
  assert.equal(v.verbose, true);
  assert.equal(v.quiet, true);
  assert.equal(parseArgs(['audit', 'a.json', '-q']).quiet, true);
  assert.equal(parseArgs(['-h']).help, true);
  assert.equal(parseArgs(['--help']).help, true);
  assert.equal(parseArgs(['--version']).version, true);
  assert.equal(parseArgs(['explain', 'ps105']).code, 'ps105');
  assert.equal(parseArgs(['explain']).code, null);
  const r = parseArgs(['rules', '--format', 'json']);
  assert.equal(r.command, 'rules');
  assert.equal(r.format, 'json');
  assert.equal(parseArgs(['audit', 'a.json', 'extra']).file, 'a.json');
  assert.equal(parseArgs(['audit', '--verbose', 'a.json']).file, 'a.json');
  assert.equal(parseArgs(['audit', '--format', 'json', 'a.json']).file, 'a.json');
  assert.equal(parseArgs(['explain', '--format', 'json', 'PS105']).code, 'PS105');
});

test('cli：parseArgs 拒绝未知选项、非法 format、缺值', () => {
  assert.throws(() => parseArgs(['audit', 'a.json', '--bogus']), (e) => e instanceof UsageError && e.message === '不认识的选项：--bogus');
  assert.throws(() => parseArgs(['-x']), (e) => e instanceof UsageError && e.message === '不认识的选项：-x');
  assert.throws(() => parseArgs(['rules', '--bogus']), /不认识的选项：--bogus/);
  assert.throws(() => parseArgs(['--format', 'xml']), (e) => e instanceof UsageError && e.message === '--format 不支持 "xml"');
  assert.throws(() => parseArgs(['--format=xml']), /--format 不支持 "xml"/);
  assert.throws(() => parseArgs(['audit', 'a.json', '--format', 'yaml']), /--format 不支持 "yaml"/);
  assert.throws(() => parseArgs(['audit', 'a.json', '--format']), (e) => e instanceof UsageError && e.message === '--format 需要一个值（text / json / markdown）');
  assert.throws(() => parseArgs(['audit', 'a.json', '--format=']), /--format 不支持 ""/);
  for (const fn of [() => parseArgs(['--bogus']), () => parseArgs(['--format', 'xml']), () => parseArgs(['--format'])]) {
    try {
      fn();
      assert.fail('应当抛错');
    } catch (e) {
      assert.equal(e.name, 'UsageError');
      assert.equal(e.code, 'ERR_USAGE');
    }
  }
});

test('cli：loadPolicy 读文件、缺路径 / 读不到 / 坏 JSON / 非法策略的错误类型', () => {
  assert.throws(() => loadPolicy(null), (e) => e instanceof UsageError && e.message === '缺少策略文件路径：podsecurityproof audit <policy.json>');
  assert.throws(() => loadPolicy(undefined), /缺少策略文件路径/);
  assert.throws(() => loadPolicy(ex('no-such-file.json')), (e) => e instanceof UsageError && e.message.startsWith('读不到策略文件 ') && e.message.includes('no-such-file.json'));
  assert.throws(() => loadPolicy(ex('invalid-bad-json.json')), (e) => e instanceof PolicyError && e.message.startsWith('策略文件不是合法 JSON：'));
  assert.throws(() => loadPolicy(ex('invalid-schema.json')), (e) => e instanceof PolicyError && e.message === 'schema 必须是 "podsecurityproof.policy.v1"（收到 "podsecurityproof.policy.v2"）');
  assert.throws(() => loadPolicy(ex('invalid-null.json')), (e) => e instanceof PolicyError && e.message === '策略必须是 JSON 对象');
  const a = loadPolicy(ex('minimal.json'));
  assert.equal(a.name, 'minimal');
  assert.equal(a.enforce.level, 'restricted');
  assert.equal(a.enforce.mode, 'enforce');
  assert.equal(a.enforce.version, 'v1.34');
  assert.equal(a.scope.namespaces, 'all');
  assert.deepEqual(a.exemptions, { usernames: [], runtimeClasses: [], namespaces: [] });
  assert.deepEqual(a, validatePolicy({ schema: SCHEMA, name: 'minimal' }));
  assert.equal(loadPolicy(ex('sound-strict.json')).name, 'sound-strict');
  assert.equal(loadPolicy(ex('ps112-opaque-multi.json')).enforce.version, 'opaque');
  assert.equal(loadPolicy(ex('ps112-opaque-multi.json')).opaqueDials, undefined);
});

test('cli：run 基础命令 —— --version / --help / 无子命令', () => {
  assert.deepEqual(run(['--version']), { stdout: 'podsecurityproof 0.1.0', exitCode: 0 });
  assert.deepEqual(run(['--help']), { stdout: USAGE, exitCode: 0 });
  assert.deepEqual(run(['-h']), { stdout: USAGE, exitCode: 0 });
  assert.deepEqual(run([]), { stdout: USAGE, exitCode: 2 });
  assert.deepEqual(run(['--verbose']), { stdout: USAGE, exitCode: 2 });
  assert.deepEqual(run(['--version', 'audit']), { stdout: 'podsecurityproof 0.1.0', exitCode: 0 });
  assert.deepEqual(run(['--help', 'frobnicate']), { stdout: USAGE, exitCode: 0 });
  assert.throws(() => run(['frobnicate']), (e) => e instanceof UsageError && e.message === '不认识的子命令：frobnicate');
  try {
    run(['FROB']);
    assert.fail('应当抛错');
  } catch (e) {
    assert.equal(e instanceof UsageError, true);
    assert.equal(e.code, 'ERR_USAGE');
  }
});

test('cli：run audit 的 text / json / markdown 与退出码', () => {
  const sound = run(['audit', ex('sound-strict.json')]);
  assert.equal(sound.exitCode, 0);
  assert.equal(sound.stdout, renderText(auditPolicy(loadPolicy(ex('sound-strict.json')))));
  assert.ok(sound.stdout.endsWith('\n退出码：0'));
  const bad = run(['audit', ex('ps101-baseline-level.json')]);
  assert.equal(bad.exitCode, 1);
  assert.ok(bad.stdout.includes('结论：✘ bypassable'));
  assert.ok(bad.stdout.endsWith('\n退出码：1'));
  const un = run(['audit', ex('ps112-opaque-single.json')]);
  assert.equal(un.exitCode, 3);
  assert.ok(un.stdout.includes('结论：？ unproven'));
  assert.ok(un.stdout.endsWith('\n退出码：3'));
  const json = run(['audit', ex('ps101-baseline-level.json'), '--format', 'json']);
  assert.equal(json.exitCode, 1);
  assert.equal(JSON.parse(json.stdout).schema, 'podsecurityproof.report.v1');
  assert.equal(JSON.parse(json.stdout).exitCode, 1);
  const jsonEq = run(['audit', ex('ps101-baseline-level.json'), '--format=json']);
  assert.equal(jsonEq.stdout, json.stdout);
  const md = run(['audit', ex('ps101-baseline-level.json'), '--format', 'markdown']);
  assert.equal(md.exitCode, 1);
  assert.ok(md.stdout.startsWith('# Kubernetes Pod Security Admission 策略审计 — ps101-baseline-level\n'));
  assert.ok(md.stdout.includes('**结论：bypassable**（结构证明 unsound，见证 1 条，发现 1 条）'));
  assert.ok(md.stdout.includes('## 可复现工作负载见证'));
  assert.equal(md.stdout.includes('退出码：'), false);
  assert.equal(md.stdout.endsWith('\n'), true);
  assert.equal(run(['audit', ex('ps101-baseline-level.json'), '--format', 'md']).stdout, md.stdout);
  const verbose = run(['audit', ex('ps101-baseline-level.json'), '--verbose']);
  assert.equal(verbose.exitCode, 1);
  assert.ok(verbose.stdout.includes('── 结构证明义务（11）'));
  assert.ok(verbose.stdout.includes('      见证类型：baseline-level'));
  assert.ok(verbose.stdout.endsWith('\n退出码：1'));
  assert.throws(() => run(['audit', ex('invalid-schema.json')]), PolicyError);
  assert.throws(() => run(['audit', ex('invalid-bad-json.json')]), PolicyError);
  assert.throws(() => run(['audit']), UsageError);
  assert.throws(() => run(['audit', ex('ps101-baseline-level.json'), '--bogus']), UsageError);
});

test('cli：run audit --quiet 只留结论行与退出码行', () => {
  assert.deepEqual(run(['audit', ex('ps101-baseline-level.json'), '--quiet']), { stdout: '结论：bypassable\n退出码：1', exitCode: 1 });
  assert.deepEqual(run(['audit', ex('sound-strict.json'), '--quiet']), { stdout: '结论：sound\n退出码：0', exitCode: 0 });
  assert.deepEqual(run(['audit', ex('ps112-opaque-single.json'), '-q']), { stdout: '结论：unproven\n退出码：3', exitCode: 3 });
  assert.deepEqual(run(['audit', ex('multi-bypass-all.json'), '-q']), { stdout: '结论：bypassable\n退出码：1', exitCode: 1 });
  // --quiet 优先于 --verbose：只折叠成两行，但退出码行始终可见
  assert.deepEqual(run(['audit', ex('ps101-baseline-level.json'), '--quiet', '--verbose']), { stdout: '结论：bypassable\n退出码：1', exitCode: 1 });
  assert.equal(run(['audit', ex('ps101-baseline-level.json'), '--quiet']).stdout.split('\n').length, 2);
});

test('cli：run rules 的 text 与 json / markdown', () => {
  const r = run(['rules']);
  assert.equal(r.exitCode, 0);
  assert.equal(r.stdout, renderRules(RULES));
  assert.ok(r.stdout.startsWith('规则码总表（按层级）\n\n── level ──\n'));
  assert.ok(r.stdout.includes('  PS101 [critical] baseline-level\n      ' + RULES_BY_CODE.get('PS101').summary));
  assert.ok(r.stdout.includes('  PS113 [unproven] proof-witness-contradiction\n      ' + RULES_BY_CODE.get('PS113').summary));
  assert.ok(r.stdout.endsWith('\n共 13 条规则码。'));
  const j = run(['rules', '--format', 'json']);
  assert.equal(j.exitCode, 0);
  const arr = JSON.parse(j.stdout);
  assert.equal(arr.length, 13);
  assert.deepEqual(Object.keys(arr[0]), ['code', 'layer', 'severity', 'title', 'summary', 'breach', 'witnessKind']);
  assert.deepEqual(arr[0], {
    code: 'PS101', layer: 'level', severity: 'critical', title: 'baseline-level', summary: RULES_BY_CODE.get('PS101').summary, breach: true, witnessKind: 'baseline-level',
  });
  assert.equal(arr[12].code, 'PS113');
  assert.equal(arr[12].witnessKind, null);
  assert.equal(arr[12].breach, false);
  assert.deepEqual(arr.map((x) => x.code), RULES.map((x) => x.code));
  assert.equal(run(['rules', '--format', 'markdown']).stdout, j.stdout);
  assert.equal(run(['rules', '--format=md']).stdout, j.stdout);
  assert.throws(() => run(['rules', '--bogus']), UsageError);
});

test('cli：run explain 大小写归一、缺码与未知码', () => {
  const a = run(['explain', 'PS105']);
  assert.equal(a.exitCode, 0);
  assert.ok(a.stdout.startsWith('PS105 — version-skips-runasuser-zero\n\n层级：version\n严重度：error\n是否说明「存在被准入放行却越过 Pod 安全边界的工作负载」：是\n'));
  assert.equal(run(['explain', 'ps105']).stdout, a.stdout);
  assert.equal(run(['explain', 'Ps105']).stdout, a.stdout);
  assert.throws(() => run(['explain']), (e) => e instanceof UsageError && e.message === '缺少规则码：podsecurityproof explain PS105');
  assert.throws(() => run(['explain', 'PS999']), (e) => e instanceof UsageError && e.message === '未登记的规则码：PS999（可用 podsecurityproof rules 查看全部）');
  assert.throws(() => run(['explain', 'ps999']), /未登记的规则码：ps999/);
  assert.throws(() => run(['explain', 'bogus']), UsageError);
});

test('cli：run 未知子命令抛 UsageError', () => {
  for (const argv of [['frobnicate'], ['AUDIT'], ['--bogus'], ['audit', 'x', '--format', 'xml']]) {
    assert.throws(() => run(argv), (e) => e instanceof UsageError && e.code === 'ERR_USAGE' && e.name === 'UsageError', argv.join(' '));
  }
  try {
    run(['nope', 'a']);
    assert.fail('应当抛错');
  } catch (e) {
    assert.equal(e.message, '不认识的子命令：nope');
  }
});

test('cli：renderRules 文本按层级分组与计数', () => {
  const text = renderRules(RULES);
  assert.ok(text.startsWith('规则码总表（按层级）\n\n── level ──\n  PS101 [critical] baseline-level\n      '));
  const layers = [...text.matchAll(/^── ([a-z]+) ──$/gm)].map((m) => m[1]);
  assert.deepEqual(layers, ['level', 'mode', 'version', 'scope', 'exemption', 'meta']);
  assert.ok(text.includes('\n\n── mode ──\n  PS103 [critical] enforce-label-missing\n'));
  assert.ok(text.includes('\n\n── meta ──\n  PS112 [unproven] opaque-dial\n'));
  assert.ok(text.endsWith('\n共 13 条规则码。'));
  assert.equal(text.split('\n').filter((l) => /^  PS\d{3} \[/.test(l)).length, 13);
  assert.equal(renderRules([]), '规则码总表（按层级）\n\n共 0 条规则码。');
  assert.equal(renderRules(RULES.slice(0, 2)), '规则码总表（按层级）\n\n── level ──\n  PS101 [critical] baseline-level\n      ' + RULES[0].summary + '\n  PS102 [critical] privileged-level\n      ' + RULES[1].summary + '\n\n共 2 条规则码。');
  const j = renderRules(RULES, 'json');
  assert.equal(j, renderRules(RULES, 'markdown'));
  assert.equal(j, renderRules(RULES, 'md'));
  assert.equal(JSON.parse(j).length, 13);
});

test('cli：renderExplain 两种判据分支', () => {
  const ps101 = renderExplain(RULES_BY_CODE.get('PS101'));
  assert.equal(ps101, [
    'PS101 — baseline-level',
    '',
    '层级：level',
    '严重度：critical',
    '是否说明「存在被准入放行却越过 Pod 安全边界的工作负载」：是',
    '',
    '含义：',
    '  ' + RULES_BY_CODE.get('PS101').summary,
    '',
    '判据：',
    '  必须构造出 baseline-level 形态的见证（一次具体工作负载创建请求真跑参考渲染器 + 规范准入环境 + 确定性求值器，观测到「请求被准入放行且生效级别 / 版本 / 默认回落 / 豁免命中符合该规则码的机制」），且「只把根因 dial 改回默认值」后该请求不再被放行（受控实验归因；被遮蔽时隔离其它偏离 dial 后独立复现）。',
  ].join('\n'));
  const ps112 = renderExplain(RULES_BY_CODE.get('PS112'));
  assert.ok(ps112.includes('层级：meta\n严重度：unproven\n是否说明「存在被准入放行却越过 Pod 安全边界的工作负载」：否\n'));
  assert.ok(ps112.endsWith('\n判据：\n  该规则码在策略声明 opaque dial（PS112）或两层证据交叉核对发现矛盾（PS113）时触发，不需要单独的工作负载见证。'));
  const ps113 = renderExplain(RULES_BY_CODE.get('PS113'));
  assert.ok(ps113.startsWith('PS113 — proof-witness-contradiction\n'));
  assert.ok(ps113.includes('严重度：unproven\n'));
  const warn = renderExplain({ ...RULES_BY_CODE.get('PS103'), severity: 'warning' });
  assert.ok(warn.includes('严重度：warning（提示，不改变结论）\n'));
  const warnCritical = renderExplain({ ...RULES_BY_CODE.get('PS101'), severity: 'critical' });
  assert.ok(warnCritical.includes('严重度：critical\n'));
  assert.equal(warnCritical.includes('（提示，不改变结论）'), false);
});

test('cli：bin 入口 —— 正常输出与退出码', () => {
  const v = bin(['--version']);
  assert.equal(v.status, 0);
  assert.equal(v.stdout, 'podsecurityproof 0.1.0\n');
  assert.equal(v.stderr, '');
  const sound = bin(['audit', ex('sound-strict.json')]);
  assert.equal(sound.status, 0);
  assert.ok(sound.stdout.endsWith('退出码：0\n'));
  assert.equal(sound.stderr, '');
  const bad = bin(['audit', ex('ps101-baseline-level.json')]);
  assert.equal(bad.status, 1);
  assert.ok(bad.stdout.includes('结论：✘ bypassable'));
  assert.ok(bad.stdout.endsWith('退出码：1\n'));
  assert.equal(bad.stderr, '');
  const un = bin(['audit', ex('ps112-opaque-single.json')]);
  assert.equal(un.status, 3);
  assert.ok(un.stdout.endsWith('退出码：3\n'));
  const quiet = bin(['audit', ex('ps101-baseline-level.json'), '--quiet']);
  assert.equal(quiet.status, 1);
  assert.equal(quiet.stdout, '结论：bypassable\n退出码：1\n');
  const json = bin(['audit', ex('ps112-opaque-multi.json'), '--format=json']);
  assert.equal(json.status, 3);
  assert.equal(JSON.parse(json.stdout).verdict, 'unproven');
  const rules = bin(['rules']);
  assert.equal(rules.status, 0);
  assert.ok(rules.stdout.endsWith('共 13 条规则码。\n'));
  const help = bin(['--help']);
  assert.equal(help.status, 0);
  assert.equal(help.stdout, `${USAGE}\n`);
});

test('cli：bin 入口 —— 错误映射到退出码 2 且 stderr 带「退出码：2」', () => {
  const miss = bin(['audit']);
  assert.equal(miss.status, 2);
  assert.equal(miss.stdout, '');
  assert.equal(miss.stderr, '错误：缺少策略文件路径：podsecurityproof audit <policy.json>\n退出码：2\n');
  const schema = bin(['audit', ex('invalid-schema.json')]);
  assert.equal(schema.status, 2);
  assert.equal(schema.stdout, '');
  assert.equal(schema.stderr, '错误：schema 必须是 "podsecurityproof.policy.v1"（收到 "podsecurityproof.policy.v2"）\n退出码：2\n');
  const badJson = bin(['audit', ex('invalid-bad-json.json')]);
  assert.equal(badJson.status, 2);
  assert.ok(badJson.stderr.startsWith('错误：策略文件不是合法 JSON：'));
  assert.ok(badJson.stderr.endsWith('\n退出码：2\n'));
  const noFile = bin(['audit', ex('no-such.json')]);
  assert.equal(noFile.status, 2);
  assert.ok(noFile.stderr.startsWith('错误：读不到策略文件 '));
  assert.ok(noFile.stderr.endsWith('\n退出码：2\n'));
  const fmt = bin(['audit', ex('ps101-baseline-level.json'), '--format', 'xml']);
  assert.equal(fmt.status, 2);
  assert.equal(fmt.stderr, '错误：--format 不支持 "xml"\n退出码：2\n');
  const opt = bin(['audit', ex('ps101-baseline-level.json'), '--bogus']);
  assert.equal(opt.status, 2);
  assert.equal(opt.stderr, '错误：不认识的选项：--bogus\n退出码：2\n');
  const sub = bin(['frobnicate']);
  assert.equal(sub.status, 2);
  assert.equal(sub.stderr, '错误：不认识的子命令：frobnicate\n退出码：2\n');
  const ex1 = bin(['explain', 'PS999']);
  assert.equal(ex1.status, 2);
  assert.equal(ex1.stderr, '错误：未登记的规则码：PS999（可用 podsecurityproof rules 查看全部）\n退出码：2\n');
  const none = bin([]);
  assert.equal(none.status, 2);
  assert.ok(none.stdout.startsWith('podsecurityproof — 审一份'));
  assert.equal(none.stderr, '');
});

test('cli：API —— index.mjs 导出全部 119 个符号', () => {
  const EXPECT = [
    'VERSION', 'UsageError', 'PolicyError', 'ManifestError', 'ScenarioError', 'ERR_USAGE', 'ERR_POLICY', 'ERR_MANIFEST', 'ERR_SCENARIO',
    'VERDICTS', 'EXIT_CODES', 'effectOfSeverity', 'verdictFromFindings', 'exitCodeForVerdict', 'combineProofStatuses',
    'RULES', 'RULES_BY_CODE', 'RULE_ORDER', 'BREACH_CODES', 'WITNESS_KINDS', 'LAYERS', 'LAYER_LABELS', 'SEVERITIES', 'DECIDING_SEVERITIES', 'finding',
    'LEVELS', 'LATEST_VERSION', 'SUPPORTED_VERSIONS', 'ADMISSION_CONFIG_API_VERSION',
    'BASELINE_CAPABILITIES', 'RESTRICTED_ADD_CAPABILITIES', 'RESTRICTED_VOLUME_TYPES', 'VOLUME_TYPES',
    'SELINUX_TYPES', 'SELINUX_TYPES_SINCE_1_31', 'SAFE_SYSCTLS', 'CHECK_GATES', 'LINUX_ONLY_CHECKS', 'PROBE_NAMES', 'LIFECYCLE_HOOKS',
    'isPlainObject', 'isStringArray', 'isNonEmptyString', 'parseVersion', 'versionAtLeast', 'versionLessThan', 'normalizeVersion',
    'isKnownLevel', 'isBaselineCapability', 'isRestrictedVolumeType', 'allowedSeLinuxTypes', 'allowedSysctls',
    'SCHEMA', 'SECTIONS', 'OPAQUE', 'DIAL_SPECS', 'DEFAULTS', 'DIAL_NAMES', 'ENUM_DIAL_NAMES', 'LIST_DIAL_NAMES', 'copyDialValue',
    'validatePolicy', 'opaqueDials', 'getDial', 'setDial', 'clonePolicy',
    'SUBMITTER_KINDS', 'CLUSTER', 'clusterFor', 'validateCluster', 'resolveSubmitter', 'hasNamespace',
    'LABEL_PREFIX', 'ENFORCE_LABEL', 'ENFORCE_VERSION_LABEL', 'AUDIT_LABEL', 'AUDIT_VERSION_LABEL', 'WARN_LABEL', 'WARN_VERSION_LABEL',
    'SCOPE_NAMESPACES', 'renderPsa', 'renderedNamespaceCount', 'renderedLabelCount', 'renderedExemptionCount',
    'CHECK_ORDER', 'normalizeRequest', 'evaluateChecks', 'decisionLabel', 'admit', 'validatePsa',
    'provePolicy',
    'KIND_OF_CODE', 'ALL_DIALS', 'PROBE_ATTEMPTS', 'isDeviant', 'resetDial', 'isolateDial', 'effectiveConfig', 'collectWitnesses',
    'OBLIGATION_CODES', 'CODE_TO_OBLIGATION', 'auditPolicy', 'crossCheck',
    'render', 'renderText', 'renderJson', 'renderMarkdown', 'requestLabel', 'observationLabel', 'necessityLabel', 'layerShort', 'VERDICT_MARK', 'severityTag',
    'USAGE', 'parseArgs', 'loadPolicy', 'run', 'renderRules', 'renderExplain',
  ];
  assert.equal(EXPECT.length, 119);
  assert.equal(new Set(EXPECT).size, 119);
  assert.deepEqual(Object.keys(api).sort(), [...EXPECT].sort());
  for (const name of ['auditPolicy', 'provePolicy', 'collectWitnesses', 'crossCheck', 'run', 'render', 'renderExplain', 'renderRules', 'admit', 'renderPsa']) {
    assert.equal(typeof api[name], 'function', name);
  }
  assert.equal(api.VERSION, '0.1.0');
  assert.equal(api.SCHEMA, 'podsecurityproof.policy.v1');
  assert.equal(api.USAGE, USAGE);
  assert.equal(api.renderExplain, renderExplain);
  assert.equal(api.run, run);
  assert.equal(api.auditPolicy, auditPolicy);
});
