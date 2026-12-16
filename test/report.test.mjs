import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  validatePolicy, auditPolicy, render, renderText, renderJson, renderMarkdown, requestLabel, observationLabel,
  necessityLabel, layerShort, VERDICT_MARK, severityTag, exitCodeForVerdict,
} from '../src/index.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const FIX = join(ROOT, 'examples', 'fixtures');
const load = (name) => validatePolicy(JSON.parse(readFileSync(join(FIX, name), 'utf8')));
const audit = (name) => auditPolicy(load(name));
const findWitness = (name, code) => audit(name).findings.find((f) => f.code === code).witness;

test('report：layerShort 取标签首段，未知层级回落原名', () => {
  assert.equal(layerShort('level'), '强制级别层');
  assert.equal(layerShort('mode'), '强制模式层');
  assert.equal(layerShort('version'), '策略版本层');
  assert.equal(layerShort('scope'), '命名空间覆盖层');
  assert.equal(layerShort('exemption'), '豁免层');
  assert.equal(layerShort('meta'), '元层');
  assert.equal(layerShort('unknown'), 'unknown');
  assert.equal(layerShort(undefined), 'undefined');
  assert.deepEqual(VERDICT_MARK, { sound: '✔', bypassable: '✘', unproven: '？' });
  assert.equal(severityTag('critical'), '严重');
  assert.equal(severityTag('error'), '错误');
  assert.equal(severityTag('warning'), '提示');
  assert.equal(severityTag('unproven'), '未决');
  assert.equal(severityTag('other'), 'other');
});

test('report：requestLabel 覆盖普通请求、runtimeClassName 与多容器', () => {
  assert.equal(requestLabel({ attempt: { submitter: 'alice', namespace: 'apps', name: 'web', runtimeClassName: null, pod: { containers: [{ name: 'app' }] } } }),
    'alice 提交 apps/web（容器 app）');
  assert.equal(requestLabel({ attempt: { submitter: 'alice', namespace: 'apps', name: 'kata-runtime-test', runtimeClassName: 'kata-containers', pod: { containers: [{ name: 'app' }] } } }),
    'alice 提交 apps/kata-runtime-test（runtimeClassName kata-containers，容器 app）');
  assert.equal(requestLabel({ attempt: { submitter: 'alice', namespace: 'apps', name: 'multi', runtimeClassName: null, pod: { containers: [{ name: 'web' }, { name: 'sidecar' }] } } }),
    'alice 提交 apps/multi（容器 web、sidecar）');
  assert.equal(requestLabel(findWitness('ps101-baseline-level.json', 'PS101')), 'alice 提交 apps/web（容器 app）');
  assert.equal(requestLabel(findWitness('ps108-exempt-break-glass.json', 'PS108')), 'break-glass 提交 apps/break-glass-shell（容器 app）');
  assert.equal(requestLabel(findWitness('ps109-exempt-ci-runner.json', 'PS109')), 'system:serviceaccount:apps:ci-runner 提交 apps/ci-build（容器 app）');
  assert.equal(requestLabel(findWitness('ps110-exempt-runtime-class.json', 'PS110')), 'alice 提交 apps/kata-runtime-test（runtimeClassName kata-containers，容器 app）');
});

test('report：observationLabel —— 放行/拦截与决策描述（缺失字段不得把 undefined 打上屏幕）', () => {
  assert.equal(observationLabel(findWitness('ps101-baseline-level.json', 'PS101')),
    '放行｜生效级别 baseline（enforce-version v1.34，来源：命名空间 enforce 标签）→ 执行 12 项检查，违反 0 项');
  assert.equal(observationLabel(findWitness('ps103-audit-warn-mode.json', 'PS103')),
    '放行｜生效级别 privileged（enforce-version v1.34，来源：AdmissionConfiguration 默认值（命名空间无 enforce 标签））→ 执行 0 项检查，违反 0 项');
  assert.equal(observationLabel(findWitness('ps108-exempt-break-glass.json', 'PS108')),
    '放行｜豁免命中 username=break-glass → 完全跳过 Pod Security 检查');
  assert.equal(observationLabel({ allowed: false, deciding: '生效级别 restricted（enforce-version v1.34，来源：命名空间 enforce 标签）→ 执行 18 项检查，违反 1 项' }),
    '拦截｜生效级别 restricted（enforce-version v1.34，来源：命名空间 enforce 标签）→ 执行 18 项检查，违反 1 项');
  const omitted = { allowed: false };
  assert.equal(observationLabel(omitted), '拦截｜undefined');
  assert.equal(observationLabel({ allowed: true, deciding: null }), '放行｜null');
});

test('report：necessityLabel 受控与遮蔽两种描述', () => {
  assert.equal(necessityLabel({ necessity: 'controlled', rootDial: 'enforce.level' }),
    '只把 enforce.level 改回默认值，该请求不再被放行（受控）');
  assert.equal(necessityLabel({ necessity: 'masked', rootDial: 'scope.namespaces' }),
    '只把 scope.namespaces 改回默认值后该请求仍被放行（被其它偏离 dial 遮蔽）；隔离其它偏离 dial（只保留 scope.namespaces 偏离）后仍能独立复现，再改回 scope.namespaces 后不再被放行（遮蔽）');
  assert.equal(necessityLabel({ necessity: 'other', rootDial: 'enforce.mode' }),
    '只把 enforce.mode 改回默认值，该请求不再被放行（受控）');
});

test('report：renderText —— sound 无发现时的屏幕文案与退出码行', () => {
  const out = renderText(audit('sound-strict.json'));
  assert.equal(out, [
    '策略：sound-strict',
    '结论：✔ sound（结构证明 sound｜见证 0 条｜发现 0 条）',
    '',
    '未发现任何会改变结论的发现。',
    '结构证明的每条义务都成立，见证搜索也未构造出「被准入放行、却越过 enforce 级别 / enforce 标签 / enforce-version / 命名空间覆盖 / 豁免边界」的工作负载创建请求。',
    '退出码：0',
  ].join('\n'));
  const minimal = renderText(audit('minimal.json'));
  assert.equal(minimal.split('\n')[0], '策略：minimal');
  assert.equal(minimal.split('\n')[1], '结论：✔ sound（结构证明 sound｜见证 0 条｜发现 0 条）');
  assert.equal(minimal.split('\n').at(-1), '退出码：0');
});

test('report：renderText —— bypassable 分组、见证三行（请求/观测/归因）与 verbose 展开', () => {
  const res = audit('ps101-baseline-level.json');
  const out = renderText(res);
  const lines = out.split('\n');
  assert.equal(lines[0], '策略：ps101-baseline-level');
  assert.equal(lines[1], '结论：✘ bypassable（结构证明 unsound｜见证 1 条｜发现 1 条）');
  assert.equal(lines[2], '');
  assert.equal(lines[3], `── 会改变结论的发现（1）${'─'.repeat(30)}`);
  assert.equal(lines[4], '  [严重] PS101 baseline-level（强制级别层）');
  assert.equal(lines[5], `      ${res.findings[0].message}`);
  assert.equal(lines[6], '      请求：alice 提交 apps/web（容器 app）');
  assert.equal(lines[7], '      观测：放行｜生效级别 baseline（enforce-version v1.34，来源：命名空间 enforce 标签）→ 执行 12 项检查，违反 0 项');
  assert.equal(lines[8], '      归因：只把 enforce.level 改回默认值，该请求不再被放行（受控）');
  assert.equal(lines[9], '');
  assert.equal(lines[10], '退出码：1');
  assert.equal(lines.length, 11);
  // 严重度标签：error → [错误]
  const err = renderText(audit('ps104-version-v1-33.json'));
  assert.match(err, /^  \[错误\] PS104 version-skips-host-probes（策略版本层）$/m);
  // verbose：见证细节展开 + 结构证明义务
  const v = renderText(res, { verbose: true });
  assert.ok(v.includes(`── 结构证明义务（11）${'─'.repeat(24)}`));
  const o1 = res.proof.obligations.find((o) => o.id === 'P-NOT-BASELINE');
  assert.ok(v.includes(`  ✘ P-NOT-BASELINE [unsound] ${o1.detail}`));
  const o2 = res.proof.obligations.find((o) => o.id === 'P-NOT-PRIVILEGED');
  assert.ok(v.includes(`  ✔ P-NOT-PRIVILEGED [sound] ${o2.detail}`));
  assert.ok(v.includes('      见证类型：baseline-level'));
  assert.ok(v.includes('      根因 dial：enforce.level'));
  assert.ok(v.includes('      执行检查数：12'));
  assert.ok(v.includes('      声明命名空间数：3'));
  assert.ok(v.includes('      声明标签数：18'));
  assert.ok(v.includes('      声明豁免项数：0'));
  assert.equal(v.split('\n').at(-1), '退出码：1');
  assert.equal(renderText(res, { verbose: false }), out);
});

test('report：renderText —— masked 归因长句出现在屏幕上', () => {
  const out = renderText(audit('masked-sandbox-by-mode.json'));
  assert.ok(out.includes('      归因：只把 scope.namespaces 改回默认值后该请求仍被放行（被其它偏离 dial 遮蔽）；隔离其它偏离 dial（只保留 scope.namespaces 偏离）后仍能独立复现，再改回 scope.namespaces 后不再被放行（遮蔽）'));
  assert.ok(out.includes('      归因：只把 enforce.mode 改回默认值，该请求不再被放行（受控）'));
  assert.ok(out.includes('── 会改变结论的发现（2）'));
});

test('report：renderText —— unproven 分组与 opaque 说明（不把不知道当没问题）', () => {
  const res = audit('ps112-opaque-multi.json');
  const out = renderText(res);
  const lines = out.split('\n');
  assert.equal(lines[0], '策略：ps112-opaque-multi');
  assert.equal(lines[1], '结论：？ unproven（结构证明 unproven｜见证 0 条｜发现 1 条）');
  assert.equal(lines[3], `── 模型外行为与弃权（1）${'─'.repeat(28)}`);
  assert.equal(lines[4], '  [未决] PS112 opaque-dial（元层）');
  assert.equal(lines[5], '      策略声明了模型外行为：enforce.version、exemptions.runtimeClasses');
  assert.equal(lines[6], '');
  assert.equal(lines[7], '  声明为 opaque 的 dial：enforce.version、exemptions.runtimeClasses');
  assert.equal(lines[8], '  这些地方的行为无法从策略文本判读；结论为 unproven —— 本工具不把「不知道」当成「没问题」。');
  assert.equal(lines[9], '');
  assert.equal(lines[10], '退出码：3');
  assert.equal(lines.length, 11);
  // bypassable 与 opaque 并存：两组都在，opaque 说明在最后
  const both = renderText(audit('unsafe-plus-opaque.json'));
  assert.ok(both.includes(`── 会改变结论的发现（2）${'─'.repeat(30)}`));
  assert.ok(both.includes(`── 模型外行为与弃权（1）${'─'.repeat(28)}`));
  assert.ok(both.indexOf('── 会改变结论的发现') < both.indexOf('── 模型外行为与弃权'));
  assert.ok(both.includes('  声明为 opaque 的 dial：enforce.level'));
  assert.ok(both.endsWith('\n退出码：1'));
});

test('report：renderText —— 屏幕渲染契约：退出码行永远是最后一行', () => {
  const cases = [
    ['minimal.json', 0], ['sound-strict.json', 0], ['ps101-baseline-level.json', 1], ['ps104-version-v1-33.json', 1],
    ['multi-bypass-all.json', 1], ['masked-mode-by-privileged.json', 1], ['masked-sandbox-by-mode.json', 1],
    ['ps112-opaque-single.json', 3], ['ps112-opaque-multi.json', 3], ['unsafe-plus-opaque.json', 1],
  ];
  for (const [f, code] of cases) {
    const res = audit(f);
    assert.equal(exitCodeForVerdict(res.verdict), code, f);
    for (const verbose of [false, true]) {
      const out = renderText(res, { verbose });
      const lines = out.split('\n');
      assert.equal(lines.at(-1), `退出码：${code}`, `${f}/${verbose}`);
      assert.equal(lines.filter((l) => l.startsWith('退出码：')).length, 1, `${f}/${verbose}`);
      assert.equal(lines[0], `策略：${res.policy}`, `${f}/${verbose}`);
      assert.match(lines[1], /^结论：[✔✘？] (sound|bypassable|unproven)（结构证明 (sound|unsound|unproven)｜见证 \d+ 条｜发现 \d+ 条）$/, `${f}/${verbose}`);
    }
  }
});

test('report：renderJson —— schema 与字段契约（含 witness 条件展开）', () => {
  const res = audit('ps101-baseline-level.json');
  const text = renderJson(res);
  assert.ok(!text.endsWith('\n'));
  const j = JSON.parse(text);
  assert.deepEqual(Object.keys(j), ['schema', 'policy', 'verdict', 'exitCode', 'proof', 'witnessCount', 'opaqueDials', 'findings']);
  assert.equal(j.schema, 'podsecurityproof.report.v1');
  assert.equal(j.policy, 'ps101-baseline-level');
  assert.equal(j.verdict, 'bypassable');
  assert.equal(j.exitCode, 1);
  assert.equal(j.witnessCount, 1);
  assert.deepEqual(j.opaqueDials, []);
  assert.deepEqual(j.proof, res.proof);
  assert.deepEqual(Object.keys(j.findings[0]), ['code', 'layer', 'severity', 'title', 'subject', 'message', 'witness']);
  assert.deepEqual(j.findings[0].witness, res.findings[0].witness);
  const opaque = JSON.parse(renderJson(audit('ps112-opaque-multi.json')));
  assert.equal(opaque.exitCode, 3);
  assert.equal(opaque.witnessCount, 0);
  assert.equal(opaque.verdict, 'unproven');
  assert.deepEqual(Object.keys(opaque.findings[0]), ['code', 'layer', 'severity', 'title', 'subject', 'message']);
  assert.equal('witness' in opaque.findings[0], false);
  const both = JSON.parse(renderJson(audit('unsafe-plus-opaque.json')));
  assert.equal(both.witnessCount, 2);
  assert.equal(both.findings.length, 3);
  assert.ok('witness' in both.findings[0]);
  assert.ok('witness' in both.findings[1]);
  assert.equal('witness' in both.findings[2], false);
  assert.equal(both.exitCode, 1);
  const sound = JSON.parse(renderJson(audit('sound-strict.json')));
  assert.equal(sound.exitCode, 0);
  assert.equal(sound.witnessCount, 0);
  assert.deepEqual(sound.findings, []);
});

test('report：renderMarkdown —— 标题、结论、义务表、发现表与见证列表', () => {
  const res = audit('ps101-baseline-level.json');
  const md = renderMarkdown(res);
  const L = md.split('\n');
  assert.equal(L[0], '# Kubernetes Pod Security Admission 策略审计 — ps101-baseline-level');
  assert.equal(L[2], '**结论：bypassable**（结构证明 unsound，见证 1 条，发现 1 条）');
  assert.ok(md.includes('## 结构证明义务'));
  assert.ok(md.includes('| 义务 | 主张 | 状态 | 说明 |'));
  assert.ok(md.includes('|---|---|---|---|'));
  const o = res.proof.obligations.find((x) => x.id === 'P-NOT-BASELINE');
  assert.ok(md.includes(`| \`P-NOT-BASELINE\` | ${o.claim} | unsound | ${o.detail} |`));
  assert.ok(md.includes('## 发现'));
  assert.ok(md.includes('| 规则 | 严重度 | 层级 | 标题 | 说明 |'));
  assert.ok(md.includes('|---|---|---|---|---|'));
  assert.ok(md.includes(`| \`PS101\` | critical | level | baseline-level | ${res.findings[0].message} |`));
  assert.ok(md.includes('## 可复现工作负载见证'));
  assert.ok(md.includes(`- \`PS101\` — 请求 alice 提交 apps/web（容器 app） 放行；${res.findings[0].message}`));
  assert.ok(md.includes('  - 观测：放行｜生效级别 baseline（enforce-version v1.34，来源：命名空间 enforce 标签）→ 执行 12 项检查，违反 0 项'));
  assert.ok(md.includes('  - 根因 dial：`enforce.level`（controlled）'));
  const sound = renderMarkdown(audit('sound-strict.json'));
  assert.ok(sound.startsWith('# Kubernetes Pod Security Admission 策略审计 — sound-strict\n'));
  assert.ok(sound.includes('**结论：sound**（结构证明 sound，见证 0 条，发现 0 条）'));
  assert.ok(sound.includes('## 发现\n\n无。\n'));
  assert.equal(sound.includes('## 可复现工作负载见证'), false);
  const unproven = renderMarkdown(audit('unsafe-plus-opaque.json'));
  assert.ok(unproven.includes('| `PS112` | unproven | meta | opaque-dial | 策略声明了模型外行为：enforce.level |'));
  assert.ok(unproven.includes('- `PS106` — 请求 alice 提交 payments/legacy-batch（容器 app） 放行；'));
  assert.equal(unproven.includes('- `PS112`'), false);
});

test('report：render 按 format 分派（json / markdown / md / text 缺省）', () => {
  const res = audit('multi-bypass-all.json');
  assert.equal(render(res, 'json'), renderJson(res));
  assert.equal(render(res, 'markdown'), renderMarkdown(res));
  assert.equal(render(res, 'md'), renderMarkdown(res));
  assert.equal(render(res), renderText(res));
  assert.equal(render(res, 'text'), renderText(res));
  assert.equal(render(res, 'text', { verbose: true }), renderText(res, { verbose: true }));
  assert.equal(render(res, 'bogus'), renderText(res));
  assert.notEqual(render(res, 'json'), render(res, 'markdown'));
  assert.equal(JSON.parse(render(res, 'json')).findings.length, 6);
});
