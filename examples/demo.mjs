// 演示：一条命令看完 podsecurityproof 能回答的二十三个问题。node examples/demo.mjs
//   1. minimal.json                                —— 默认严格口径（restricted / 写 enforce 标签 / v1.34 /
//                                                      覆盖全部三个命名空间 / 无任何豁免）→ sound
//   2. sound-strict.json                           —— 显式写全的严格口径 → sound
//   3. ps101-baseline-level.json                   —— enforce.level=baseline：restricted 专属检查不再执行 → bypassable（PS101）
//   4. ps102-privileged-level.json                 —— enforce.level=privileged：两档检查都不执行 → bypassable（PS102）
//   5. ps103-audit-warn-mode.json                  —— enforce.mode=audit-warn：只写 audit/warn 标签、无 enforce 标签 → bypassable（PS103）
//   6. ps104-version-v1-33.json                    —— enforce.version=v1.33：跳过 v1.34 的 Host Probes 检查 → bypassable（PS104）
//   7. ps105-version-v1-22.json                    —— enforce.version=v1.22：同时跳过 Host Probes 与 Running as Non-root user → bypassable（PS104 + PS105）
//   8. ps106-scope-apps-only.json                  —— scope.namespaces=apps-only：payments 与 sandbox 都没有 enforce 标签 → bypassable（PS106 + PS107）
//   9. ps107-scope-tenants.json                    —— scope.namespaces=tenants：sandbox 没有 enforce 标签 → bypassable（PS107）
//  10. ps108-exempt-break-glass.json               —— exemptions.usernames 含 break-glass → bypassable（PS108）
//  11. ps109-exempt-ci-runner.json                 —— exemptions.usernames 含 system:serviceaccount:apps:ci-runner → bypassable（PS109）
//  12. ps110-exempt-runtime-class.json             —— exemptions.runtimeClasses 含 kata-containers → bypassable（PS110）
//  13. ps111-exempt-namespace-payments.json        —— exemptions.namespaces 含 payments → bypassable（PS111）
//  14. masked-mode-by-privileged.json              —— level=privileged + mode=audit-warn：PS103 被遮蔽（masked）→ bypassable（PS103）
//  15. masked-sandbox-by-mode.json                 —— mode=audit-warn + scope=tenants：PS103 controlled、PS107 被遮蔽（masked）→ bypassable（PS103 + PS107）
//  16. dormant-version-v1-22-baseline.json         —— level=baseline + version=v1.22：PS105 休眠（级别不是 restricted）→ bypassable（PS101 + PS104）
//  17. dormant-sandbox-by-exempt.json              —— scope=apps-only + exemptions.namespaces=[payments]：PS107 controlled、PS111 被遮蔽 → bypassable（PS107 + PS111）
//  18. dormant-runasuser-by-privileged.json        —— level=privileged + version=v1.22：PS104 / PS105 休眠（检查整体不执行）→ bypassable（PS102）
//  19. multi-bypass.json                           —— 四处偏离叠加（level=baseline + version=v1.33 + scope=tenants + usernames=[break-glass]）→ bypassable（PS101 + PS104 + PS107 + PS108）
//  20. multi-bypass-all.json                       —— 七个 dial 全部偏离（PS103 controlled，PS107/108/109/110/111 被遮蔽，PS101/102/104/105/106 休眠吸收）→ bypassable（六条）
//  21. ps112-opaque-single.json                    —— enforce.mode=opaque：无法证明 → unproven（PS112）
//  22. ps112-opaque-multi.json                     —— enforce.version 与 exemptions.runtimeClasses 两个 opaque → unproven（PS112）
//  23. unsafe-plus-opaque.json                     —— bypassable 与 opaque 并存：已证实的违规优先 → bypassable（PS106 + PS107 + PS112）
//
// 每个场景都断言「结论 + 退出码 + 规则码数组」，对不上就以退出码 1 结束 —— 演示本身也是一次端到端校验。

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { auditPolicy, validatePolicy, render, exitCodeForVerdict, EXIT_CODES } from '../src/index.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const FIX = (name) => JSON.parse(readFileSync(join(HERE, 'fixtures', name), 'utf8'));

const SOUND = EXIT_CODES.SOUND;
const BYP = EXIT_CODES.BYPASSABLE;
const UNP = EXIT_CODES.UNPROVEN;

const SCENARIOS = [
  { file: 'minimal.json', verdict: 'sound', exit: SOUND, codes: [], note: '默认严格口径（七项安全默认值）' },
  { file: 'sound-strict.json', verdict: 'sound', exit: SOUND, codes: [], note: '显式写全的严格口径' },
  { file: 'ps101-baseline-level.json', verdict: 'bypassable', exit: BYP, codes: ['PS101'], note: 'enforce.level=baseline：restricted 专属检查不再执行' },
  { file: 'ps102-privileged-level.json', verdict: 'bypassable', exit: BYP, codes: ['PS102'], note: 'enforce.level=privileged：baseline 与 restricted 都不执行' },
  { file: 'ps103-audit-warn-mode.json', verdict: 'bypassable', exit: BYP, codes: ['PS103'], note: 'enforce.mode=audit-warn：只写 audit/warn 标签、无 enforce 标签' },
  { file: 'ps104-version-v1-33.json', verdict: 'bypassable', exit: BYP, codes: ['PS104'], note: 'enforce.version=v1.33：跳过 v1.34 的 Host Probes 检查' },
  { file: 'ps105-version-v1-22.json', verdict: 'bypassable', exit: BYP, codes: ['PS104', 'PS105'], note: 'enforce.version=v1.22：跳过 Host Probes 与 Running as Non-root user' },
  { file: 'ps106-scope-apps-only.json', verdict: 'bypassable', exit: BYP, codes: ['PS106', 'PS107'], note: 'scope.namespaces=apps-only：payments 与 sandbox 都没有 enforce 标签' },
  { file: 'ps107-scope-tenants.json', verdict: 'bypassable', exit: BYP, codes: ['PS107'], note: 'scope.namespaces=tenants：sandbox 没有 enforce 标签' },
  { file: 'ps108-exempt-break-glass.json', verdict: 'bypassable', exit: BYP, codes: ['PS108'], note: 'exemptions.usernames 含 break-glass' },
  { file: 'ps109-exempt-ci-runner.json', verdict: 'bypassable', exit: BYP, codes: ['PS109'], note: 'exemptions.usernames 含 ci-runner ServiceAccount' },
  { file: 'ps110-exempt-runtime-class.json', verdict: 'bypassable', exit: BYP, codes: ['PS110'], note: 'exemptions.runtimeClasses 含 kata-containers' },
  { file: 'ps111-exempt-namespace-payments.json', verdict: 'bypassable', exit: BYP, codes: ['PS111'], note: 'exemptions.namespaces 含 payments' },
  { file: 'masked-mode-by-privileged.json', verdict: 'bypassable', exit: BYP, codes: ['PS103'], note: 'PS103 被遮蔽（masked）' },
  { file: 'masked-sandbox-by-mode.json', verdict: 'bypassable', exit: BYP, codes: ['PS103', 'PS107'], note: 'PS103 controlled、PS107 被遮蔽（masked）' },
  { file: 'dormant-version-v1-22-baseline.json', verdict: 'bypassable', exit: BYP, codes: ['PS101', 'PS104'], note: 'PS105 休眠（级别不是 restricted）' },
  { file: 'dormant-sandbox-by-exempt.json', verdict: 'bypassable', exit: BYP, codes: ['PS107', 'PS111'], note: 'PS107 controlled、PS111 被遮蔽（masked）' },
  { file: 'dormant-runasuser-by-privileged.json', verdict: 'bypassable', exit: BYP, codes: ['PS102'], note: 'PS104 / PS105 休眠（检查整体不执行）' },
  { file: 'multi-bypass.json', verdict: 'bypassable', exit: BYP, codes: ['PS101', 'PS104', 'PS107', 'PS108'], note: '四处偏离叠加' },
  { file: 'multi-bypass-all.json', verdict: 'bypassable', exit: BYP, codes: ['PS103', 'PS107', 'PS108', 'PS109', 'PS110', 'PS111'], note: '七个 dial 全部偏离（PS103 controlled，五条被遮蔽，其余休眠吸收）' },
  { file: 'ps112-opaque-single.json', verdict: 'unproven', exit: UNP, codes: ['PS112'], note: 'enforce.mode=opaque：弃权' },
  { file: 'ps112-opaque-multi.json', verdict: 'unproven', exit: UNP, codes: ['PS112'], note: 'enforce.version / exemptions.runtimeClasses 两个 opaque：多处弃权' },
  { file: 'unsafe-plus-opaque.json', verdict: 'bypassable', exit: BYP, codes: ['PS106', 'PS107', 'PS112'], note: 'bypassable 与 opaque 并存：已证实的违规优先' },
];

// 详细报告只打印 4 个代表场景（sound / 单缺陷 / masked 遮蔽归因 / opaque），其余在总结里一行带过。
const DETAILED = new Set([
  'sound-strict.json',
  'ps108-exempt-break-glass.json',
  'masked-sandbox-by-mode.json',
  'ps112-opaque-multi.json',
]);

const detail = [];
const rows = [];
let failures = 0;

for (const sc of SCENARIOS) {
  const result = auditPolicy(validatePolicy(FIX(sc.file)));
  const code = exitCodeForVerdict(result.verdict);
  const codes = result.findings.map((f) => f.code);
  const ok = result.verdict === sc.verdict && code === sc.exit && JSON.stringify(codes) === JSON.stringify(sc.codes);
  if (!ok) failures += 1;
  rows.push({
    file: sc.file, verdict: result.verdict, exit: code, codes,
    expectVerdict: sc.verdict, expectExit: sc.exit, expectCodes: sc.codes, ok, note: sc.note,
  });
  if (DETAILED.has(sc.file)) detail.push(render(result, 'text'));
}

const lines = [];
lines.push('podsecurityproof 演示：二十三份 Kubernetes Pod Security Admission 策略，三种结论（全部离线，零网络）');
lines.push('');
lines.push(detail.join('\n\n'));
lines.push('');
lines.push('── 场景小结 ──────────────────────────────────────────');
for (const r of rows) {
  const mark = r.ok ? '✔' : '✘';
  const expect = r.ok ? '' : `（期望 ${r.expectVerdict} / 退出码 ${r.expectExit} / 规则码 ${r.expectCodes.join('+') || '无'}）`;
  lines.push(`  ${mark} ${r.file.padEnd(42)} ${r.verdict.padEnd(10)} 退出码 ${r.exit}  ${r.note}${expect}`);
}
lines.push(failures === 0 ? `${SCENARIOS.length} 个场景全过` : `${failures} 个场景不符（共 ${SCENARIOS.length} 个）`);
lines.push(`退出码 ${failures === 0 ? 0 : 1}`);

process.stdout.write(`${lines.join('\n')}\n`);
process.exitCode = failures === 0 ? 0 : 1;
