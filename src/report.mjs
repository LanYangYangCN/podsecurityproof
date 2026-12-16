// L4：报告渲染 —— 把审计结果变成屏幕文本 / JSON / Markdown。
// 与生产者（audit.mjs）之间靠**字段名契约**连接，测试里有渲染级断言（铁律 25/84）。
//
// 三态折叠（铁律 107/108）：
//   · 结论行永远第一屏可见；
//   · findings 按严重度分组，unproven 单独成组并说明「不冒充 sound」；
//   · 每条见证都打印具体工作负载创建请求、准入观测（放行 / 拦截、生效级别与版本、执行几项检查、豁免命中）与受控或遮蔽归因。
import { LAYER_LABELS } from './rules.mjs';
import { VERDICTS, EXIT_CODES, exitCodeForVerdict } from './verdict.mjs';

const VERDICT_MARK = { sound: '✔', bypassable: '✘', unproven: '？' };

function severityTag(sev) {
  return { critical: '严重', error: '错误', warning: '提示', unproven: '未决' }[sev] ?? sev;
}

export function layerShort(layer) {
  const label = LAYER_LABELS[layer];
  return label ? label.split(' —— ')[0] : `${layer}`;
}

// 一次工作负载创建请求一行描述。
export function requestLabel(w) {
  const a = w.attempt;
  const head = `${a.submitter} 提交 ${a.namespace}/${a.name}`;
  const extra = [];
  if (a.runtimeClassName) extra.push(`runtimeClassName ${a.runtimeClassName}`);
  extra.push(`容器 ${a.pod.containers.map((c) => c.name).join('、')}`);
  return `${head}（${extra.join('，')}）`;
}

// 准入观测：放行还是拦截、生效级别 / 版本 / 来源、执行几项检查、违反几项（或豁免命中）。
export function observationLabel(w) {
  return `${w.allowed ? '放行' : '拦截'}｜${w.deciding}`;
}

// 归因一行描述：受控（只把 own 改回默认值，该请求不再被放行）或遮蔽（改回 own 仍被放行，隔离其它偏离 dial 后独立复现）。
export function necessityLabel(w) {
  if (w.necessity === 'masked') {
    return `只把 ${w.rootDial} 改回默认值后该请求仍被放行（被其它偏离 dial 遮蔽）；隔离其它偏离 dial（只保留 ${w.rootDial} 偏离）后仍能独立复现，再改回 ${w.rootDial} 后不再被放行（遮蔽）`;
  }
  return `只把 ${w.rootDial} 改回默认值，该请求不再被放行（受控）`;
}

function renderFinding(f, verbose) {
  const out = [];
  out.push(`  [${severityTag(f.severity)}] ${f.code} ${f.title}（${layerShort(f.layer)}）`);
  out.push(`      ${f.message}`);
  const w = f.witness;
  if (w) {
    out.push(`      请求：${requestLabel(w)}`);
    out.push(`      观测：${observationLabel(w)}`);
    out.push(`      归因：${necessityLabel(w)}`);
    if (verbose) {
      out.push(`      见证类型：${w.kind}`);
      out.push(`      根因 dial：${w.rootDial}`);
      out.push(`      执行检查数：${w.checksEvaluated.length}`);
      out.push(`      声明命名空间数：${w.renderedNamespaces}`);
      out.push(`      声明标签数：${w.renderedLabels}`);
      out.push(`      声明豁免项数：${w.renderedExemptions}`);
    }
  }
  return out;
}

export function renderText(result, options = {}) {
  const { verbose = false } = options;
  const L = [];
  const vm = VERDICT_MARK[result.verdict] ?? '?';
  const exit = exitCodeForVerdict(result.verdict);

  L.push(`策略：${result.policy}`);
  L.push(`结论：${vm} ${result.verdict}（结构证明 ${result.proof.status}｜见证 ${result.witnesses.length} 条｜发现 ${result.findings.length} 条）`);
  L.push('');

  if (result.findings.length === 0) {
    L.push('未发现任何会改变结论的发现。');
    L.push('结构证明的每条义务都成立，见证搜索也未构造出「被准入放行、却越过 enforce 级别 / enforce 标签 / enforce-version / 命名空间覆盖 / 豁免边界」的工作负载创建请求。');
  } else {
    const deciding = result.findings.filter((f) => f.severity === 'critical' || f.severity === 'error');
    const hints = result.findings.filter((f) => f.severity === 'warning');
    const unproven = result.findings.filter((f) => f.severity === 'unproven');
    if (deciding.length > 0) {
      L.push(`── 会改变结论的发现（${deciding.length}）${'─'.repeat(30)}`);
      for (const f of deciding) L.push(...renderFinding(f, verbose));
      L.push('');
    }
    if (hints.length > 0) {
      L.push(`── 提示（${hints.length}）· 不改变结论，仅供排查 ${'─'.repeat(16)}`);
      for (const f of hints) L.push(...renderFinding(f, verbose));
      L.push('');
    }
    if (unproven.length > 0) {
      L.push(`── 模型外行为与弃权（${unproven.length}）${'─'.repeat(28)}`);
      for (const f of unproven) L.push(...renderFinding(f, verbose));
      L.push('');
    }
  }

  if (result.opaqueDials.length > 0) {
    L.push(`  声明为 opaque 的 dial：${result.opaqueDials.join('、')}`);
    L.push('  这些地方的行为无法从策略文本判读；结论为 unproven —— 本工具不把「不知道」当成「没问题」。');
    L.push('');
  }

  if (verbose) {
    L.push(`── 结构证明义务（${result.proof.obligations.length}）${'─'.repeat(24)}`);
    for (const o of result.proof.obligations) {
      const m = o.status === 'sound' ? '✔' : o.status === 'unsound' ? '✘' : '？';
      L.push(`  ${m} ${o.id} [${o.status}] ${o.detail}`);
    }
    L.push('');
  }

  L.push(`退出码：${exit}`);
  return L.join('\n');
}

export function renderJson(result) {
  return JSON.stringify({
    schema: 'podsecurityproof.report.v1',
    policy: result.policy,
    verdict: result.verdict,
    exitCode: exitCodeForVerdict(result.verdict),
    proof: result.proof,
    witnessCount: result.witnesses.length,
    opaqueDials: result.opaqueDials,
    findings: result.findings.map((f) => ({
      code: f.code,
      layer: f.layer,
      severity: f.severity,
      title: f.title,
      subject: f.subject,
      message: f.message,
      ...(f.witness ? { witness: f.witness } : {}),
    })),
  }, null, 2);
}

export function renderMarkdown(result) {
  const L = [];
  L.push(`# Kubernetes Pod Security Admission 策略审计 — ${result.policy}`);
  L.push('');
  L.push(`**结论：${result.verdict}**（结构证明 ${result.proof.status}，见证 ${result.witnesses.length} 条，发现 ${result.findings.length} 条）`);
  L.push('');
  L.push('## 结构证明义务');
  L.push('');
  L.push('| 义务 | 主张 | 状态 | 说明 |');
  L.push('|---|---|---|---|');
  for (const o of result.proof.obligations) {
    L.push(`| \`${o.id}\` | ${o.claim} | ${o.status} | ${o.detail} |`);
  }
  L.push('');
  L.push('## 发现');
  L.push('');
  if (result.findings.length === 0) {
    L.push('无。');
  } else {
    L.push('| 规则 | 严重度 | 层级 | 标题 | 说明 |');
    L.push('|---|---|---|---|---|');
    for (const f of result.findings) {
      L.push(`| \`${f.code}\` | ${f.severity} | ${f.layer} | ${f.title} | ${f.message} |`);
    }
  }
  L.push('');
  if (result.witnesses.length > 0) {
    L.push('## 可复现工作负载见证');
    L.push('');
    for (const w of result.witnesses) {
      L.push(`- \`${w.code}\` — 请求 ${requestLabel(w.witness)} ${w.witness.allowed ? '放行' : '拦截'}；${w.message}`);
      L.push(`  - 观测：${observationLabel(w.witness)}`);
      L.push(`  - 根因 dial：\`${w.witness.rootDial}\`（${w.witness.necessity}）`);
      L.push('');
    }
  }
  return L.join('\n');
}

export function render(result, format, options = {}) {
  if (format === 'json') return renderJson(result);
  if (format === 'markdown' || format === 'md') return renderMarkdown(result);
  return renderText(result, options);
}

export { VERDICT_MARK, severityTag, VERDICTS, EXIT_CODES };
