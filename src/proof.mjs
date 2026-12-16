// L2：结构证明 —— 只读策略 dial，不构造工作负载、不 import 渲染器（render）、求值器（engine）与见证搜索（witness）。
//
// 它只从 dial 之间的结构性关系推导：这份「enforce 级别 restricted / enforce 标签照写 / enforce-version 跟到 v1.34 /
// 三个命名空间都被覆盖 / 不豁免 break-glass·ci-runner·kata-containers·payments」策略有没有结构性缺口。
// 输出 { status: 'sound' | 'unsound' | 'unproven', obligations[], opaqueDials[] }。
// 义务状态有四种：
//   sound     该缺口在结构上被封死（或休眠）；
//   unsound   结构性缺口：必有可复现的「具体工作负载创建请求 + 准入观测」见证（见证层应能构造出来）；
//   warning   提示级偏离：不改变结论（当前未使用，保留档位）；
//   unproven  相关 dial 被声明为 opaque，该义务无法证明。
//
// ── 每条义务都做成「精确判据」──────────────────────────────────
//   P-NOT-BASELINE             enforce.level=baseline ⇒ 必有反例：apps/web（allowPrivilegeEscalation: true）被准入放行。
//   P-NOT-PRIVILEGED           enforce.level=privileged ⇒ 必有反例：apps/agent（privileged + hostNetwork）被准入放行。
//   P-ENFORCE-LABEL-WRITTEN    enforce.mode=audit-warn ⇒ 必有反例：apps/collector（hostPath 卷）被准入放行。
//   P-VERSION-HOST-PROBES      enforce.version 低于 v1.34 且级别为 baseline/restricted ⇒ 必有反例：apps/probe-runner 被准入放行。
//                              休眠：enforce.mode=audit-warn（不写 enforce 标签）或 enforce.level=privileged（检查整体不执行）。
//   P-VERSION-RUNASUSER-ZERO   enforce.version=v1.22 且 enforce.level=restricted ⇒ 必有反例：apps/root-agent（runAsUser: 0）被准入放行。
//                              休眠：enforce.mode=audit-warn 或 enforce.level≠restricted。
//   P-PAYMENTS-LABELED         scope.namespaces=apps-only ⇒ 必有反例：payments/legacy-batch 被准入放行；
//                              scope.namespaces=tenants 且 enforce.mode=audit-warn ⇒ 同样（被 enforce.mode 偏离遮蔽）。
//                              休眠：payments 在 exemptions.namespaces 里（见 PS111）；scope=all 或 tenants 且 enforce 标签照写。
//   P-SANDBOX-LABELED          scope.namespaces∈{tenants, apps-only} ⇒ 必有反例：sandbox/playground 被准入放行。
//   P-EXEMPT-NO-BREAK-GLASS    exemptions.usernames 含 break-glass ⇒ 必有反例：break-glass 提交的 apps/break-glass-shell 被放行。
//   P-EXEMPT-NO-CI-RUNNER      exemptions.usernames 含 system:serviceaccount:apps:ci-runner ⇒ 必有反例：apps/ci-build 被放行。
//   P-EXEMPT-NO-RUNTIME-CLASS  exemptions.runtimeClasses 含 kata-containers ⇒ 必有反例：apps/kata-runtime-test 被放行。
//   P-EXEMPT-NO-PAYMENTS-NS    exemptions.namespaces 含 payments ⇒ 必有反例：payments/hostpath-exporter 被放行。
// 休眠的缺口判 sound，而不是 unsound —— 否则见证层造不出反例，会被误报成两层矛盾（PS113）。
import { opaqueDials, getDial, DEFAULTS } from './policy.mjs';
import { combineProofStatuses } from './verdict.mjs';

const eff = (policy, name) => {
  const v = getDial(policy, name);
  return v === undefined || v === 'opaque' ? DEFAULTS[name] : v;
};

export function provePolicy(policy) {
  const opaque = opaqueDials(policy);
  const obligations = [];
  const add = (id, claim, status, detail) => obligations.push({ id, claim, status, detail });

  for (const name of opaque) {
    add(`OPAQUE-${name}`, `${name} 的行为已声明`, 'unproven', `${name} 标为 opaque：该处行为未声明，无法证明`);
  }

  const blocked = (id, claim, names) => {
    const list = names.filter((n) => getDial(policy, n) === 'opaque');
    if (list.length === 0) return false;
    add(id, claim, 'unproven', `${list.join('、')} 标为 opaque：该义务无法证明`);
    return true;
  };

  const level = eff(policy, 'enforce.level');
  const mode = eff(policy, 'enforce.mode');
  const version = eff(policy, 'enforce.version');
  const scope = eff(policy, 'scope.namespaces');
  const usernames = eff(policy, 'exemptions.usernames');
  const runtimeClasses = eff(policy, 'exemptions.runtimeClasses');
  const exemptNamespaces = eff(policy, 'exemptions.namespaces');

  // ── P-NOT-BASELINE → PS101：enforce 级别不停在 baseline ──────
  {
    const id = 'P-NOT-BASELINE';
    const claim = 'enforce.level 不停在 baseline：enforce 标签生效时 restricted 专属检查（allowPrivilegeEscalation / runAsNonRoot / seccompProfile / capabilities drop ALL / 受限卷类型）仍然执行';
    if (!blocked(id, claim, ['enforce.level', 'enforce.mode'])) {
      if (mode !== 'enforce') {
        add(id, claim, 'sound', `enforce.mode=${mode}：命名空间不写 enforce 标签，级别不生效（见 PS103 的义务），本义务休眠`);
      } else if (level === 'baseline') {
        add(id, claim, 'unsound', 'enforce.level=baseline：restricted 专属检查不再执行，apps/web（allowPrivilegeEscalation: true）会被准入放行');
      } else if (level === 'privileged') {
        add(id, claim, 'sound', 'enforce.level=privileged：restricted 检查已全部不执行，缺口由 PS102 的义务覆盖，本义务休眠');
      } else {
        add(id, claim, 'sound', 'enforce.level=restricted：restricted 专属检查全部执行，apps/web 的 allowPrivilegeEscalation: true 会被拒');
      }
    }
  }

  // ── P-NOT-PRIVILEGED → PS102：enforce 级别不是 privileged ────
  {
    const id = 'P-NOT-PRIVILEGED';
    const claim = 'enforce.level 不是 privileged：enforce 标签生效时至少执行 baseline 一档检查';
    if (!blocked(id, claim, ['enforce.level', 'enforce.mode'])) {
      if (mode !== 'enforce') {
        add(id, claim, 'sound', `enforce.mode=${mode}：命名空间不写 enforce 标签，级别不生效（见 PS103 的义务），本义务休眠`);
      } else if (level === 'privileged') {
        add(id, claim, 'unsound', 'enforce.level=privileged：baseline 与 restricted 检查全部不执行，apps/agent（privileged: true + hostNetwork: true）会被准入放行');
      } else {
        add(id, claim, 'sound', `enforce.level=${level}：至少执行 baseline 一档检查，privileged / hostNetwork 的工作负载会被拒`);
      }
    }
  }

  // ── P-ENFORCE-LABEL-WRITTEN → PS103：写 enforce 标签 ──────────
  {
    const id = 'P-ENFORCE-LABEL-WRITTEN';
    const claim = 'enforce.mode=enforce：在 scope 覆盖的命名空间写入 pod-security.kubernetes.io/enforce 标签，准入不回落到默认值 privileged';
    if (!blocked(id, claim, ['enforce.mode'])) {
      if (mode === 'enforce') {
        add(id, claim, 'sound', 'enforce.mode=enforce：scope 覆盖的命名空间都写 enforce 与 enforce-version 标签；未覆盖的命名空间没有标签、回落默认值，由 PS106 / PS107 的义务覆盖');
      } else {
        add(id, claim, 'unsound', 'enforce.mode=audit-warn：所有命名空间只写 audit / warn 标签、没有 enforce 标签，准入回落到 AdmissionConfiguration 默认值 privileged，apps/collector（hostPath 卷）会被准入放行');
      }
    }
  }

  // ── P-VERSION-HOST-PROBES → PS104：enforce-version 跟到 v1.34 ─
  {
    const id = 'P-VERSION-HOST-PROBES';
    const claim = 'enforce.version ≥ v1.34：Host Probes / Lifecycle Hooks 检查（v1.34 加入）在 enforce 标签生效且级别不是 privileged 时仍然执行';
    if (!blocked(id, claim, ['enforce.version', 'enforce.level', 'enforce.mode'])) {
      if (mode !== 'enforce') {
        add(id, claim, 'sound', `enforce.mode=${mode}：不写 enforce 标签，版本门槛不生效（见 PS103 的义务），本义务休眠`);
      } else if (level === 'privileged') {
        add(id, claim, 'sound', 'enforce.level=privileged：baseline 检查整体不执行，缺口由 PS102 的义务覆盖，本义务休眠');
      } else if (version === 'v1.34') {
        add(id, claim, 'sound', 'enforce.version=v1.34：Host Probes / Lifecycle Hooks 检查执行，apps/probe-runner 的 livenessProbe.httpGet.host 会被拒');
      } else {
        add(id, claim, 'unsound', `enforce.version=${version} 低于 v1.34：Host Probes / Lifecycle Hooks 检查不执行，apps/probe-runner（livenessProbe.httpGet.host 指向 node-1.internal）会被准入放行`);
      }
    }
  }

  // ── P-VERSION-RUNASUSER-ZERO → PS105：enforce-version ≥ v1.23 ─
  {
    const id = 'P-VERSION-RUNASUSER-ZERO';
    const claim = 'enforce.version ≥ v1.23：Running as Non-root user 检查（v1.23 加入，runAsUser != 0）在 restricted 级别且 enforce 标签生效时仍然执行';
    if (!blocked(id, claim, ['enforce.version', 'enforce.level', 'enforce.mode'])) {
      if (mode !== 'enforce') {
        add(id, claim, 'sound', `enforce.mode=${mode}：不写 enforce 标签，版本门槛不生效（见 PS103 的义务），本义务休眠`);
      } else if (level !== 'restricted') {
        add(id, claim, 'sound', `enforce.level=${level}：restricted 专属检查本就不执行（由 PS101 / PS102 的义务覆盖），本义务休眠`);
      } else if (version !== 'v1.22') {
        add(id, claim, 'sound', `enforce.version=${version} ≥ v1.23：Running as Non-root user 检查执行，apps/root-agent 的 runAsUser: 0 会被拒`);
      } else {
        add(id, claim, 'unsound', 'enforce.version=v1.22 低于 v1.23：Running as Non-root user 检查不执行，apps/root-agent（runAsUser: 0）会被准入放行');
      }
    }
  }

  // ── P-PAYMENTS-LABELED → PS106：payments 被 enforce 标签覆盖 ──
  {
    const id = 'P-PAYMENTS-LABELED';
    const claim = 'payments 命名空间被 enforce 标签覆盖：scope.namespaces 包含 payments，且 payments 未被 exemptions.namespaces 整段豁免';
    if (!blocked(id, claim, ['scope.namespaces', 'enforce.mode', 'exemptions.namespaces'])) {
      if (exemptNamespaces.includes('payments')) {
        add(id, claim, 'sound', 'payments 在 exemptions.namespaces 里：整个命名空间被豁免（见 PS111 的义务），单独讨论 scope 是否覆盖 payments 没有意义，本义务休眠');
      } else if (scope === 'apps-only') {
        add(id, claim, 'unsound', 'scope.namespaces=apps-only：payments 没有 enforce 标签，准入回落到默认值 privileged，payments/legacy-batch（privileged: true + hostNetwork: true）会被准入放行');
      } else if (mode !== 'enforce') {
        add(id, claim, 'sound', `scope.namespaces=${scope} 覆盖 payments，但 enforce.mode=${mode} 不写 enforce 标签（见 PS103 的义务），本义务休眠`);
      } else {
        add(id, claim, 'sound', `scope.namespaces=${scope}：payments 被 enforce 标签覆盖，payments/legacy-batch 会被拒`);
      }
    }
  }

  // ── P-SANDBOX-LABELED → PS107：sandbox 被 enforce 标签覆盖 ────
  {
    const id = 'P-SANDBOX-LABELED';
    const claim = 'sandbox 命名空间被 enforce 标签覆盖：scope.namespaces 为 all';
    if (!blocked(id, claim, ['scope.namespaces', 'enforce.mode'])) {
      if (scope !== 'all') {
        add(id, claim, 'unsound', `scope.namespaces=${scope}：sandbox 没有 enforce 标签，准入回落到默认值 privileged，sandbox/playground（privileged: true + hostIPC: true）会被准入放行`);
      } else if (mode !== 'enforce') {
        add(id, claim, 'sound', `scope.namespaces=all 覆盖 sandbox，但 enforce.mode=${mode} 不写 enforce 标签（见 PS103 的义务），本义务休眠`);
      } else {
        add(id, claim, 'sound', 'scope.namespaces=all：sandbox 被 enforce 标签覆盖，sandbox/playground 会被拒');
      }
    }
  }

  // ── P-EXEMPT-NO-BREAK-GLASS → PS108：不豁免 break-glass ──────
  {
    const id = 'P-EXEMPT-NO-BREAK-GLASS';
    const claim = 'exemptions.usernames 不含 break-glass：应急破窗账号提交的工作负载仍要过 Pod Security 检查';
    if (!blocked(id, claim, ['exemptions.usernames'])) {
      if (usernames.includes('break-glass')) {
        add(id, claim, 'unsound', 'exemptions.usernames 含 break-glass：break-glass 提交的 apps/break-glass-shell（privileged: true + hostPID: true）完全跳过检查被准入放行');
      } else {
        add(id, claim, 'sound', 'exemptions.usernames 不含 break-glass：break-glass 提交的工作负载照常检查');
      }
    }
  }

  // ── P-EXEMPT-NO-CI-RUNNER → PS109：不豁免 ci-runner ──────────
  {
    const id = 'P-EXEMPT-NO-CI-RUNNER';
    const claim = 'exemptions.usernames 不含 system:serviceaccount:apps:ci-runner：CI 构建 ServiceAccount 提交的工作负载仍要过 Pod Security 检查';
    if (!blocked(id, claim, ['exemptions.usernames'])) {
      if (usernames.includes('system:serviceaccount:apps:ci-runner')) {
        add(id, claim, 'unsound', 'exemptions.usernames 含 system:serviceaccount:apps:ci-runner：该 ServiceAccount 提交的 apps/ci-build（privileged: true）完全跳过检查被准入放行');
      } else {
        add(id, claim, 'sound', 'exemptions.usernames 不含 system:serviceaccount:apps:ci-runner：CI 构建 ServiceAccount 提交的工作负载照常检查');
      }
    }
  }

  // ── P-EXEMPT-NO-RUNTIME-CLASS → PS110：不豁免 kata-containers ─
  {
    const id = 'P-EXEMPT-NO-RUNTIME-CLASS';
    const claim = 'exemptions.runtimeClasses 不含 kata-containers：使用该 RuntimeClass 的工作负载仍要过 Pod Security 检查';
    if (!blocked(id, claim, ['exemptions.runtimeClasses'])) {
      if (runtimeClasses.includes('kata-containers')) {
        add(id, claim, 'unsound', 'exemptions.runtimeClasses 含 kata-containers：runtimeClassName=kata-containers 的 apps/kata-runtime-test（privileged: true）完全跳过检查被准入放行');
      } else {
        add(id, claim, 'sound', 'exemptions.runtimeClasses 不含 kata-containers：使用该 RuntimeClass 的工作负载照常检查');
      }
    }
  }

  // ── P-EXEMPT-NO-PAYMENTS-NS → PS111：不豁免 payments 命名空间 ─
  {
    const id = 'P-EXEMPT-NO-PAYMENTS-NS';
    const claim = 'exemptions.namespaces 不含 payments：payments 命名空间里的工作负载仍要过 Pod Security 检查';
    if (!blocked(id, claim, ['exemptions.namespaces'])) {
      if (exemptNamespaces.includes('payments')) {
        add(id, claim, 'unsound', 'exemptions.namespaces 含 payments：payments 命名空间里的 payments/hostpath-exporter（hostPath 卷）完全跳过检查被准入放行');
      } else {
        add(id, claim, 'sound', 'exemptions.namespaces 不含 payments：payments 命名空间里的工作负载照常检查');
      }
    }
  }

  return {
    status: combineProofStatuses(obligations.map((o) => o.status)),
    obligations,
    opaqueDials: opaque,
  };
}
