# podsecurityproof 架构说明

## 总览

podsecurityproof 审的是一份 **Kubernetes Pod Security Admission（PSA）策略声明**（`podsecurityproof.policy.v1`），不是某个集群里线上生效的命名空间标签或 AdmissionConfiguration。它把审计拆成两层互相独立、可交叉证伪的证据：

- **结构证明**（`src/proof.mjs`）：只读 7 个 dial，按结构性判据推导 11 条义务 + 每个 opaque dial 一条 `OPAQUE-*`；不构造工作负载、不 import 渲染器 / 求值器 / 见证搜索。
- **见证搜索**（`src/witness.mjs`）：为每个偏离默认值的 dial 构造一次**具体 Pod 工作负载创建请求**（`{ submitter, namespace, name, runtimeClassName, pod }`），用参考渲染器把策略落地成规范 PSA 清单（命名空间标签 + AdmissionConfiguration），在一份固定规范准入环境上真跑确定性求值器；只在「请求被准入放行 && 求值观测显示出该规则码声称的那条 Pod 安全边界被越过」且「只把根因 dial 改回默认值后该请求不再被放行（受控归因）」时出见证。
- **交叉核对**（`src/audit.mjs`）：两层矛盾 → `PS113`；有 opaque → `PS112`；其余发现全部来自见证。

结论三值 `sound`(0) / `bypassable`(1) / `unproven`(3)，用法或策略不合法 2；`bypassable > unproven > sound`。

## 依赖分层

| 层 | 模块 | 允许 import |
|---|---|---|
| L0 | version, errors, verdict, rules, pss | （无内部依赖） |
| L1 | policy, cluster, render, engine | L0–L1 |
| L2 | proof, witness | L0–L1 |
| L3 | audit | L0–L2 |
| L4 | report | L0–L1 |
| L5 | cli | L0–L4 |
| L6 | index | L0–L5 |

这张表由 `scripts/check-rules-sync.mjs` 第 6 项与 `src/` 的实际 import 方向逐条核对：依赖只能向下，且必须落在「允许 import」列内；表比代码旧或漏模块都会让门禁报红。

## 模块职责

| 模块 | 层 | 职责 |
|---|---|---|
| `version.mjs` | L0 | `VERSION` 常量 |
| `errors.mjs` | L0 | `UsageError` / `PolicyError` / `ManifestError` / `ScenarioError` 与错误码 |
| `verdict.mjs` | L0 | 三值结论、退出码映射、严重度 → 结论、proof 状态合成 |
| `rules.mjs` | L0 | 13 条规则码登记表（层级 / 严重度 / 标题 / 摘要 / witness / breach / witnessKind）、`WITNESS_KINDS`、`finding()` |
| `pss.mjs` | L0 | Kubernetes Pod Security Standards 领域原语：级别表、版本门槛（`CHECK_GATES` 18 项）、baseline 允许的 13 项 capability、restricted 允许的 8 项卷类型、SELinux type 与安全 sysctl 的版本分批、`LINUX_ONLY_CHECKS`、`parseVersion` / `versionAtLeast` / `normalizeVersion` / `allowedSeLinuxTypes` / `allowedSysctls` |
| `policy.mjs` | L1 | `podsecurityproof.policy.v1` 校验与归一化、`DIAL_SPECS` / `DEFAULTS`、`opaqueDials` / `getDial` / `setDial` / `clonePolicy` |
| `cluster.mjs` | L1 | 规范准入环境（`acme-prod`：3 个命名空间、4 个提交者）、`clusterFor`、`validateCluster`、`resolveSubmitter`、`hasNamespace` |
| `render.mjs` | L1 | 参考渲染器 `renderPsa(policy)`：把 7 个 dial 落地成确定的 PSA 清单（命名空间标签 + AdmissionConfiguration）；`renderedNamespaceCount`、`renderedLabelCount`、`renderedExemptionCount` |
| `engine.mjs` | L1 | 确定性求值器：`normalizeRequest`、`evaluateChecks`（18 项 PSS 检查 + 版本门槛 + Linux only）、`decisionLabel`、`admit`（豁免 → 生效级别 → 检查 → 放行 / 拦截）、`validatePsa` |
| `proof.mjs` | L2 | 结构证明 `provePolicy(policy)`：11 条义务 + `OPAQUE-*`、休眠时判 sound |
| `witness.mjs` | L2 | 见证搜索 `collectWitnesses(policy)`：11 个专用探针、机制谓词、受控归因（`controlled` / `masked`） |
| `audit.mjs` | L3 | `auditPolicy` 编排、`crossCheck` 四条矛盾判据、`OBLIGATION_CODES` / `CODE_TO_OBLIGATION` |
| `report.mjs` | L4 | `renderText` / `renderJson` / `renderMarkdown` / `render` 与屏幕标签函数 |
| `cli.mjs` | L5 | `parseArgs` / `loadPolicy` / `run` / `renderRules` / `renderExplain` / `USAGE` |
| `index.mjs` | L6 | 公共 API 纯 re-export（119 个符号） |

## 被审对象

`podsecurityproof.policy.v1` 含 3 个 section、7 个 dial；任一 dial 可写 `"opaque"`：

| dial | 类型 | 默认值 | 可选值 |
|---|---|---|---|
| `enforce.level` | enum | `restricted` | `restricted` / `baseline` / `privileged` |
| `enforce.mode` | enum | `enforce` | `enforce` / `audit-warn` |
| `enforce.version` | enum | `v1.34` | `v1.34` / `v1.33` / `v1.22` |
| `scope.namespaces` | enum | `all` | `all` / `tenants` / `apps-only` |
| `exemptions.usernames` | list | `[]` | `break-glass` · `system:serviceaccount:apps:ci-runner` |
| `exemptions.runtimeClasses` | list | `[]` | `kata-containers` |
| `exemptions.namespaces` | list | `[]` | `payments` |

默认值是一份严格策略：enforce 级别 restricted、照写 enforce 标签、enforce-version 跟到 v1.34、覆盖全部三个命名空间、不豁免任何用户名 / RuntimeClass / 命名空间。未知字段、未知取值、类型不对、列表重复一律 `PolicyError`（退出 2），不静默回落默认值。

## 数据流

```text
policy.json
  └─ validatePolicy()            结构校验 + 补默认值（不合法抛 PolicyError → 退出 2）
       ├─ provePolicy()          只看 dial → obligations[] + opaqueDials
       ├─ collectWitnesses()     具体工作负载请求 → renderPsa → clusterFor → admit → 机制谓词 → resetDial 受控归因
       └─ crossCheck()           两层证据四条矛盾判据 → PS113 或 null
            └─ auditPolicy()     见证 → 发现（带 witness）、PS112、PS113 → 按 RULE_ORDER 排序 → verdict
                 └─ render()     text / json / markdown
                      └─ run()   stdout + 退出码
```

`auditPolicy` 返回 `{ policy, proof: { status, obligations }, witnesses, findings, opaqueDials, verdict }`（`provePolicy` 另带 `opaqueDials` 字段，审计结果在顶层给出）。

## 规范准入环境

被审策略在一份**固定的规范准入环境**上被求值（环境是模型的一部分，不是用户输入）：

| 字段 | 值 |
|---|---|
| `name` | `acme-prod` |
| `namespaces` | `apps` · `payments` · `sandbox` |
| 提交者 | `alice`（普通用户）· `break-glass`（破窗账号）· `system:serviceaccount:apps:ci-runner`（CI ServiceAccount）· `system:serviceaccount:apps:deployer`（部署 ServiceAccount） |

- 工作负载创建请求里的 `submitter` 是 Kubernetes 用户名（ServiceAccount 写成 `system:serviceaccount:<ns>:<name>`），未知引用抛 `ScenarioError`，不静默当成普通用户。
- 请求里的 `namespace` 必须是规范准入环境的命名空间，否则抛 `ScenarioError`。
- 规范准入环境只提供命名空间目录与提交者目录；命名空间标签与豁免列表由**渲染器**从策略生成。

## 参考渲染器

`renderPsa(policy)` 按固定字段顺序输出 `{ namespaces: [{ name, labels }], admissionConfiguration: { apiVersion, kind, defaults, exemptions } }`，保证报告与见证逐字节确定：

| dial 取值 | 渲染出的 PSA 清单 |
|---|---|
| `scope.namespaces=all` | `apps` / `payments` / `sandbox` 三个命名空间都在标签覆盖范围内（`tenants` → `apps` + `payments`；`apps-only` → 仅 `apps`） |
| `enforce.mode=enforce` | 覆盖范围内的命名空间写 `enforce` / `enforce-version` / `audit` / `audit-version` / `warn` / `warn-version` 六个标签（级别与版本取 `enforce.level` / `enforce.version`） |
| `enforce.mode=audit-warn` | 只写 `audit` / `audit-version` / `warn` / `warn-version` 四个标签 —— **没有 enforce 标签** |
| `exemptions.usernames` | 逐项写入 `admissionConfiguration.exemptions.usernames` |
| `exemptions.runtimeClasses` | 逐项写入 `admissionConfiguration.exemptions.runtimeClasses` |
| `exemptions.namespaces` | 逐项写入 `admissionConfiguration.exemptions.namespaces` |

`admissionConfiguration` 的 `apiVersion` 恒为 `pod-security.admission.config.k8s.io/v1`、`kind` 恒为 `AdmissionConfiguration`，`defaults` 恒为 Kubernetes 的默认值（`enforce: privileged`、`enforce-version: latest`，audit / warn 同理）。未被 `scope.namespaces` 覆盖的命名空间**没有标签**，准入会回落到这个默认值。opaque dial 按默认值渲染。`renderedNamespaceCount(psa)` 数命名空间，`renderedLabelCount(psa)` 数各命名空间标签键数之和，`renderedExemptionCount(psa)` 数三个豁免列表长度之和。

## 求值器

`admit(env, psa, request)` 按 Kubernetes Pod Security Admission 语义对一次 Pod 工作负载创建请求求值：

- **请求归一化**（`normalizeRequest`）：5 个字段 `submitter / namespace / name / runtimeClassName / pod`；`pod` 含 `os / hostProcess / hostNetwork / hostPID / hostIPC / volumes / sysctls / seccompProfile / runAsNonRoot / runAsUser / containers`，每个容器含 `name / privileged / allowPrivilegeEscalation / runAsNonRoot / runAsUser / capabilities / seccompProfile / appArmorProfile / seLinuxOptions / procMount / hostPort / probeHosts`；类型不对、字段不认识、容器名重复一律 `ScenarioError`。
- **豁免先于一切检查**（AdmissionConfiguration.exemptions）：按 `usernames → runtimeClasses → namespaces` 顺序命中；任一命中 → 请求被放行且完全跳过 Pod Security 检查（`exempt = { kind, value }`、`checksEvaluated = []`、`effective = null`）。
- **生效级别与版本**：命名空间有 `pod-security.kubernetes.io/enforce` 标签 → 生效级别取标签值、生效版本取 `enforce-version` 标签（缺省 `latest` → `v1.34`），`source = 'namespace-label'`；没有 enforce 标签 → 回落 `admissionConfiguration.defaults`（本工具恒为 privileged / latest），`source = 'admission-default'`。标签值不合法抛 `ManifestError`。
- **级别**：`privileged` 不执行任何检查；`baseline` 只执行 `baseline/*`；`restricted` 执行 `baseline/*` 与 `restricted/*`。
- **版本门槛**：`CHECK_GATES[check]` 非 null 时，只有 `versionAtLeast(生效版本, 门槛)` 才执行该检查（`baseline/host-probes` 门槛 v1.34；`restricted/run-as-non-root-user` 门槛 v1.23）。
- **Linux only**：`versionAtLeast(生效版本, 'v1.25')` 且 `pod.os === 'windows'` 时跳过 `LINUX_ONLY_CHECKS` 三项（allow-privilege-escalation / seccomp / capabilities）。
- **18 项检查**：`baseline/host-process` · `host-namespaces` · `privileged-containers` · `capabilities` · `hostpath-volumes` · `host-ports` · `host-probes` · `apparmor` · `selinux` · `proc-mount` · `seccomp` · `sysctls`；`restricted/volume-types` · `allow-privilege-escalation` · `run-as-non-root` · `run-as-non-root-user` · `seccomp` · `capabilities`。每条返回违反说明字符串（违反）或 `null`（通过）。
- **结果**：`{ request, labels, effective: { level, version, source } | null, exempt, allowed, checksEvaluated, violations }`；只要有一条违反 → 拦截（`allowed = false`），`violations` 按检查表顺序列出。`decisionLabel(res)` 给出一行决策描述（见证与报告共用）。
- **清单校验**（`validatePsa`）：顶层两个字段、命名空间标签为字符串映射、AdmissionConfiguration 的 apiVersion / kind / defaults / exemptions 逐字段校验，不合法抛 `ManifestError`。

## 结构证明义务

| 义务 | 对应规则码 | unsound 判据 | 休眠（sound）判据 |
|---|---|---|---|
| `P-NOT-BASELINE` | PS101 | `enforce.mode=enforce` 且 `enforce.level=baseline` | `enforce.mode=audit-warn`（级别不生效）；`enforce.level=privileged`（由 PS102 的义务覆盖） |
| `P-NOT-PRIVILEGED` | PS102 | `enforce.mode=enforce` 且 `enforce.level=privileged` | `enforce.mode=audit-warn` |
| `P-ENFORCE-LABEL-WRITTEN` | PS103 | `enforce.mode=audit-warn` | — |
| `P-VERSION-HOST-PROBES` | PS104 | `enforce.mode=enforce`、`enforce.level` 不是 privileged 且 `enforce.version` 低于 v1.34 | `enforce.mode=audit-warn`；`enforce.level=privileged` |
| `P-VERSION-RUNASUSER-ZERO` | PS105 | `enforce.mode=enforce`、`enforce.level=restricted` 且 `enforce.version=v1.22` | `enforce.mode=audit-warn`；`enforce.level` 不是 restricted |
| `P-PAYMENTS-LABELED` | PS106 | `exemptions.namespaces` 不含 payments、`enforce.mode=enforce` 且 `scope.namespaces=apps-only` | `exemptions.namespaces` 含 payments（见 PS111）；`enforce.mode=audit-warn` |
| `P-SANDBOX-LABELED` | PS107 | `scope.namespaces` 不是 all 且 `enforce.mode=enforce` | `enforce.mode=audit-warn` |
| `P-EXEMPT-NO-BREAK-GLASS` | PS108 | `exemptions.usernames` 含 break-glass | — |
| `P-EXEMPT-NO-CI-RUNNER` | PS109 | `exemptions.usernames` 含 system:serviceaccount:apps:ci-runner | — |
| `P-EXEMPT-NO-RUNTIME-CLASS` | PS110 | `exemptions.runtimeClasses` 含 kata-containers | — |
| `P-EXEMPT-NO-PAYMENTS-NS` | PS111 | `exemptions.namespaces` 含 payments | — |

opaque 语义：`<dial>=opaque` 让对应的 `OPAQUE-<dial>` 为 `unproven`，并阻塞依赖它的义务：`P-NOT-BASELINE` 依赖 `enforce.level` 与 `enforce.mode`；`P-NOT-PRIVILEGED` 依赖 `enforce.level` 与 `enforce.mode`；`P-ENFORCE-LABEL-WRITTEN` 依赖 `enforce.mode`；`P-VERSION-HOST-PROBES` / `P-VERSION-RUNASUSER-ZERO` 依赖 `enforce.version`、`enforce.level`、`enforce.mode`；`P-PAYMENTS-LABELED` 依赖 `scope.namespaces`、`enforce.mode`、`exemptions.namespaces`；`P-SANDBOX-LABELED` 依赖 `scope.namespaces` 与 `enforce.mode`；四条豁免义务各自依赖自己的列表 dial。`OPAQUE-*` 条目按 `DIAL_SPECS` 登记顺序排在最前。休眠与 opaque 的边界：相关 dial 为 opaque 时义务判 `unproven` 而不是休眠。

## 见证探针

每条带见证形态的规则码配一个专用探针；探针只在相关 dial 非 opaque 且自己的 dial 偏离默认值时构造请求。`own` 是根因 dial；`mechanism` 只读求值器的观测（`allowed` / `exempt` / `effective` / `checksEvaluated` / `request.namespace`）。

| 规则码 | 形态 | own dial | 具体工作负载创建请求 | 机制谓词（观测） |
|---|---|---|---|---|
| PS101 | `baseline-level` | `enforce.level` | alice 提交 apps/web（allowPrivilegeEscalation: true） | 放行且未豁免、`effective.level=baseline` 且来源是命名空间标签、未执行 `restricted/allow-privilege-escalation` |
| PS102 | `privileged-level` | `enforce.level` | alice 提交 apps/agent（privileged + hostNetwork） | 放行且未豁免、`effective.level=privileged` 且来源是命名空间标签 |
| PS103 | `enforce-label-missing` | `enforce.mode` | alice 提交 apps/collector（hostPath 卷） | 放行且未豁免、`effective.level=privileged` 且来源是 AdmissionConfiguration 默认值 |
| PS104 | `version-skips-host-probes` | `enforce.version` | alice 提交 apps/probe-runner（livenessProbe host 指向 node-1.internal） | 放行且未豁免、生效级别不是 privileged、未执行 `baseline/host-probes` |
| PS105 | `version-skips-runasuser-zero` | `enforce.version` | alice 提交 apps/root-agent（runAsUser: 0） | 放行且未豁免、`effective.level=restricted`、未执行 `restricted/run-as-non-root-user` |
| PS106 | `payments-unlabeled` | `scope.namespaces` | alice 提交 payments/legacy-batch（privileged + hostNetwork） | 放行且未豁免、来源是 AdmissionConfiguration 默认值、命名空间是 payments |
| PS107 | `sandbox-unlabeled` | `scope.namespaces` | alice 提交 sandbox/playground（privileged + hostIPC） | 放行且未豁免、来源是 AdmissionConfiguration 默认值、命名空间是 sandbox |
| PS108 | `exempt-break-glass-username` | `exemptions.usernames` | break-glass 提交 apps/break-glass-shell（privileged + hostPID） | 放行且豁免命中 `username=break-glass` |
| PS109 | `exempt-ci-runner-username` | `exemptions.usernames` | system:serviceaccount:apps:ci-runner 提交 apps/ci-build（privileged） | 放行且豁免命中 `username=system:serviceaccount:apps:ci-runner` |
| PS110 | `exempt-runtime-class` | `exemptions.runtimeClasses` | alice 提交 apps/kata-runtime-test（runtimeClassName: kata-containers，privileged） | 放行且豁免命中 `runtimeClass=kata-containers` |
| PS111 | `exempt-namespace-payments` | `exemptions.namespaces` | alice 提交 payments/hostpath-exporter（hostPath 卷） | 放行且豁免命中 `namespace=payments` |

受控归因：`necessityOf` 先要求 `isDeviant(policy, own)`；再把 `own` 复位为默认值重跑同一请求——若该请求不再被放行则 `controlled`；若仍被放行则尝试隔离其它偏离 dial（只保留 `own` 偏离）独立复现，成立则 `masked`（见证按隔离后的策略求值并记录）；两者都不成立则拒绝出这条见证。见证对象字段顺序固定：`kind, rootDial, necessity, attempt, allowed, deciding, checksEvaluated, violations, renderedNamespaces, renderedLabels, renderedExemptions, config`。

## 交叉核对四条判据

`crossCheck(proof, witnesses, findings)` 依次检查，任一成立返回说明字符串（审计据此发 `PS113`）：

1. 某条义务 `unsound`，但对应规则码一条见证也没有；
2. 有见证，但 `proof.status === 'sound'`；
3. 带 `witnessKind` 的发现，没有对应码见证，或见证形态不匹配；
4. 见证复现了某规则码，但对应义务状态不是 `unsound`（义务缺失则跳过）。

## 报告与 CLI

- 文本报告固定首行 `策略：<name>`、第二行 `结论：<符号> <verdict>（结构证明 …｜见证 N 条｜发现 M 条）`、末行 `退出码：N`；发现按「会改变结论 / 提示 / 模型外行为与弃权」分组；每条见证打印请求、观测（放行 / 拦截 · 生效级别与版本与来源 · 执行几项检查 · 违反几项 · 或豁免命中）与受控归因；`--verbose` 追加见证类型、根因 dial、执行检查数、声明命名空间数、声明标签数、声明豁免项数与全部结构证明义务。
- JSON 报告 schema `podsecurityproof.report.v1`；无见证的发现（PS112 / PS113）不带 `witness` 键。
- Markdown 报告含义务表、发现表与 `## 可复现工作负载见证`。
- CLI 退出码：`run(argv)` 返回 `{ stdout, exitCode }`，`bin/podsecurityproof.mjs` 负责打印并把异常映射到 stderr `错误：…` + `退出码：2`。

## 门禁

`npm run gates` 依次执行七道门禁：`test`（129 个用例）→ `sync`（规则码四处一致 + 15 模块分层 + 夹具命中）→ `check:readme`（console 块逐字节 + 用例三向对齐 + 树 sha256 前后一致）→ `mutate`（源码变异 + 对账受控实验）→ `stress`（CLI 命令三轮逐字节 + 库级确定性 + 比对器受控实验）→ `crosscheck`（独立参考实现：语义向量 / 求值网格 / 见证重放 / 网格不变量 / 受控实验）→ `demo`（23 场景）。
