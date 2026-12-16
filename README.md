# podsecurityproof

审一份 **Kubernetes Pod Security Admission（PSA）策略声明**（`podsecurityproof.policy.v1`）—— enforce 级别降档、只写 audit / warn 标签不写 enforce 标签、enforce-version 固定在旧版本跳过新检查、命名空间没被覆盖回落到默认值 privileged、AdmissionConfiguration 的 usernames / runtimeClasses / namespaces 豁免：**有没有一个具体工作负载被准入放行、却越过了策略声称把守的 Pod 安全边界？**

两层互相独立的证据交叉核对：**结构证明**只读 dial，**见证搜索**构造具体 Pod 工作负载创建请求、真跑参考渲染器 + 规范准入环境 + 确定性求值器。结论三值 `sound`(0) / `bypassable`(1) / `unproven`(3)，用法或策略不合法退出 2；`bypassable > unproven > sound`，「不知道」永不折叠成 `sound`。

- 零运行时依赖、纯 ESM、离线、确定性（无时钟、无网络、无临时路径）
- Node.js ≥ 20.6，MIT
- 129 个用例（`node:test`，13 个测试文件）+ 七道门禁

## 它回答什么

| 问题 | 回答 |
|---|---|
| 命名空间只打 `enforce: baseline` 会怎样？ | PS101：`alice` 提交的 `apps/web`（`allowPrivilegeEscalation: true`）被准入放行 —— 具体请求真跑求值器复现 |
| 把 enforce 级别降到 `privileged` 会怎样？ | PS102：`apps/agent`（`privileged: true` + `hostNetwork: true`）被准入放行 |
| 只写 `audit` / `warn` 标签、忘了写 `enforce` 标签会怎样？ | PS103：准入回落到 AdmissionConfiguration 默认值 `privileged`，`apps/collector`（hostPath 卷）被放行 |
| `enforce-version` 固定在 `v1.33` 会怎样？ | PS104：v1.34 才加入的 Host Probes 检查不执行，`apps/probe-runner`（`livenessProbe.httpGet.host` 指向 `node-1.internal`）被放行 |
| `enforce-version` 固定在 `v1.22` 会怎样？ | PS105：v1.23 才加入的 Running as Non-root user 检查不执行，`apps/root-agent`（`runAsUser: 0`）被放行 |
| 只给 `apps` 命名空间打标签会怎样？ | PS106 / PS107：`payments/legacy-batch` 与 `sandbox/playground` 没有 enforce 标签，回落到 `privileged` 被放行 |
| 给 `apps` + `payments` 打标签、漏了 `sandbox` 呢？ | PS107：`sandbox/playground`（`privileged: true` + `hostIPC: true`）被放行 |
| 豁免列表里放了 `break-glass` 会怎样？ | PS108：`break-glass` 提交的 `apps/break-glass-shell`（`privileged: true` + `hostPID: true`）完全跳过检查被放行 |
| 豁免了 CI 的 ServiceAccount 会怎样？ | PS109：`system:serviceaccount:apps:ci-runner` 提交的 `apps/ci-build`（`privileged: true`）完全跳过检查被放行 |
| 豁免了 `kata-containers` RuntimeClass 会怎样？ | PS110：`runtimeClassName: kata-containers` 的 `apps/kata-runtime-test` 完全跳过检查被放行 |
| 把整个 `payments` 命名空间豁免掉会怎样？ | PS111：`payments/hostpath-exporter`（hostPath 卷）完全跳过检查被放行 |
| 某个 dial 写成 `"opaque"` 呢？ | PS112：该处行为不在模型内 → `unproven`(3)，不冒充 `sound` |
| 两层证据互相矛盾呢？ | PS113：弃权 → `unproven`(3) |

## 快速开始

不需要安装任何依赖：

```console
$ node bin/podsecurityproof.mjs audit examples/fixtures/sound-strict.json
策略：sound-strict
结论：✔ sound（结构证明 sound｜见证 0 条｜发现 0 条）

未发现任何会改变结论的发现。
结构证明的每条义务都成立，见证搜索也未构造出「被准入放行、却越过 enforce 级别 / enforce 标签 / enforce-version / 命名空间覆盖 / 豁免边界」的工作负载创建请求。
退出码：0
```

一条缺陷（`enforce.level=baseline`）：

```console
$ node bin/podsecurityproof.mjs audit examples/fixtures/ps101-baseline-level.json
策略：ps101-baseline-level
结论：✘ bypassable（结构证明 unsound｜见证 1 条｜发现 1 条）

── 会改变结论的发现（1）──────────────────────────────
  [严重] PS101 baseline-level（强制级别层）
      尝试 alice 提交 apps/web（allowPrivilegeEscalation: true）被准入放行：enforce.level=baseline 停在 baseline，restricted 专属检查（allowPrivilegeEscalation / runAsNonRoot / seccompProfile / capabilities drop ALL / 受限卷类型）不再执行
      请求：alice 提交 apps/web（容器 app）
      观测：放行｜生效级别 baseline（enforce-version v1.34，来源：命名空间 enforce 标签）→ 执行 12 项检查，违反 0 项
      归因：只把 enforce.level 改回默认值，该请求不再被放行（受控）

退出码：1
```

被别的偏离 dial 遮蔽时，归因会写明「遮蔽（masked）」：

```console
$ node bin/podsecurityproof.mjs audit examples/fixtures/masked-sandbox-by-mode.json
策略：masked-sandbox-by-mode
结论：✘ bypassable（结构证明 unsound｜见证 2 条｜发现 2 条）

── 会改变结论的发现（2）──────────────────────────────
  [严重] PS103 enforce-label-missing（强制模式层）
      尝试 alice 提交 apps/collector（hostPath 卷）被准入放行：enforce.mode=audit-warn 不写 enforce 标签，准入回落到 AdmissionConfiguration 默认值 privileged
      请求：alice 提交 apps/collector（容器 app）
      观测：放行｜生效级别 privileged（enforce-version v1.34，来源：AdmissionConfiguration 默认值（命名空间无 enforce 标签））→ 执行 0 项检查，违反 0 项
      归因：只把 enforce.mode 改回默认值，该请求不再被放行（受控）
  [错误] PS107 sandbox-unlabeled（命名空间覆盖层）
      尝试 alice 提交 sandbox/playground（privileged: true + hostIPC: true）被准入放行：scope.namespaces=tenants 没有覆盖 sandbox 命名空间，准入回落到默认值 privileged
      请求：alice 提交 sandbox/playground（容器 app）
      观测：放行｜生效级别 privileged（enforce-version v1.34，来源：AdmissionConfiguration 默认值（命名空间无 enforce 标签））→ 执行 0 项检查，违反 0 项
      归因：只把 scope.namespaces 改回默认值后该请求仍被放行（被其它偏离 dial 遮蔽）；隔离其它偏离 dial（只保留 scope.namespaces 偏离）后仍能独立复现，再改回 scope.namespaces 后不再被放行（遮蔽）

退出码：1
```

模型外行为（opaque dial）→ `unproven`，退出码 3：

```console
$ node bin/podsecurityproof.mjs audit examples/fixtures/ps112-opaque-multi.json
策略：ps112-opaque-multi
结论：？ unproven（结构证明 unproven｜见证 0 条｜发现 1 条）

── 模型外行为与弃权（1）────────────────────────────
  [未决] PS112 opaque-dial（元层）
      策略声明了模型外行为：enforce.version、exemptions.runtimeClasses

  声明为 opaque 的 dial：enforce.version、exemptions.runtimeClasses
  这些地方的行为无法从策略文本判读；结论为 unproven —— 本工具不把「不知道」当成「没问题」。

退出码：3
```

策略结构不合法 → 退出码 2（不静默回落默认值）：

```console
$ node bin/podsecurityproof.mjs audit examples/fixtures/invalid-enum-value.json
错误：enforce.level 必须是 restricted / baseline / privileged 或 "opaque"（收到 "strict"）
退出码：2
```

`--quiet` 只折叠发现列表，不折叠退出码行：

```console
$ node bin/podsecurityproof.mjs audit examples/fixtures/multi-bypass-all.json --quiet
结论：bypassable
退出码：1
```

其它命令（输出见 `node bin/podsecurityproof.mjs --help`）：

```sh
node bin/podsecurityproof.mjs audit <policy.json> [--format text|json|markdown] [--verbose] [--quiet]
node bin/podsecurityproof.mjs rules [--format text|json|markdown]
node bin/podsecurityproof.mjs explain PS104
node bin/podsecurityproof.mjs --version | --help
node examples/demo.mjs        # 23 个场景端到端演示
npm run gates                 # 七道门禁
```

## 策略 schema

`podsecurityproof.policy.v1` 含 3 个 section、7 个 dial；任一 dial 都可以写成 `"opaque"`。缺省字段取默认值（一份严格策略），未知字段 / 未知取值 / 类型不对 / 列表重复一律退出 2。

| dial | 类型 | 默认值 | 可选值 |
|---|---|---|---|
| `enforce.level` | enum | `restricted` | `restricted` / `baseline` / `privileged` |
| `enforce.mode` | enum | `enforce` | `enforce` / `audit-warn` |
| `enforce.version` | enum | `v1.34` | `v1.34` / `v1.33` / `v1.22` |
| `scope.namespaces` | enum | `all` | `all` / `tenants` / `apps-only` |
| `exemptions.usernames` | list | `[]` | `break-glass` · `system:serviceaccount:apps:ci-runner` |
| `exemptions.runtimeClasses` | list | `[]` | `kata-containers` |
| `exemptions.namespaces` | list | `[]` | `payments` |

示例（`examples/fixtures/sound-strict.json`）：

```json
{
  "schema": "podsecurityproof.policy.v1",
  "name": "sound-strict",
  "enforce": { "level": "restricted", "mode": "enforce", "version": "v1.34" },
  "scope": { "namespaces": "all" },
  "exemptions": { "usernames": [], "runtimeClasses": [], "namespaces": [] }
}
```

## 规则码总表

| 规则码 | 层级 | 严重度 | 标题 | 摘要 |
|---|---|---|---|---|
| `PS101` | level | critical | baseline-level | enforce.level=baseline：restricted 专属检查（allowPrivilegeEscalation / runAsNonRoot / seccompProfile / capabilities drop ALL / 受限卷类型）不再执行，apps/web（allowPrivilegeEscalation: true）被准入放行 |
| `PS102` | level | critical | privileged-level | enforce.level=privileged：baseline 与 restricted 检查全部不执行，apps/agent（privileged: true + hostNetwork: true）被准入放行 |
| `PS103` | mode | critical | enforce-label-missing | enforce.mode=audit-warn：命名空间只写 audit / warn 标签、不写 enforce 标签，准入回落到默认值 privileged，apps/collector（hostPath 卷）被准入放行 |
| `PS104` | version | error | version-skips-host-probes | enforce.version 低于 v1.34（v1.33 / v1.22）：v1.34 才加入的 Host Probes 检查不执行，apps/probe-runner（livenessProbe.httpGet.host 指向节点外地址）被准入放行 |
| `PS105` | version | error | version-skips-runasuser-zero | enforce.version=v1.22：v1.23 才加入的 Running as Non-root user 检查不执行，apps/root-agent（runAsUser: 0）被准入放行 |
| `PS106` | scope | critical | payments-unlabeled | scope.namespaces=apps-only：payments 命名空间没有 enforce 标签，回落到默认值 privileged，payments/legacy-batch（privileged + hostNetwork）被准入放行 |
| `PS107` | scope | error | sandbox-unlabeled | scope.namespaces 为 tenants 或 apps-only：sandbox 命名空间没有 enforce 标签，回落到默认值 privileged，sandbox/playground（privileged + hostIPC）被准入放行 |
| `PS108` | exemption | critical | exempt-break-glass-username | exemptions.usernames 包含 break-glass：user:break-glass 提交的 apps/break-glass-shell（privileged + hostPID）完全跳过检查被放行 |
| `PS109` | exemption | critical | exempt-ci-runner-username | exemptions.usernames 包含 system:serviceaccount:apps:ci-runner：该 ServiceAccount 提交的 apps/ci-build（privileged）完全跳过检查被放行 |
| `PS110` | exemption | critical | exempt-runtime-class | exemptions.runtimeClasses 包含 kata-containers：runtimeClassName=kata-containers 的 apps/kata-runtime-test（privileged）完全跳过检查被放行 |
| `PS111` | exemption | critical | exempt-namespace-payments | exemptions.namespaces 包含 payments：payments 命名空间里的 payments/hostpath-exporter（hostPath 卷）完全跳过检查被放行 |
| `PS112` | meta | unproven | opaque-dial | 某个 dial 被声明为 opaque：该处行为不在模型内，相关义务无法证明，结论弃权 |
| `PS113` | meta | unproven | proof-witness-contradiction | 结构证明与见证搜索互相矛盾（证明判定 unsound 但造不出见证 / 见证复现了放行但证明判定 sound / 见证缺少对应形态 / 见证对应义务不是 unsound） |

## 两层证据

1. **结构证明**（`src/proof.mjs`）：只读 7 个 dial，按结构性判据推导 11 条义务 + 每个 opaque dial 一条 `OPAQUE-*`。不构造工作负载、不 import 渲染器 / 求值器 / 见证搜索。休眠的缺口判 `sound`（例如 `enforce.level=privileged` 时两条版本义务休眠），opaque 阻塞依赖它的义务。
2. **见证搜索**（`src/witness.mjs`）：每个偏离默认值的 dial 配一个专用探针（固定提交者 + 固定命名空间 / 名称 + 固定 Pod 清单），用 `renderPsa` 把策略渲染成规范 PSA 清单，在规范准入环境 `acme-prod` 上真跑 `admit`；机制谓词只读求值观测（放行 / 豁免命中 / 生效级别与版本与来源 / 执行了哪些检查）。
3. **受控归因**：
   - `controlled`：只把根因 dial 改回默认值，该请求不再被放行；
   - `masked`：改回根因 dial 后该请求仍被放行（被其它偏离 dial 遮蔽）—— 隔离其它偏离 dial 后仍能独立复现，且再改回根因 dial 后不再被放行。见证按隔离后的策略记录观测。
4. **交叉核对**（`src/audit.mjs`）：四条判据任一成立 → `PS113`。发现只来自见证、opaque（`PS112`）与矛盾（`PS113`），没有见证的规则码不出发现。

## 模型边界

本工具只审「一份 PSA 策略声明」本身：**不连接集群、不读 kubeconfig、不调用 API Server、不做 drift 比对**。以下观察故意不收：

- 线上集群的实际准入状态（kube-apiserver 的 PodSecurity 插件、真实命名空间标签、真实 AdmissionConfiguration、webhook、ValidatingAdmissionPolicy）；
- 工作负载资源（Deployment / Job 等）的 audit / warn 预检与 Pod 更新时的豁免字段（metadata、activeDeadlineSeconds、tolerations）—— 模型只对 Pod 创建请求做 enforce 判定；
- `ephemeralContainers`、legacy AppArmor 注解、`spec.os.name` 之外的 OS 专属字段、HostProcess 的 Windows 版本门槛（v1.26 转 Stable 之前的历史）；
- 除 baseline / restricted 全部检查项之外的策略（如自定义 VAP、Kyverno、OPA）；
- 可用性（策略过严导致正常业务被拒）不在结论里 —— 本工具只回答「声称封死的越界工作负载是否真的被挡住」。

## 目录结构

```text
podsecurityproof/
├── bin/podsecurityproof.mjs     CLI 入口
├── src/                         15 个模块，L0–L6 依赖分层（见 ARCHITECTURE.md）
├── examples/
│   ├── demo.mjs                 23 个场景端到端演示
│   └── fixtures/                42 份夹具：23 合法 + 19 非法
├── scripts/
│   ├── check-rules-sync.mjs     门禁②：规则码四处一致 + 分层 + 夹具命中
│   ├── check-readme-commands.mjs 门禁③：README console 块逐字节 + 用例三向对齐 + 树 sha256
│   ├── mutate.mjs               门禁④：源码变异 + 对账脚本受控实验
│   ├── stress.mjs               门禁⑤：CLI 三轮逐字节 + 库级确定性 + 换 cwd/TMPDIR
│   └── crosscheck.mjs           门禁⑥：独立参考实现交叉核对
├── test/                        13 个测试文件、129 个用例（node:test）
├── ARCHITECTURE.md              分层表、被审对象、渲染器 / 求值器 / 义务 / 探针判据
├── README.md
└── LICENSE
```

## 门禁

`npm run gates` 依次执行七道门禁，全部离线、零网络：

| 门禁 | 命令 | 查什么 |
|---|---|---|
| ① test | `npm test` | 129 个用例（node:test） |
| ② sync | `npm run sync` | 13 条规则码在 rules / witness / audit / README 四处一致；15 个模块的 import 方向与 ARCHITECTURE.md 分层表一致；每条 `fixture` 规则被合法夹具真实命中 |
| ③ check:readme | `npm run check:readme` | 每个 ```console 块真跑逐字节比对；用例数三向对齐（文档 = 静态计数 = 实跑）；项目树 sha256 前后一致 |
| ④ mutate | `npm run mutate` | 故意把实现改坏，验证测试红在该红的用例上；对 `check-rules-sync.mjs` 做受控实验确认它真的会报红 |
| ⑤ stress | `npm run stress` | 144 条命令 × 3 轮逐字节相同；库级重跑一致；比对器自测；换 cwd / TMPDIR 输出不变 |
| ⑥ crosscheck | `npm run crosscheck` | 独立参考实现：语义向量、策略 × 请求求值网格、夹具见证重放、网格不变量、受控实验 |
| ⑦ demo | `npm run demo` | 23 个场景断言「结论 + 退出码 + 规则码数组」 |

## 设计原则

- **两层证据独立**：结构证明与见证搜索不共享推导路径，矛盾即弃权（PS113），绝不冒充 `sound`。
- **不知道 ≠ 没问题**：opaque dial → `unproven`(3)；空输入 / 空策略也不静默通过。
- **数字从执行长出来**：文档里的用例数、夹具数、命令数、网格规模都由门禁实跑核对。
- **零运行时依赖**：只用 Node 内置模块，离线可用，输出逐字节确定。

## License

MIT © 2026 LanYangYangCN
