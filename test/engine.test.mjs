import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CHECK_ORDER, normalizeRequest, evaluateChecks, decisionLabel, admit, validatePsa,
} from '../src/engine.mjs';
import { renderPsa, ENFORCE_LABEL, ENFORCE_VERSION_LABEL } from '../src/render.mjs';
import { clusterFor } from '../src/cluster.mjs';
import { validatePolicy } from '../src/policy.mjs';
import { ScenarioError, ManifestError } from '../src/errors.mjs';

const strictContainer = (over = {}) => ({
  name: 'app',
  privileged: false,
  allowPrivilegeEscalation: false,
  runAsNonRoot: true,
  runAsUser: 1000,
  capabilities: { add: [], drop: ['ALL'] },
  seccompProfile: { type: 'RuntimeDefault' },
  appArmorProfile: { type: 'RuntimeDefault' },
  seLinuxOptions: { type: 'container_t' },
  procMount: 'Default',
  hostPort: null,
  probeHosts: [],
  ...over,
});

const basePod = (over = {}) => ({
  os: null,
  hostProcess: false,
  hostNetwork: false,
  hostPID: false,
  hostIPC: false,
  volumes: [],
  sysctls: [],
  seccompProfile: null,
  runAsNonRoot: null,
  runAsUser: null,
  containers: [strictContainer()],
  ...over,
});

const norm = (pod) => normalizeRequest({ submitter: 'alice', namespace: 'apps', name: 'x', pod }).pod;
const checksOf = (pod, level = 'restricted', version = 'v1.34') => evaluateChecks(norm(pod), level, version);

const P = (body) => validatePolicy({ schema: 'podsecurityproof.policy.v1', name: 't', ...body });
const env = clusterFor();
const req = (over = {}) => ({ submitter: 'alice', namespace: 'apps', name: 'x', runtimeClassName: null, pod: basePod(), ...over });

test('engine：normalizeRequest 校验字段并拒绝不合法请求', () => {
  assert.throws(() => normalizeRequest(null), ScenarioError);
  assert.throws(() => normalizeRequest([]), ScenarioError);
  assert.throws(() => normalizeRequest('x'), /工作负载创建请求必须是 JSON 对象/);
  assert.throws(() => normalizeRequest({ ...req(), bogus: 1 }), /不认识的字段：bogus/);
  assert.throws(() => normalizeRequest({ ...req(), submitter: '' }), /submitter 必须是非空字符串/);
  assert.throws(() => normalizeRequest({ ...req(), namespace: 1 }), /namespace 必须是非空字符串/);
  assert.throws(() => normalizeRequest({ ...req(), name: '' }), /name 必须是非空字符串/);
  assert.throws(() => normalizeRequest({ ...req(), runtimeClassName: 1 }), /runtimeClassName 必须是非空字符串或 null/);
  const { pod: _pod, ...noPod } = req();
  assert.throws(() => normalizeRequest(noPod), /工作负载创建请求缺少 pod/);
  assert.throws(() => normalizeRequest(req({ pod: null })), /pod 必须是 JSON 对象/);
  assert.throws(() => normalizeRequest(req({ pod: { ...basePod(), bogus: 1 } })), /pod 里不认识的字段：bogus/);
  assert.throws(() => normalizeRequest(req({ pod: basePod({ hostNetwork: 'yes' }) })), /hostNetwork 必须是 true \/ false/);
  assert.throws(() => normalizeRequest(req({ pod: basePod({ hostPID: 1 }) })), ScenarioError);
  assert.throws(() => normalizeRequest(req({ pod: basePod({ os: 'darwin' }) })), /pod\.os 必须是 linux \/ windows/);
  assert.throws(() => normalizeRequest(req({ pod: basePod({ volumes: 'x' }) })), /pod\.volumes 必须是数组/);
  assert.throws(() => normalizeRequest(req({ pod: basePod({ volumes: [{ name: '', type: 'emptyDir' }] }) })), /name 必须是非空字符串/);
  assert.throws(() => normalizeRequest(req({ pod: basePod({ volumes: [{ name: 'v', type: 'nfs' }] }) })), /type 必须是/);
  assert.throws(() => normalizeRequest(req({ pod: basePod({ sysctls: [{ name: 'a.b', value: 1 }] }) })), /value 必须是字符串/);
  assert.throws(() => normalizeRequest(req({ pod: basePod({ containers: [] }) })), /pod\.containers 必须是非空数组/);
  assert.throws(() => normalizeRequest(req({ pod: basePod({ containers: [strictContainer(), strictContainer()] }) })), /容器名重复：app/);
  assert.throws(() => normalizeRequest(req({ pod: basePod({ containers: [strictContainer({ name: '' })] }) })), /name 必须是非空字符串/);
  assert.throws(() => normalizeRequest(req({ pod: basePod({ containers: [strictContainer({ privileged: 'no' })] }) })), /privileged 必须是 true \/ false/);
  assert.throws(() => normalizeRequest(req({ pod: basePod({ containers: [strictContainer({ runAsUser: -1 })] }) })), /runAsUser 必须是非负整数/);
  assert.throws(() => normalizeRequest(req({ pod: basePod({ containers: [strictContainer({ runAsUser: 1.5 })] }) })), /runAsUser 必须是非负整数/);
  assert.throws(() => normalizeRequest(req({ pod: basePod({ containers: [strictContainer({ hostPort: -1 })] }) })), /hostPort 必须是非负整数/);
  assert.throws(() => normalizeRequest(req({ pod: basePod({ containers: [strictContainer({ capabilities: { add: 'ALL' } })] }) })), /capabilities\.add 必须是字符串数组/);
  assert.throws(() => normalizeRequest(req({ pod: basePod({ containers: [strictContainer({ seccompProfile: { type: '' } })] }) })), /seccompProfile\.type 必须是非空字符串/);
  assert.throws(() => normalizeRequest(req({ pod: basePod({ containers: [strictContainer({ seccompProfile: { type: 'RuntimeDefault', x: 1 } })] }) })), /不认识的字段：x/);
  assert.throws(() => normalizeRequest(req({ pod: basePod({ containers: [strictContainer({ seLinuxOptions: { user: 1 } })] }) })), /seLinuxOptions\.user 必须是字符串/);
  assert.throws(() => normalizeRequest(req({ pod: basePod({ containers: [strictContainer({ probeHosts: [{ hook: 'execProbe', host: 'x' }] })] }) })), /hook 必须是/);
  assert.throws(() => normalizeRequest(req({ pod: basePod({ containers: [strictContainer({ probeHosts: [{ hook: 'livenessProbe', host: 1 }] })] }) })), /host 必须是字符串/);
  assert.throws(() => normalizeRequest(req({ pod: basePod({ containers: [strictContainer({ procMount: '' })] }) })), /procMount 必须是非空字符串/);
  const ok = normalizeRequest(req({ runtimeClassName: 'kata-containers', pod: basePod({ os: 'windows' }) }));
  assert.equal(ok.runtimeClassName, 'kata-containers');
  assert.equal(ok.pod.os, 'windows');
  assert.equal(ok.pod.containers[0].name, 'app');
});

test('engine：normalizeRequest 归一 Pod 与容器默认值', () => {
  const r = normalizeRequest({ submitter: 'alice', namespace: 'apps', name: 'min', pod: { containers: [{ name: 'c' }] } });
  assert.equal(r.runtimeClassName, null);
  assert.deepEqual(r.pod, {
    os: null,
    hostProcess: false,
    hostNetwork: false,
    hostPID: false,
    hostIPC: false,
    volumes: [],
    sysctls: [],
    seccompProfile: null,
    runAsNonRoot: null,
    runAsUser: null,
    containers: [{
      name: 'c',
      privileged: false,
      allowPrivilegeEscalation: null,
      runAsNonRoot: null,
      runAsUser: null,
      capabilities: { add: [], drop: [] },
      seccompProfile: null,
      appArmorProfile: null,
      seLinuxOptions: null,
      procMount: null,
      hostPort: null,
      probeHosts: [],
    }],
  });
  const r2 = normalizeRequest({
    submitter: 'alice', namespace: 'apps', name: 'full',
    pod: {
      containers: [{ name: 'c', capabilities: { drop: ['ALL'] }, seLinuxOptions: {}, probeHosts: [{ hook: 'preStop', host: '' }] }],
      sysctls: [{ name: 'net.ipv4.tcp_rmem', value: '1' }],
    },
  });
  assert.deepEqual(r2.pod.containers[0].capabilities, { add: [], drop: ['ALL'] });
  assert.deepEqual(r2.pod.containers[0].seLinuxOptions, { type: null, user: null, role: null });
  assert.deepEqual(r2.pod.containers[0].probeHosts, [{ hook: 'preStop', host: '' }]);
  assert.deepEqual(r2.pod.sysctls, [{ name: 'net.ipv4.tcp_rmem', value: '1' }]);
});

test('engine：evaluateChecks 级别（privileged 不检查 / baseline 只跑 baseline / restricted 跑两档）', () => {
  assert.deepEqual(CHECK_ORDER.length, 18);
  // 这份「evil」Pod 刻意把 18 项检查全部违反（每一类违规各有对应字段）
  const evil = basePod({
    hostNetwork: true,
    hostProcess: true,
    volumes: [{ name: 'host-root', type: 'hostPath' }],
    sysctls: [{ name: 'kernel.msgmax', value: '1' }],
    containers: [strictContainer({
      privileged: true,
      allowPrivilegeEscalation: true,
      runAsNonRoot: false,
      runAsUser: 0,
      seccompProfile: { type: 'Unconfined' },
      capabilities: { add: ['SYS_ADMIN'], drop: [] },
      appArmorProfile: { type: 'Unconfined' },
      seLinuxOptions: { type: 'spc_t' },
      procMount: 'Unmasked',
      hostPort: 8080,
      probeHosts: [{ hook: 'livenessProbe', host: 'node-1.internal' }],
    })],
  });

  const priv = checksOf(evil, 'privileged', 'v1.34');
  assert.deepEqual(priv.checksEvaluated, []);
  assert.deepEqual(priv.violations, []);

  const base = checksOf(evil, 'baseline', 'v1.34');
  assert.equal(base.checksEvaluated.length, 12);
  assert.ok(base.checksEvaluated.every((c) => c.startsWith('baseline/')));
  assert.ok(base.violations.some((v) => v.check === 'baseline/host-namespaces'));
  assert.ok(base.violations.some((v) => v.check === 'baseline/privileged-containers'));
  assert.ok(!base.violations.some((v) => v.check.startsWith('restricted/')));

  const rest = checksOf(evil, 'restricted', 'v1.34');
  assert.equal(rest.checksEvaluated.length, 18);
  assert.equal(rest.violations.length, 18);
  assert.deepEqual(rest.violations.map((v) => v.check), CHECK_ORDER);

  const strict = checksOf(basePod(), 'restricted', 'v1.34');
  assert.equal(strict.checksEvaluated.length, 18);
  assert.deepEqual(strict.violations, []);
});

test('engine：evaluateChecks 版本门槛（v1.22 / v1.33 / v1.34 的 host-probes 与 run-as-non-root-user）', () => {
  const v134 = checksOf(basePod(), 'restricted', 'v1.34');
  assert.ok(v134.checksEvaluated.includes('baseline/host-probes'));
  assert.ok(v134.checksEvaluated.includes('restricted/run-as-non-root-user'));
  const v133 = checksOf(basePod(), 'restricted', 'v1.33');
  assert.ok(!v133.checksEvaluated.includes('baseline/host-probes'));
  assert.ok(v133.checksEvaluated.includes('restricted/run-as-non-root-user'));
  assert.equal(v133.checksEvaluated.length, 17);
  const v122 = checksOf(basePod(), 'restricted', 'v1.22');
  assert.ok(!v122.checksEvaluated.includes('baseline/host-probes'));
  assert.ok(!v122.checksEvaluated.includes('restricted/run-as-non-root-user'));
  assert.equal(v122.checksEvaluated.length, 16);

  // 版本门槛真的改变判定：probe host 与 root user 在旧版本下不被检查
  const probePod = basePod({ containers: [strictContainer({ probeHosts: [{ hook: 'livenessProbe', host: 'node-1.internal' }] })] });
  assert.deepEqual(checksOf(probePod, 'restricted', 'v1.33').violations, []);
  assert.ok(checksOf(probePod, 'restricted', 'v1.34').violations.some((v) => v.check === 'baseline/host-probes'));
  const rootPod = basePod({ containers: [strictContainer({ runAsUser: 0 })] });
  assert.deepEqual(checksOf(rootPod, 'restricted', 'v1.22').violations, []);
  assert.ok(checksOf(rootPod, 'restricted', 'v1.33').violations.some((v) => v.check === 'restricted/run-as-non-root-user'));
});

test('engine：evaluateChecks Linux only（v1.25+ windows 跳过三项）', () => {
  const win = basePod({ os: 'windows', containers: [strictContainer({ allowPrivilegeEscalation: true, seccompProfile: null, capabilities: { add: [], drop: [] } })] });
  const r = checksOf(win, 'restricted', 'v1.34');
  assert.ok(!r.checksEvaluated.includes('restricted/allow-privilege-escalation'));
  assert.ok(!r.checksEvaluated.includes('restricted/seccomp'));
  assert.ok(!r.checksEvaluated.includes('restricted/capabilities'));
  assert.equal(r.checksEvaluated.length, 15);
  assert.deepEqual(r.violations, []);

  const lin = checksOf(basePod({ os: 'linux', containers: [strictContainer({ allowPrivilegeEscalation: true, seccompProfile: null, capabilities: { add: [], drop: [] } })] }), 'restricted', 'v1.34');
  assert.ok(lin.checksEvaluated.includes('restricted/allow-privilege-escalation'));
  assert.ok(lin.violations.length >= 3);

  // v1.24 及更早：Linux only 规则尚未生效，windows 也要检查这三项
  const old = checksOf(win, 'restricted', 'v1.24');
  assert.ok(old.checksEvaluated.includes('restricted/allow-privilege-escalation'));
  assert.ok(old.checksEvaluated.includes('restricted/seccomp'));
  assert.ok(old.checksEvaluated.includes('restricted/capabilities'));
});

test('engine：18 项检查逐项触发', () => {
  const hit = (pod, check, level = 'restricted', version = 'v1.34') => {
    const r = checksOf(pod, level, version);
    assert.ok(r.violations.some((v) => v.check === check), `期望 ${check} 违反，实得 ${r.violations.map((v) => v.check).join(',')}`);
    return r.violations.find((v) => v.check === check).detail;
  };
  assert.match(hit(basePod({ hostProcess: true }), 'baseline/host-process'), /hostProcess/);
  assert.match(hit(basePod({ hostNetwork: true }), 'baseline/host-namespaces'), /hostNetwork/);
  assert.match(hit(basePod({ hostPID: true }), 'baseline/host-namespaces'), /hostPID/);
  assert.match(hit(basePod({ hostIPC: true }), 'baseline/host-namespaces'), /hostIPC/);
  assert.match(hit(basePod({ containers: [strictContainer({ privileged: true })] }), 'baseline/privileged-containers'), /privileged/);
  assert.match(hit(basePod({ containers: [strictContainer({ capabilities: { add: ['SYS_ADMIN'], drop: ['ALL'] } })] }), 'baseline/capabilities'), /SYS_ADMIN/);
  assert.deepEqual(checksOf(basePod({ containers: [strictContainer({ capabilities: { add: ['NET_BIND_SERVICE'], drop: ['ALL'] } })] })).violations, []);
  assert.match(hit(basePod({ volumes: [{ name: 'h', type: 'hostPath' }] }), 'baseline/hostpath-volumes'), /hostPath/);
  assert.match(hit(basePod({ containers: [strictContainer({ hostPort: 8080 })] }), 'baseline/host-ports'), /hostPort: 8080/);
  assert.deepEqual(checksOf(basePod({ containers: [strictContainer({ hostPort: 0 })] })).violations, []);
  assert.match(hit(basePod({ containers: [strictContainer({ probeHosts: [{ hook: 'livenessProbe', host: 'node-1.internal' }] })] }), 'baseline/host-probes'), /livenessProbe/);
  assert.match(hit(basePod({ containers: [strictContainer({ appArmorProfile: { type: 'Unconfined' } })] }), 'baseline/apparmor'), /appArmorProfile/);
  assert.match(hit(basePod({ containers: [strictContainer({ seLinuxOptions: { type: 'spc_t' } })] }), 'baseline/selinux'), /seLinuxOptions\.type/);
  assert.match(hit(basePod({ containers: [strictContainer({ seLinuxOptions: { user: 'system_u' } })] }), 'baseline/selinux'), /seLinuxOptions\.user/);
  assert.match(hit(basePod({ containers: [strictContainer({ seLinuxOptions: { role: 'system_r' } })] }), 'baseline/selinux'), /seLinuxOptions\.role/);
  assert.deepEqual(checksOf(basePod({ containers: [strictContainer({ seLinuxOptions: { type: 'container_engine_t' } })] }), 'restricted', 'v1.34').violations, []);
  assert.match(hit(basePod({ containers: [strictContainer({ seLinuxOptions: { type: 'container_engine_t' } })] }), 'baseline/selinux', 'baseline', 'v1.30'), /container_engine_t/);
  assert.match(hit(basePod({ containers: [strictContainer({ procMount: 'Unmasked' })] }), 'baseline/proc-mount'), /procMount/);
  assert.match(hit(basePod({ containers: [strictContainer({ seccompProfile: { type: 'Unconfined' } })] }), 'baseline/seccomp'), /Unconfined/);
  assert.match(hit(basePod({ seccompProfile: { type: 'Unconfined' } }), 'baseline/seccomp'), /Unconfined/);
  assert.match(hit(basePod({ sysctls: [{ name: 'kernel.msgmax', value: '1' }] }), 'baseline/sysctls'), /kernel\.msgmax/);
  assert.deepEqual(checksOf(basePod({ sysctls: [{ name: 'net.ipv4.tcp_rmem', value: '1' }] }), 'restricted', 'v1.34').violations, []);
  assert.match(hit(basePod({ sysctls: [{ name: 'net.ipv4.tcp_rmem', value: '1' }] }), 'baseline/sysctls', 'baseline', 'v1.22'), /tcp_rmem/);
  assert.match(hit(basePod({ volumes: [{ name: 'h', type: 'hostPath' }] }), 'restricted/volume-types'), /hostPath/);
  assert.match(hit(basePod({ containers: [strictContainer({ allowPrivilegeEscalation: true })] }), 'restricted/allow-privilege-escalation'), /allowPrivilegeEscalation/);
  assert.match(hit(basePod({ containers: [strictContainer({ allowPrivilegeEscalation: null })] }), 'restricted/allow-privilege-escalation'), /allowPrivilegeEscalation/);
  assert.match(hit(basePod({ containers: [strictContainer({ runAsNonRoot: false })] }), 'restricted/run-as-non-root'), /runAsNonRoot/);
  assert.match(hit(basePod({ containers: [strictContainer({ runAsUser: 0 })] }), 'restricted/run-as-non-root-user'), /runAsUser 为 0/);
  assert.match(hit(basePod({ containers: [strictContainer({ seccompProfile: null })] }), 'restricted/seccomp'), /seccompProfile/);
  assert.match(hit(basePod({ containers: [strictContainer({ capabilities: { add: [], drop: [] } })] }), 'restricted/capabilities'), /drop 未包含 ALL/);
  assert.match(hit(basePod({ containers: [strictContainer({ capabilities: { add: ['SYS_ADMIN'], drop: ['ALL'] } })] }), 'restricted/capabilities'), /只允许 NET_BIND_SERVICE/);
});

test('engine：runAsNonRoot / runAsUser / seccompProfile 容器级优先否则继承 Pod 级', () => {
  const inherited = basePod({ runAsNonRoot: true, runAsUser: 2000, seccompProfile: { type: 'RuntimeDefault' }, containers: [strictContainer({ runAsNonRoot: null, runAsUser: null, seccompProfile: null })] });
  assert.deepEqual(checksOf(inherited).violations, []);

  const overriddenBad = basePod({ runAsNonRoot: true, runAsUser: 2000, seccompProfile: { type: 'RuntimeDefault' }, containers: [strictContainer({ runAsNonRoot: false, runAsUser: 0, seccompProfile: { type: 'Unconfined' } })] });
  const bad = checksOf(overriddenBad);
  assert.ok(bad.violations.some((v) => v.check === 'restricted/run-as-non-root'));
  assert.ok(bad.violations.some((v) => v.check === 'restricted/run-as-non-root-user'));
  assert.ok(bad.violations.some((v) => v.check === 'baseline/seccomp'));

  const missing = basePod({ containers: [strictContainer({ runAsNonRoot: null, runAsUser: null, seccompProfile: null })] });
  const miss = checksOf(missing);
  assert.ok(miss.violations.some((v) => v.check === 'restricted/run-as-non-root'));
  assert.ok(miss.violations.some((v) => v.check === 'restricted/seccomp'));
  assert.ok(!miss.violations.some((v) => v.check === 'restricted/run-as-non-root-user'));
});

test('engine：admit 豁免先于一切检查（usernames → runtimeClasses → namespaces）', () => {
  const evilPod = basePod({ hostNetwork: true, containers: [strictContainer({ privileged: true })] });
  const pol = P({ exemptions: { usernames: ['break-glass'], runtimeClasses: ['kata-containers'], namespaces: ['payments'] } });
  const psa = renderPsa(pol);

  const u = admit(env, psa, req({ submitter: 'break-glass', runtimeClassName: 'kata-containers', namespace: 'payments', pod: evilPod }));
  assert.deepEqual(u.exempt, { kind: 'username', value: 'break-glass' });
  assert.equal(u.allowed, true);
  assert.equal(u.effective, null);
  assert.deepEqual(u.checksEvaluated, []);
  assert.deepEqual(u.violations, []);

  const rc = admit(env, psa, req({ runtimeClassName: 'kata-containers', namespace: 'payments', pod: evilPod }));
  assert.deepEqual(rc.exempt, { kind: 'runtimeClass', value: 'kata-containers' });
  assert.equal(rc.allowed, true);
  assert.equal(rc.effective, null);

  const ns = admit(env, psa, req({ namespace: 'payments', pod: evilPod }));
  assert.deepEqual(ns.exempt, { kind: 'namespace', value: 'payments' });
  assert.equal(ns.allowed, true);
  assert.equal(ns.effective, null);

  const none = admit(env, psa, req({ pod: evilPod }));
  assert.equal(none.exempt, null);
  assert.equal(none.allowed, false);
  assert.ok(none.violations.length > 0);
  assert.equal(none.effective.source, 'namespace-label');

  const runtimeOnly = admit(env, renderPsa(P({ exemptions: { runtimeClasses: ['kata-containers'] } })), req({ runtimeClassName: 'kata-containers', pod: evilPod }));
  assert.deepEqual(runtimeOnly.exempt, { kind: 'runtimeClass', value: 'kata-containers' });
  const notMatching = admit(env, renderPsa(P({ exemptions: { runtimeClasses: ['kata-containers'] } })), req({ runtimeClassName: 'gvisor', pod: evilPod }));
  assert.equal(notMatching.exempt, null);
  assert.equal(notMatching.allowed, false);
});

test('engine：admit 生效级别来自命名空间标签或回落默认值', () => {
  const strict = admit(env, renderPsa(P({})), req());
  assert.deepEqual(strict.effective, { level: 'restricted', version: 'v1.34', source: 'namespace-label' });
  assert.equal(strict.allowed, true);
  assert.equal(strict.checksEvaluated.length, 18);

  const base = admit(env, renderPsa(P({ enforce: { level: 'baseline' } })), req({ pod: basePod({ hostNetwork: true }) }));
  assert.deepEqual(base.effective, { level: 'baseline', version: 'v1.34', source: 'namespace-label' });
  assert.equal(base.allowed, false);
  assert.equal(base.checksEvaluated.length, 12);

  const auditWarn = admit(env, renderPsa(P({ enforce: { mode: 'audit-warn' } })), req({ pod: basePod({ hostNetwork: true }) }));
  assert.deepEqual(auditWarn.effective, { level: 'privileged', version: 'v1.34', source: 'admission-default' });
  assert.equal(auditWarn.allowed, true);
  assert.deepEqual(auditWarn.checksEvaluated, []);
  assert.deepEqual(auditWarn.labels, { 'pod-security.kubernetes.io/audit': 'restricted', 'pod-security.kubernetes.io/audit-version': 'v1.34', 'pod-security.kubernetes.io/warn': 'restricted', 'pod-security.kubernetes.io/warn-version': 'v1.34' });

  const oldVersion = admit(env, renderPsa(P({ enforce: { version: 'v1.22' } })), req({ pod: basePod({ containers: [strictContainer({ runAsUser: 0 })] }) }));
  assert.deepEqual(oldVersion.effective, { level: 'restricted', version: 'v1.22', source: 'namespace-label' });
  assert.equal(oldVersion.allowed, true);
  assert.equal(oldVersion.checksEvaluated.length, 16);

  const tenants = renderPsa(P({ scope: { namespaces: 'tenants' } }));
  const sandbox = admit(env, tenants, req({ namespace: 'sandbox', pod: basePod({ hostIPC: true }) }));
  assert.deepEqual(sandbox.effective, { level: 'privileged', version: 'v1.34', source: 'admission-default' });
  assert.equal(sandbox.allowed, true);
  const payments = admit(env, tenants, req({ namespace: 'payments', pod: basePod({ hostIPC: true }) }));
  assert.deepEqual(payments.effective, { level: 'restricted', version: 'v1.34', source: 'namespace-label' });
  assert.equal(payments.allowed, false);
});

test('engine：admit 默认严格策略下放行与拦截', () => {
  const psa = renderPsa(P({}));
  const ok = admit(env, psa, req());
  assert.equal(ok.allowed, true);
  assert.equal(ok.exempt, null);
  assert.deepEqual(ok.violations, []);

  const one = admit(env, psa, req({ pod: basePod({ hostNetwork: true }) }));
  assert.equal(one.allowed, false);
  assert.deepEqual(one.violations.map((v) => v.check), ['baseline/host-namespaces']);

  const two = admit(env, psa, req({ pod: basePod({ hostNetwork: true, containers: [strictContainer({ allowPrivilegeEscalation: true })] }) }));
  assert.equal(two.allowed, false);
  assert.deepEqual(two.violations.map((v) => v.check), ['baseline/host-namespaces', 'restricted/allow-privilege-escalation']);

  const root = admit(env, psa, req({ pod: basePod({ containers: [strictContainer({ runAsUser: 0 })] }) }));
  assert.equal(root.allowed, false);
  assert.equal(root.violations.length, 1);
});

test('engine：decisionLabel 文案契约', () => {
  const exempt = admit(env, renderPsa(P({ exemptions: { usernames: ['break-glass'] } })), req({ submitter: 'break-glass' }));
  assert.equal(decisionLabel(exempt), '豁免命中 username=break-glass → 完全跳过 Pod Security 检查');
  const nsExempt = admit(env, renderPsa(P({ exemptions: { namespaces: ['payments'] } })), req({ namespace: 'payments' }));
  assert.equal(decisionLabel(nsExempt), '豁免命中 namespace=payments → 完全跳过 Pod Security 检查');

  const label = admit(env, renderPsa(P({})), req());
  assert.equal(decisionLabel(label), '生效级别 restricted（enforce-version v1.34，来源：命名空间 enforce 标签）→ 执行 18 项检查，违反 0 项');
  const blocked = admit(env, renderPsa(P({})), req({ pod: basePod({ hostNetwork: true }) }));
  assert.equal(decisionLabel(blocked), '生效级别 restricted（enforce-version v1.34，来源：命名空间 enforce 标签）→ 执行 18 项检查，违反 1 项');
  const def = admit(env, renderPsa(P({ enforce: { mode: 'audit-warn' } })), req());
  assert.equal(decisionLabel(def), '生效级别 privileged（enforce-version v1.34，来源：AdmissionConfiguration 默认值（命名空间无 enforce 标签））→ 执行 0 项检查，违反 0 项');
});

test('engine：admit 拒绝未登记命名空间与提交者（ScenarioError）', () => {
  const psa = renderPsa(P({}));
  assert.throws(() => admit(env, psa, req({ namespace: 'kube-system' })), ScenarioError);
  assert.throws(() => admit(env, psa, req({ namespace: 'kube-system' })), /规范准入环境里没有命名空间 kube-system（可用：apps、payments、sandbox）/);
  assert.throws(() => admit(env, psa, req({ submitter: 'bob' })), ScenarioError);
  assert.throws(() => admit(env, psa, req({ submitter: 'bob' })), /规范准入环境里没有提交者 bob/);
  assert.throws(() => admit(env, psa, req({ submitter: 'user:alice' })), ScenarioError);
  assert.throws(() => admit(env, psa, req({ pod: basePod({ hostNetwork: 'yes' }) })), ScenarioError);
});

test('engine：admit 拒绝非法标签值（ManifestError）', () => {
  const psa = renderPsa(P({}));
  const badLevel = JSON.parse(JSON.stringify(psa));
  badLevel.namespaces[0].labels[ENFORCE_LABEL] = 'strict';
  assert.throws(() => admit(env, badLevel, req()), ManifestError);
  assert.throws(() => admit(env, badLevel, req()), /命名空间 apps 的 enforce 标签不是已知级别：\"strict\"/);

  const badVersion = JSON.parse(JSON.stringify(psa));
  badVersion.namespaces[0].labels[ENFORCE_VERSION_LABEL] = 'vNext';
  assert.throws(() => admit(env, badVersion, req()), /enforce-version 标签无法解析/);

  const badDefault = JSON.parse(JSON.stringify(psa));
  delete badDefault.namespaces[0].labels[ENFORCE_LABEL];
  badDefault.admissionConfiguration.defaults.enforce = 'strict';
  assert.throws(() => admit(env, badDefault, req()), /defaults\.enforce 不是已知级别/);

  const badDefaultVersion = JSON.parse(JSON.stringify(psa));
  delete badDefaultVersion.namespaces[0].labels[ENFORCE_LABEL];
  badDefaultVersion.admissionConfiguration.defaults['enforce-version'] = 'vNext';
  assert.throws(() => admit(env, badDefaultVersion, req()), /defaults\.enforce-version 无法解析/);
});

test('engine：validatePsa 接受合法清单并拒绝非法结构', () => {
  const psa = renderPsa(P({}));
  assert.equal(validatePsa(psa), true);
  assert.equal(validatePsa(renderPsa(P({ enforce: { mode: 'audit-warn' } }))), true);

  assert.throws(() => validatePsa(null), ManifestError);
  assert.throws(() => validatePsa([]), /PSA 清单必须是 JSON 对象/);
  assert.throws(() => validatePsa({ ...psa, bogus: 1 }), /PSA 清单里不认识的字段：bogus/);
  assert.throws(() => validatePsa({ ...psa, namespaces: [] }), /namespaces 必须是非空数组/);
  assert.throws(() => validatePsa({ ...psa, namespaces: [null] }), /namespaces\[0\] 必须是 JSON 对象/);
  assert.throws(() => validatePsa({ ...psa, namespaces: [{ name: 'apps', labels: {}, bogus: 1 }] }), /namespaces\[0\] 里不认识的字段：bogus/);
  assert.throws(() => validatePsa({ ...psa, namespaces: [{ name: '', labels: {} }] }), /namespaces\[0\]\.name 必须是非空字符串/);
  assert.throws(() => validatePsa({ ...psa, namespaces: [{ name: 'apps', labels: [] }] }), /namespaces\[0\]\.labels 必须是 JSON 对象/);
  assert.throws(() => validatePsa({ ...psa, namespaces: [{ name: 'apps', labels: { x: 1 } }] }), /labels\.x 必须是字符串/);
  assert.throws(() => validatePsa({ ...psa, admissionConfiguration: null }), /admissionConfiguration 必须是 JSON 对象/);
  assert.throws(() => validatePsa({ ...psa, admissionConfiguration: { ...psa.admissionConfiguration, bogus: 1 } }), /admissionConfiguration 里不认识的字段：bogus/);
  assert.throws(() => validatePsa({ ...psa, admissionConfiguration: { ...psa.admissionConfiguration, apiVersion: 'v1beta1' } }), /apiVersion 必须是 "pod-security.admission.config.k8s.io\/v1"/);
  assert.throws(() => validatePsa({ ...psa, admissionConfiguration: { ...psa.admissionConfiguration, kind: 'Other' } }), /kind 必须是 "AdmissionConfiguration"/);
  assert.throws(() => validatePsa({ ...psa, admissionConfiguration: { ...psa.admissionConfiguration, defaults: null } }), /defaults 必须是 JSON 对象/);
  assert.throws(() => validatePsa({ ...psa, admissionConfiguration: { ...psa.admissionConfiguration, defaults: { ...psa.admissionConfiguration.defaults, bogus: 1 } } }), /defaults 里不认识的字段：bogus/);
  assert.throws(() => validatePsa({ ...psa, admissionConfiguration: { ...psa.admissionConfiguration, defaults: { ...psa.admissionConfiguration.defaults, enforce: 'strict' } } }), /defaults\.enforce 必须是 privileged \/ baseline \/ restricted/);
  assert.throws(() => validatePsa({ ...psa, admissionConfiguration: { ...psa.admissionConfiguration, defaults: { ...psa.admissionConfiguration.defaults, 'enforce-version': 'vNext' } } }), /defaults\.enforce-version 无法解析/);
  assert.throws(() => validatePsa({ ...psa, admissionConfiguration: { ...psa.admissionConfiguration, exemptions: null } }), /exemptions 必须是 JSON 对象/);
  assert.throws(() => validatePsa({ ...psa, admissionConfiguration: { ...psa.admissionConfiguration, exemptions: { ...psa.admissionConfiguration.exemptions, bogus: [] } } }), /exemptions 里不认识的字段：bogus/);
  assert.throws(() => validatePsa({ ...psa, admissionConfiguration: { ...psa.admissionConfiguration, exemptions: { usernames: 'x', runtimeClasses: [], namespaces: [] } } }), /exemptions\.usernames 必须是字符串数组/);
  assert.throws(() => validatePsa({ ...psa, admissionConfiguration: { ...psa.admissionConfiguration, exemptions: { usernames: [], runtimeClasses: [1], namespaces: [] } } }), /exemptions\.runtimeClasses 必须是字符串数组/);
});
