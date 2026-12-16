import test from 'node:test';
import assert from 'node:assert/strict';
import {
  LEVELS, LATEST_VERSION, SUPPORTED_VERSIONS, ADMISSION_CONFIG_API_VERSION,
  BASELINE_CAPABILITIES, RESTRICTED_ADD_CAPABILITIES, RESTRICTED_VOLUME_TYPES, VOLUME_TYPES,
  SELINUX_TYPES, SELINUX_TYPES_SINCE_1_31, SAFE_SYSCTLS, CHECK_GATES, LINUX_ONLY_CHECKS, PROBE_NAMES, LIFECYCLE_HOOKS,
  isPlainObject, isStringArray, isNonEmptyString, parseVersion, versionAtLeast, versionLessThan, normalizeVersion,
  isKnownLevel, isBaselineCapability, isRestrictedVolumeType, allowedSeLinuxTypes, allowedSysctls,
} from '../src/pss.mjs';

test('pss：LEVELS / LATEST_VERSION / SUPPORTED_VERSIONS / ADMISSION_CONFIG_API_VERSION 固定', () => {
  assert.deepEqual(LEVELS, ['privileged', 'baseline', 'restricted']);
  assert.equal(LATEST_VERSION, 'v1.34');
  assert.deepEqual(SUPPORTED_VERSIONS, ['v1.22', 'v1.33', 'v1.34']);
  assert.equal(ADMISSION_CONFIG_API_VERSION, 'pod-security.admission.config.k8s.io/v1');
});

test('pss：BASELINE_CAPABILITIES 13 项与 RESTRICTED_ADD_CAPABILITIES / RESTRICTED_VOLUME_TYPES / VOLUME_TYPES', () => {
  assert.deepEqual(BASELINE_CAPABILITIES, [
    'AUDIT_WRITE', 'CHOWN', 'DAC_OVERRIDE', 'FOWNER', 'FSETID', 'KILL', 'MKNOD',
    'NET_BIND_SERVICE', 'SETFCAP', 'SETGID', 'SETPCAP', 'SETUID', 'SYS_CHROOT',
  ]);
  assert.equal(BASELINE_CAPABILITIES.length, 13);
  assert.deepEqual(RESTRICTED_ADD_CAPABILITIES, ['NET_BIND_SERVICE']);
  assert.deepEqual(RESTRICTED_VOLUME_TYPES, [
    'configMap', 'csi', 'downwardAPI', 'emptyDir', 'ephemeral', 'persistentVolumeClaim', 'projected', 'secret',
  ]);
  assert.deepEqual(VOLUME_TYPES, [...RESTRICTED_VOLUME_TYPES, 'hostPath']);
  assert.equal(VOLUME_TYPES.length, 9);
});

test('pss：SELINUX_TYPES 与 SAFE_SYSCTLS 按版本分批', () => {
  assert.deepEqual(SELINUX_TYPES, ['container_t', 'container_init_t', 'container_kvm_t']);
  assert.deepEqual(SELINUX_TYPES_SINCE_1_31, ['container_engine_t']);
  assert.equal(SAFE_SYSCTLS.length, 12);
  const bySince = {};
  for (const s of SAFE_SYSCTLS) bySince[String(s.since)] = (bySince[String(s.since)] ?? 0) + 1;
  assert.deepEqual(bySince, { null: 5, 'v1.27': 1, 'v1.29': 4, 'v1.32': 2 });
  const tcpRmem = SAFE_SYSCTLS.find((s) => s.name === 'net.ipv4.tcp_rmem');
  assert.equal(tcpRmem.since, 'v1.32');
  assert.equal(SAFE_SYSCTLS.find((s) => s.name === 'net.ipv4.tcp_keepalive_time').since, 'v1.29');
  assert.equal(SAFE_SYSCTLS.find((s) => s.name === 'net.ipv4.ip_local_reserved_ports').since, 'v1.27');
  assert.equal(SAFE_SYSCTLS.find((s) => s.name === 'kernel.shm_rmid_forced').since, null);
});

test('pss：CHECK_GATES 18 项与版本门槛，LINUX_ONLY_CHECKS 三项', () => {
  assert.equal(Object.keys(CHECK_GATES).length, 18);
  assert.deepEqual(Object.keys(CHECK_GATES), [
    'baseline/host-process', 'baseline/host-namespaces', 'baseline/privileged-containers', 'baseline/capabilities',
    'baseline/hostpath-volumes', 'baseline/host-ports', 'baseline/host-probes', 'baseline/apparmor',
    'baseline/selinux', 'baseline/proc-mount', 'baseline/seccomp', 'baseline/sysctls',
    'restricted/volume-types', 'restricted/allow-privilege-escalation', 'restricted/run-as-non-root',
    'restricted/run-as-non-root-user', 'restricted/seccomp', 'restricted/capabilities',
  ]);
  assert.equal(CHECK_GATES['baseline/host-probes'], 'v1.34');
  assert.equal(CHECK_GATES['restricted/run-as-non-root-user'], 'v1.23');
  const gated = Object.entries(CHECK_GATES).filter(([, v]) => v !== null);
  assert.deepEqual(gated, [['baseline/host-probes', 'v1.34'], ['restricted/run-as-non-root-user', 'v1.23']]);
  assert.deepEqual(LINUX_ONLY_CHECKS, [
    'restricted/allow-privilege-escalation', 'restricted/seccomp', 'restricted/capabilities',
  ]);
  assert.deepEqual(PROBE_NAMES, ['livenessProbe', 'readinessProbe', 'startupProbe']);
  assert.deepEqual(LIFECYCLE_HOOKS, ['postStart', 'preStop']);
});

test('pss：isPlainObject / isStringArray / isNonEmptyString', () => {
  assert.equal(isPlainObject({}), true);
  assert.equal(isPlainObject({ a: 1 }), true);
  assert.equal(isPlainObject(null), false);
  assert.equal(isPlainObject([]), false);
  assert.equal(isPlainObject('x'), false);
  assert.equal(isPlainObject(1), false);
  assert.equal(isStringArray([]), true);
  assert.equal(isStringArray(['a', 'b']), true);
  assert.equal(isStringArray(['a', 1]), false);
  assert.equal(isStringArray('a'), false);
  assert.equal(isStringArray(null), false);
  assert.equal(isNonEmptyString('a'), true);
  assert.equal(isNonEmptyString(''), false);
  assert.equal(isNonEmptyString(null), false);
  assert.equal(isNonEmptyString(1), false);
});

test('pss：parseVersion / versionAtLeast / versionLessThan / normalizeVersion', () => {
  assert.deepEqual(parseVersion('v1.34'), { major: 1, minor: 34 });
  assert.deepEqual(parseVersion('v2.0'), { major: 2, minor: 0 });
  assert.equal(parseVersion('latest'), null);
  assert.equal(parseVersion('1.34'), null);
  assert.equal(parseVersion(134), null);
  assert.equal(versionAtLeast('v1.34', 'v1.34'), true);
  assert.equal(versionAtLeast('v1.34', 'v1.33'), true);
  assert.equal(versionAtLeast('v1.33', 'v1.34'), false);
  assert.equal(versionAtLeast('v2.0', 'v1.99'), true);
  assert.equal(versionAtLeast('v1.99', 'v2.0'), false);
  assert.equal(versionAtLeast('latest', 'v1.34'), false);
  assert.equal(versionLessThan('v1.33', 'v1.34'), true);
  assert.equal(versionLessThan('v1.34', 'v1.34'), false);
  assert.equal(versionLessThan('v1.34', 'v1.33'), false);
  assert.equal(versionLessThan('v1.22', 'v1.23'), true);
  assert.equal(normalizeVersion('latest'), 'v1.34');
  assert.equal(normalizeVersion('v1.22'), 'v1.22');
  assert.equal(normalizeVersion('v1.34'), 'v1.34');
  assert.equal(normalizeVersion('nope'), null);
  assert.equal(normalizeVersion(undefined), null);
});

test('pss：isKnownLevel / isBaselineCapability / isRestrictedVolumeType / allowedSeLinuxTypes / allowedSysctls', () => {
  assert.equal(isKnownLevel('restricted'), true);
  assert.equal(isKnownLevel('baseline'), true);
  assert.equal(isKnownLevel('privileged'), true);
  assert.equal(isKnownLevel('strict'), false);
  assert.equal(isBaselineCapability('NET_BIND_SERVICE'), true);
  assert.equal(isBaselineCapability('SYS_ADMIN'), false);
  assert.equal(isRestrictedVolumeType('emptyDir'), true);
  assert.equal(isRestrictedVolumeType('secret'), true);
  assert.equal(isRestrictedVolumeType('hostPath'), false);

  assert.deepEqual(allowedSeLinuxTypes('v1.30'), ['container_t', 'container_init_t', 'container_kvm_t']);
  assert.deepEqual(allowedSeLinuxTypes('v1.31'), ['container_t', 'container_init_t', 'container_kvm_t', 'container_engine_t']);
  assert.deepEqual(allowedSeLinuxTypes('v1.34'), ['container_t', 'container_init_t', 'container_kvm_t', 'container_engine_t']);
  assert.deepEqual(allowedSeLinuxTypes('v1.22'), ['container_t', 'container_init_t', 'container_kvm_t']);

  const v122 = allowedSysctls('v1.22');
  assert.equal(v122.length, 5);
  assert.ok(v122.includes('kernel.shm_rmid_forced'));
  assert.ok(!v122.includes('net.ipv4.ip_local_reserved_ports'));
  assert.ok(!v122.includes('net.ipv4.tcp_rmem'));
  const v127 = allowedSysctls('v1.27');
  assert.equal(v127.length, 6);
  assert.ok(v127.includes('net.ipv4.ip_local_reserved_ports'));
  assert.ok(!v127.includes('net.ipv4.tcp_keepalive_time'));
  const v129 = allowedSysctls('v1.29');
  assert.equal(v129.length, 10);
  assert.ok(v129.includes('net.ipv4.tcp_fin_timeout'));
  assert.ok(!v129.includes('net.ipv4.tcp_rmem'));
  const v132 = allowedSysctls('v1.32');
  assert.equal(v132.length, 12);
  assert.ok(v132.includes('net.ipv4.tcp_rmem'));
  assert.ok(v132.includes('net.ipv4.tcp_wmem'));
  assert.equal(allowedSysctls('v1.34').length, 12);
});
