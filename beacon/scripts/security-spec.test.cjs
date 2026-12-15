// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

const assert = require('node:assert/strict');
const { cpSync, mkdtempSync, mkdirSync, readFileSync, writeFileSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join, resolve } = require('node:path');
const { spawnSync } = require('node:child_process');
const { test } = require('node:test');

test('offline Security provenance rejects proto/vector drift and mismatched revision', () => {
  const directory = mkdtempSync(join(tmpdir(), 'beacon-spec-check-'));
  const source = resolve(__dirname, '..');
  try {
    mkdirSync(join(directory, 'beacon/scripts'), { recursive: true });
    cpSync(join(source, 'security-spec'), join(directory, 'beacon/security-spec'), { recursive: true });
    cpSync(join(source, 'security-spec.properties'), join(directory, 'beacon/security-spec.properties'));
    cpSync(join(source, 'scripts/check-security-spec.cjs'), join(directory, 'beacon/scripts/check-security-spec.cjs'));
    const check = () => spawnSync(process.execPath, ['beacon/scripts/check-security-spec.cjs'], { cwd: directory, encoding: 'utf8' });
    assert.equal(check().status, 0);
    for (const path of ['proto/beacon/security/v1/finding.proto', 'test-vectors/security-wire-v1/finding-minimal/request.bin']) {
      const target = join(directory, 'beacon/security-spec', path);
      const original = readFileSync(target);
      writeFileSync(target, Buffer.concat([original, Buffer.from([0])]));
      assert.notEqual(check().status, 0);
      writeFileSync(target, original);
    }
    const properties = join(directory, 'beacon/security-spec.properties');
    writeFileSync(properties, readFileSync(properties, 'utf8').replace(/^revision=.*$/m, `revision=${'0'.repeat(40)}`));
    assert.notEqual(check().status, 0);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
