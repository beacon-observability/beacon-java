// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Offline source/protocol provenance check. Generation itself is performed by
// the pinned protoc and gRPC Gradle tasks, never by a sibling language SDK.
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { readFileSync, readdirSync } = require('node:fs');
const { join, resolve, relative } = require('node:path');

const root = resolve(__dirname, '../..');
const vendor = join(root, 'beacon/security-spec');
const provenance = JSON.parse(readFileSync(join(vendor, 'provenance.json'), 'utf8'));
const properties = Object.fromEntries(readFileSync(join(root, 'beacon/security-spec.properties'), 'utf8')
  .trim().split('\n').filter((line) => line && !line.startsWith('#')).map((line) => {
    const equal = line.indexOf('=');
    return [line.slice(0, equal), line.slice(equal + 1)];
  }));
assert.equal(provenance.repository, properties.repository);
assert.equal(provenance.revision, properties.revision);
assert.match(properties.revision, /^[0-9a-f]{40}$/);
assert.equal(properties.wireProfile, 'beacon-security-proto-v1');
const files = [];
function visit(directory) {
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) visit(path);
    else if (path !== join(vendor, 'provenance.json')) files.push(relative(vendor, path));
  }
}
visit(vendor);
assert.deepEqual(files.sort(), Object.keys(provenance.files).sort());
for (const [path, expected] of Object.entries(provenance.files)) {
  assert.equal(createHash('sha256').update(readFileSync(join(vendor, path))).digest('hex'), expected, path);
}
console.log(`PASS: pinned Security spec ${properties.revision}, ${files.length} source/vector digests.`);
