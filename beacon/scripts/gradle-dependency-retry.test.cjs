// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

const assert = require('node:assert/strict');
const { mkdtempSync, writeFileSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { spawnSync } = require('node:child_process');
const { test } = require('node:test');
const { run } = require('./gradle-dependency-retry.cjs');

// The failure from PR #90, before any test task ran or JUnit report existed.
const rateLimited = `FAILURE: Build failed with an exception.
Could not determine the dependencies of task ':instrumentation:apache-dbcp-2.0:library:test'.
> Could not resolve all dependencies for configuration ':instrumentation:apache-dbcp-2.0:library:jacocoAgent'.
   > Could not resolve org.jacoco:org.jacoco.agent:0.8.16.
      > Could not GET 'https://repo.maven.apache.org/maven2/org/jacoco/org.jacoco.agent/0.8.16/org.jacoco.agent-0.8.16.pom'.
         > Received status code 429 from server: Too Many Requests
BUILD FAILED in 11s`;

// The discovery failure from PR #90 contains no HTTP status code.
const missingPlugin = `FAILURE: Build failed with an exception.
* What went wrong:
Plugin [id: 'org.graalvm.buildtools.native', version: '1.1.19', apply: false] was not found in any of the following sources:
- Plugin Repositories (could not resolve plugin artifact 'org.graalvm.buildtools.native:org.graalvm.buildtools.native.gradle.plugin:1.1.19')
  Searched in the following repositories:
    Gradle Central Plugin Repository
BUILD FAILED in 14s`;

test('partition discovery recovers a missing plugin marker without changing the partition or JDK', async () => {
  const args = ['listBeaconTestsInPartition', '-PtestPartition=2', '-PtestJavaVersion=8', '-PtestIndy=false'];
  const attempts = [];
  const delays = [];
  const code = await run(args, {
    execute: async (actual) => {
      attempts.push([...actual]);
      return attempts.length === 1
        ? { code: 1, output: missingPlugin }
        : { code: 0, output: 'BUILD SUCCESSFUL' };
    },
    wait: async (ms) => { delays.push(ms); },
  });
  assert.equal(code, 0);
  assert.deepEqual(attempts, [args, args]);
  assert.deepEqual(delays, [10000]);
});

test('persistent discovery failures remain failures and unrelated errors are not replayed', async () => {
  const discovery = 'listBeaconTestsInPartition';
  for (const [task, output, expected] of [
    [discovery, missingPlugin, 4],
    [':example:test', missingPlugin, 1],
    [discovery, missingPlugin.replace('could not resolve plugin artifact', 'invalid plugin'), 1],
    [discovery, missingPlugin.replace('BUILD FAILED in 14s', ''), 1],
    [discovery, missingPlugin + '\n> Task :example:test FAILED', 1],
    [discovery, missingPlugin + '\nReceived status code 403 from server: Forbidden', 1],
    [discovery, missingPlugin + "\nExecution failed for task ':example:compileJava'.", 1],
  ]) {
    let attempts = 0;
    const code = await run([task], {
      execute: async () => { attempts++; return { code: 1, output }; },
      wait: async () => {},
    });
    assert.equal(code, 1);
    assert.equal(attempts, expected);
  }
});

test('recovers the observed dependency 429 without changing partition arguments', async () => {
  const args = [':instrumentation:apache-dbcp-2.0:library:test', '-PtestJavaVersion=8', '-PtestIndy=false'];
  const attempts = [];
  const delays = [];
  const code = await run(args, {
    execute: async (actual) => {
      attempts.push([...actual]);
      return attempts.length === 1
        ? { code: 1, output: rateLimited }
        : { code: 0, output: 'BUILD SUCCESSFUL' };
    },
    wait: async (ms) => { delays.push(ms); },
  });
  assert.equal(code, 0);
  assert.deepEqual(attempts, [args, args]);
  assert.deepEqual(delays, [10000]);
});

test('Muzzle retries configuration-cache classpath 429s and retains its task', async () => {
  const output = `FAILURE: Build failed with an exception.
Configuration cache state could not be cached: field \`scalaClasspath\` of task \`:instrumentation:pekko:pekko-actor-1.0:javaagent:compileScala\`
> Could not resolve all files for configuration ':instrumentation:pekko:pekko-actor-1.0:javaagent:detachedConfiguration1'.
   > Could not download scala-compiler-2.12.18.jar
      > Received status code 429 from server: Too Many Requests
BUILD FAILED in 2m`;
  const attempts = [];
  const args = [':instrumentation:muzzle1'];
  const code = await run(args, {
    execute: async (actual) => {
      attempts.push([...actual]);
      return attempts.length === 1 ? { code: 1, output } : { code: 0, output: '' };
    },
    wait: async (ms) => assert.equal(ms, 10000),
  });
  assert.equal(code, 0);
  assert.deepEqual(attempts, [args, args]);
});

test('a cold cache can recover after the three consecutive 429s seen on JDK 17', async () => {
  const args = [':instrumentation:apache-dbcp-2.0:library:test', '-PtestJavaVersion=17', '-PtestIndy=true'];
  const attempts = [];
  const delays = [];
  const code = await run(args, {
    execute: async (actual) => {
      attempts.push([...actual]);
      return attempts.length <= 3
        ? { code: 1, output: rateLimited }
        : { code: 0, output: 'BUILD SUCCESSFUL' };
    },
    wait: async (ms) => { delays.push(ms); },
  });
  assert.equal(code, 0);
  assert.deepEqual(attempts, [args, args, args, args]);
  assert.equal(delays.length, 3);
  assert(delays[2] >= 60000 && delays[2] <= 90000);
});

test('persistent rate limits fail after four attempts with bounded backoff', async () => {
  let attempts = 0;
  const delays = [];
  const code = await run([':example:test'], {
    execute: async () => { attempts += 1; return { code: 1, output: rateLimited }; },
    wait: async (ms) => { delays.push(ms); },
  });
  assert.equal(code, 1);
  assert.equal(attempts, 4);
  assert.equal(delays.length, 3);
  assert.deepEqual(delays.slice(0, 2), [10000, 20000]);
  assert(delays[2] >= 60000 && delays[2] <= 90000);
});

test('compile errors, test failures, other statuses and incomplete diagnostics do not retry', async () => {
  for (const output of [
    "Execution failed for task ':example:compileJava'.\nerror: cannot find symbol",
    "> Task :example:test FAILED\nExecution failed for task ':example:test'.\nThere were failing tests.",
    `${rateLimited}\nExecution failed for task ':example:test'.`,
    `${rateLimited}\n> Task :example:test FAILED`,
    rateLimited.replace('status code 429', 'status code 404'),
    `${rateLimited}\nReceived status code 403 from server: Forbidden`,
    'Received status code 429 from server: Too Many Requests',
    'Configuration cache state could not be cached: serialization error\nBUILD FAILED',
    rateLimited.replace('Could not determine the dependencies of task ', 'Execution failed for task '),
    rateLimited.replace('BUILD FAILED in 11s', ''),
  ]) {
    let attempts = 0;
    const code = await run([':example:test'], {
      execute: async () => { attempts += 1; return { code: 1, output }; },
      wait: async () => { assert.fail('must not wait'); },
    });
    assert.equal(code, 1);
    assert.equal(attempts, 1);
  }
});

test('a successful invocation runs once and cancellation never retries', async () => {
  for (const result of [
    { code: 0, output: rateLimited },
    { code: 2, output: rateLimited },
    { code: null, signal: 'SIGTERM', output: rateLimited },
    { code: 130, output: rateLimited },
    { code: 143, output: rateLimited },
  ]) {
    let attempts = 0;
    const code = await run([':example:test'], {
      execute: async () => { attempts += 1; return result; },
      wait: async () => { assert.fail('must not wait'); },
    });
    assert.equal(code, result.code ?? 1);
    assert.equal(attempts, 1);
  }
});

test('the CLI forwards arguments and both streams and preserves the Gradle exit status', () => {
  const directory = mkdtempSync(join(tmpdir(), 'beacon-gradle-retry-'));
  try {
    writeFileSync(join(directory, 'gradlew'), `#!/usr/bin/env node
console.log(JSON.stringify(process.argv.slice(2)));
console.error('compiler failure');
process.exitCode = 7;
`, { mode: 0o755 });
    const args = [':example:test', '-PtestIndy=false'];
    const result = spawnSync(process.execPath, [join(__dirname, 'gradle-dependency-retry.cjs'), ...args], {
      cwd: directory, encoding: 'utf8',
    });
    assert.equal(result.status, 7);
    assert.deepEqual(JSON.parse(result.stdout), args);
    assert.match(result.stderr, /compiler failure/);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
