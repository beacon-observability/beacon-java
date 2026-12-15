// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

const { spawn } = require('node:child_process');

function retryReason(args, output) {
  if (!output.includes('BUILD FAILED') || output.includes('Execution failed for task ')
      || /^> Task .* FAILED$/m.test(output)) {
    return null;
  }
  const statuses = [...output.matchAll(/Received status code (\d+) from server:/g)];
  if (statuses.some((match) => match[1] !== '429')) return null;

  // Plugin Portal resolution can fail before Gradle constructs the partition
  // task graph, without exposing an HTTP status. Only retry marker lookup.
  if (args[0] === 'listBeaconTestsInPartition'
      && /^Plugin \[id: '[^']+', version: '[^']+'[^\]]*\] was not found/m.test(output)
      && output.includes('Plugin Repositories (could not resolve plugin artifact ')
      && output.includes('Gradle Central Plugin Repository')) {
    return 'Gradle plugin marker resolution failed during test discovery';
  }

  const configuring = output.includes('Could not determine the dependencies of task ')
    || output.includes('Configuration cache state could not be cached:');
  if (configuring && statuses.length > 0
      && /Could not resolve all (?:dependencies|files) for configuration /.test(output)) {
    return 'Gradle dependency resolution received HTTP 429';
  }
  return null;
}

function executeGradle(args) {
  return new Promise((resolve, reject) => {
    const child = spawn('./gradlew', args, { stdio: ['inherit', 'pipe', 'pipe'] });
    let output = '';
    const forward = (stream) => (chunk) => {
      stream.write(chunk);
      output = (output + chunk.toString('utf8')).slice(-65536);
    };
    child.stdout.on('data', forward(process.stdout));
    child.stderr.on('data', forward(process.stderr));
    child.once('error', reject);
    child.once('close', (code, signal) => resolve({ code, signal, output }));
  });
}

async function run(args, { execute = executeGradle, wait = (ms) => new Promise((done) => setTimeout(done, ms)) } = {}) {
  const maxAttempts = 4;
  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    const result = await execute(args);
    if (result.code !== 1 || result.signal || attempt === maxAttempts) {
      return result.code ?? 1;
    }
    const reason = retryReason(args, result.output);
    if (!reason) return result.code;
    // Stagger the final retry across partitions to reduce concurrent lookups.
    const seconds = attempt < 3 ? attempt * 10 : 60 + Math.floor(Math.random() * 31);
    console.error(`${reason}; retrying in ${seconds}s (attempt ${attempt + 1}/${maxAttempts}).`);
    await wait(seconds * 1000);
  }
}

if (require.main === module) {
  run(process.argv.slice(2)).then((code) => { process.exitCode = code; }).catch((error) => {
    console.error(error.message);
    process.exitCode = 1;
  });
}

module.exports = { run };
