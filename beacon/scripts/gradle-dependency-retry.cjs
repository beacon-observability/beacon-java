// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

const { spawn } = require('node:child_process');

function rateLimitedResolution(output) {
  const statuses = [...output.matchAll(/Received status code (\d+) from server:/g)];
  const configuring = output.includes('Could not determine the dependencies of task ')
    || output.includes('Configuration cache state could not be cached:');
  return configuring
    && /Could not resolve all (?:dependencies|files) for configuration /.test(output)
    && statuses.length > 0 && statuses.every((match) => match[1] === '429')
    && output.includes('BUILD FAILED')
    && !output.includes('Execution failed for task ')
    && !/^> Task .* FAILED$/m.test(output);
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
    if (result.code !== 1 || result.signal || attempt === maxAttempts || !rateLimitedResolution(result.output)) {
      return result.code ?? 1;
    }
    // Stagger the final retry across partitions when an older cache lacks the test agent.
    const seconds = attempt < 3 ? attempt * 10 : 60 + Math.floor(Math.random() * 31);
    console.error(`Gradle dependency resolution received HTTP 429; retrying in ${seconds}s (attempt ${attempt + 1}/${maxAttempts}).`);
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
