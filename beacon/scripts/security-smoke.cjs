// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const {
  existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync,
} = require('node:fs');
const { createServer, get } = require('node:http');
const { gunzipSync } = require('node:zlib');
const { tmpdir } = require('node:os');
const { join, resolve } = require('node:path');

const pause = (milliseconds) => new Promise((done) => setTimeout(done, milliseconds));

// Diagnostic files and decoded OTLP are compared as logical records. This wrapper
// is file/test-only: the actual wire Body is the compact event object directly.
function securityPayload(line) {
  const record = JSON.parse(line);
  const payload = JSON.parse(record.body);
  assert(!/[\r\n]/.test(record.body));
  for (const key of ['message', 'observed_at', 'occurrence_id', 'event_id', 'attributes']) {
    assert(!Object.hasOwn(payload, key), `Duplicate or wrapped Body field: ${key}`);
  }
  assert.equal(payload.schema_version, 2);
  assert.equal(record.attributes.source, payload.source);
  assert.equal(record.attributes['event.name'], payload.event_name);
  assert(BigInt(record.time_unix_nano) > 0n);
  assert(BigInt(record.time_unix_nano) <= 9223372036854775807n);
  if (payload.event_name === 'beacon.security.finding') {
    assert(!Object.hasOwn(payload, 'server_span_id'));
    assert(!Object.hasOwn(payload, 'current_span_id'));
    if (payload.span_id) assert.match(payload.span_id, /^[0-9a-f]{16}$/);
    assert.match(record.attributes.event_id, /^ev-/);
    // A test-side view for existing occurrence assertions, never transmitted.
    return { ...payload, occurrence_id: record.attributes.event_id };
  }
  assert.equal(payload.event_name, 'beacon.security.sbom.inventory');
  assert.match(record.attributes.event_id, /^inventory-[0-9a-f]{64}$/);
  return payload;
}

// Decode the dedicated Security protocol from actual packaged-agent requests.
function protobufFields(bytes) {
  const fields = new Map();
  let offset = 0;
  const varint = () => {
    let value = 0n;
    let shift = 0;
    let octet;
    do {
      assert(offset < bytes.length && shift < 70, 'Invalid protobuf varint');
      octet = bytes[offset++];
      value += BigInt(octet & 127) << BigInt(shift);
      shift += 7;
    } while (octet & 128);
    return value <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(value) : value;
  };
  while (offset < bytes.length) {
    const tag = varint();
    const number = Math.floor(tag / 8);
    const wire = tag & 7;
    let value;
    if (wire === 0) value = varint();
    else if (wire === 2) {
      const length = varint();
      assert(offset + length <= bytes.length, 'Invalid protobuf length');
      value = bytes.subarray(offset, offset + length);
      offset += length;
    } else if (wire === 5) {
      assert(offset + 4 <= bytes.length, 'Truncated protobuf fixed32');
      value = bytes.readUInt32LE(offset);
      offset += 4;
    } else if (wire === 1) {
      assert(offset + 8 <= bytes.length, 'Truncated protobuf fixed64');
      value = bytes.readBigUInt64LE(offset);
      offset += 8;
    } else throw new Error(`Unsupported protobuf wire type ${wire}`);
    if (!fields.has(number)) fields.set(number, []);
    fields.get(number).push(value);
  }
  return fields;
}

const text = (fields, number) => fields.get(number)?.[0]?.toString('utf8') || '';
const integer = (fields, number) => fields.get(number)?.[0] ?? 0;
const nested = (fields, number) => protobufFields(fields.get(number)?.[0] || Buffer.alloc(0));
const strings = (fields, number) => (fields.get(number) || []).map(value => value.toString('utf8'));
function object(fields, names) {
  return Object.fromEntries(names.map((name, index) => [name, text(fields, index + 1)]));
}
function component(bytes) {
  const fields = protobufFields(bytes);
  return { name: text(fields, 1), version: text(fields, 2),
    ...(fields.has(3) ? { hash: text(fields, 3) } : {}),
    ...(fields.has(4) ? { artifact_sha256: text(fields, 4) } : {}) };
}
function securityWire(bytes, path, tenant) {
  const request = protobufFields(bytes);
  const context = nested(request, 1);
  const producer = nested(context, 1);
  assert.equal(text(producer, 1), 'java');
  const resource = Object.fromEntries((nested(context, 2).get(1) || []).map(value => {
    const entry = protobufFields(value);
    return [text(entry, 1), text(nested(entry, 2), 1)];
  }));
  assert.equal(resource['service.name'], 'beacon-security-smoke');
  assert(!Object.hasOwn(resource, 'process.command_args'));
  assert(!Object.hasOwn(resource, 'process.command_line'));
  assert(!bytes.includes(Buffer.from('smoke-only-app-secret')));
  if (tenant !== 'default') assert.equal(resource['tenant.id'], tenant);
  assert.equal(text(nested(context, 3), 1), 'io.beacon.security');
  return (request.get(2) || []).map(bytes => {
    const fields = protobufFields(bytes);
    const finding = path === '/v1/security/findings';
    const time_unix_nano = BigInt(integer(fields, finding ? 2 : 3)).toString();
    assert(BigInt(time_unix_nano) > 0n);
    const attributes = { event_id: text(fields, 1),
      source: finding ? 'beacon_security' : 'beacon_security_sbom',
      'event.name': finding ? 'beacon.security.finding' : 'beacon.security.sbom.inventory',
      language_version: text(producer, 2) };
    let payload;
    if (finding) {
      assert(fields.has(8) && fields.has(10) && fields.has(14), 'Missing required message');
      const attack = object(nested(fields, 8), ['status', 'reason']);
      assert(['unknown', 'no_evidence', 'suspected'].includes(attack.status));
      const requestFields = nested(fields, 9);
      const trace = nested(fields, 12);
      const evidence = nested(fields, 13);
      const coverage = nested(fields, 14);
      payload = { schema_version: 2, source: attributes.source, event_name: attributes['event.name'],
        occurrence_id: attributes.event_id, instance_id: text(fields, 3), finding_id: text(fields, 4),
        fingerprint_version: integer(fields, 5), rule: text(fields, 6), precision: text(fields, 7),
        attack_evidence: attack,
        request: { method: text(requestFields, 1), route: text(requestFields, 2),
          ...(requestFields.has(3) ? { status_code: integer(requestFields, 3) } : {}),
          error_type: text(requestFields, 4) },
        sink: object(nested(fields, 10), ['function', 'role', 'location', 'operation', 'path_role', 'input_part']),
        ...(fields.has(11) ? { component: component(fields.get(11)[0]) } : {}),
        ...(text(trace, 1) ? { trace_id: text(trace, 1), trace_flags: integer(trace, 3) } : {}),
        ...(text(trace, 2) ? { span_id: text(trace, 2) } : {}),
        sources: (evidence.get(1) || []).map(value => {
          const source = protobufFields(value);
          return { ...object(source, ['id', 'type', 'name', 'location', 'value_type']),
            ...(source.has(6) ? { value_length: integer(source, 6) } : {}) };
        }),
        propagation: (evidence.get(2) || []).map(value => {
          const step = protobufFields(value);
          return { id: integer(step, 1), ...(step.has(2) ? { parent_id: integer(step, 2) } : {}),
            source_id: text(step, 3), operation: text(step, 4), location: text(step, 5) };
        }),
        ranges: (evidence.get(3) || []).map(value => {
          const range = protobufFields(value);
          return { source_id: text(range, 1), start: integer(range, 2),
            ...(range.has(3) ? { end: integer(range, 3) } : {}), exact: !!integer(range, 4), unit: text(range, 5) };
        }),
        stack: strings(evidence, 4), evidence_sampled: !!integer(coverage, 1),
        evidence_sample_reason: text(coverage, 2), collection_complete: !!integer(coverage, 3),
        coverage_gaps: strings(coverage, 4), truncated: !!integer(coverage, 5), truncation_reason: text(coverage, 6) };
    } else {
      assert(text(fields, 2), 'Missing SBOM collection_id');
      assert.match(text(fields, 10), /^[0-9a-f]{64}$/);
      assert.equal(fields.has(7), fields.has(8));
      const dependencies = (fields.get(9) || []).map(component);
      payload = { schema_version: 2, source: attributes.source, event_name: attributes['event.name'],
        instance_id: text(fields, 4), dependencies };
    }
    return { time_unix_nano, attributes, payload, body: JSON.stringify(payload) };
  });
}
function logicalFinding(payload) {
  const selected = Object.fromEntries(['occurrence_id', 'instance_id', 'finding_id', 'fingerprint_version',
    'rule', 'precision', 'attack_evidence', 'request', 'sink', 'component', 'trace_id', 'span_id',
    'trace_flags', 'sources', 'propagation', 'ranges', 'stack', 'evidence_sample_reason', 'coverage_gaps',
    'truncation_reason'].filter(key => Object.hasOwn(payload, key)).map(key => [key, payload[key]]));
  for (const key of ['evidence_sampled', 'collection_complete', 'truncated']) selected[key] = !!payload[key];
  const compact = value => Array.isArray(value) ? value.map(compact) :
    value && typeof value === 'object' ? Object.fromEntries(Object.entries(value)
      .filter(([, child]) => child !== null && child !== '' && !(Array.isArray(child) && !child.length))
      .map(([key, child]) => [key, compact(child)])) : value;
  return compact(selected);
}


async function within(promise, timeout, message) {
  let timer;
  try {
    return await Promise.race([
      promise,
      new Promise((resolveValue, reject) => {
        timer = setTimeout(() => reject(new Error(message)), timeout);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

async function eventually(action, description, timeout = 30000) {
  const deadline = Date.now() + timeout;
  let lastError;
  while (Date.now() < deadline) {
    try {
      return await action();
    } catch (error) {
      lastError = error;
      await pause(200);
    }
  }
  throw new Error(`Timed out waiting for ${description}`, { cause: lastError });
}

async function request(port, path) {
  return new Promise((resolveRequest, reject) => {
    const call = get({ host: '127.0.0.1', port, path }, (response) => {
      const chunks = [];
      response.on('data', (chunk) => chunks.push(chunk));
      response.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8');
        if (response.statusCode !== 200) {
          reject(new Error(`${path} returned ${response.statusCode}: ${body}`));
          return;
        }
        try {
          resolveRequest(JSON.parse(body));
        } catch (error) {
          reject(new Error(`${path} did not return JSON: ${body}`, { cause: error }));
        }
      });
    });
    call.setTimeout(5000, () => call.destroy(new Error(`${path} timed out`)));
    call.on('error', reject);
  });
}

async function stop(child) {
  if (child.exitCode !== null || child.signalCode !== null) return;
  const exited = new Promise((done) => child.once('exit', done));
  child.kill('SIGTERM');
  try {
    await within(exited, 10000, 'Fixture shutdown timed out');
  } catch {
    if (child.exitCode === null && child.signalCode === null) {
      child.kill('SIGKILL');
      await exited;
    }
  }
}

async function verify(includeNoEvidence, tenant = 'default') {
  assert(process.argv[2] && process.argv[3],
    'Usage: node beacon/scripts/security-smoke.cjs <agent.jar> <fixture.jar>');
  const agent = resolve(process.argv[2]);
  const fixture = resolve(process.argv[3]);
  assert(existsSync(agent), `Missing agent: ${agent}`);
  assert(existsSync(fixture), `Missing fixture: ${fixture}`);

  const directory = mkdtempSync(join(tmpdir(), 'beacon-security-smoke-'));
  const output = join(directory, 'output');
  const java = process.env.JAVA_HOME ? join(process.env.JAVA_HOME, 'bin', 'java') : 'java';
  if (process.env.JAVA_HOME) assert(existsSync(java), `Missing Java launcher: ${java}`);

  const exportEnvironment = { ...process.env };
  delete exportEnvironment.BEACON_SECURITY_EXPORT_NO_EVIDENCE_ENABLED;
  if (includeNoEvidence) exportEnvironment.BEACON_SECURITY_EXPORT_NO_EVIDENCE_ENABLED = 'true';

  let application;
  const received = [];
  const receiverErrors = [];
  const receiver = createServer((call, response) => {
    if (!['/v1/security/findings', '/v1/security/sbom/snapshots'].includes(call.url) || call.method !== 'POST') {
      response.writeHead(404).end();
      return;
    }
    const chunks = [];
    call.on('data', (chunk) => chunks.push(chunk));
    call.on('end', () => {
      try {
        assert.equal(call.headers['content-type'], 'application/x-protobuf');
        let bytes = Buffer.concat(chunks);
        if (call.headers['content-encoding'] === 'gzip') bytes = gunzipSync(bytes);
        received.push(...securityWire(bytes, call.url, tenant));
        response.writeHead(200, { 'Content-Type': 'application/x-protobuf' }).end();
      } catch (error) {
        receiverErrors.push(error);
        response.writeHead(500).end();
      }
    });
  });
  let completed = false;
  try {
    await new Promise((done, reject) => {
      receiver.once('error', reject);
      receiver.listen(0, '127.0.0.1', done);
    });
    let startup = '';
    let settlePort;
    let rejectPort;
    const portReady = new Promise((resolvePort, rejectStartup) => {
      settlePort = resolvePort;
      rejectPort = rejectStartup;
    });
    application = spawn(java, [
      `-javaagent:${agent}`,
      '-Dotel.service.name=beacon-security-smoke',
      '-Dotel.traces.exporter=none',
      '-Dotel.metrics.exporter=none',
      '-Dotel.logs.exporter=none',
      '-Dbeacon.security.exporter.mode=http',
      '-Dbeacon.security.exporter.batch.flush_interval_ms=100',
      `-Dbeacon.security.exporter.endpoint=http://127.0.0.1:${receiver.address().port}`,
      `-Dotel.resource.attributes=${tenant === 'default' ? '' : `tenant.id=${tenant}`}`,
      '-jar', fixture,
      '--server.port=0',
      '--app-api-key=smoke-only-app-secret',
    ], {
      env: {
        ...exportEnvironment,
        BEACON_SECURITY_ENABLED: 'true',
        BEACON_SECURITY_ANALYSIS_SQL_DIALECT: 'ansi',
        BEACON_SECURITY_LOCAL_OUTPUT_ENABLED: 'true',
        BEACON_SECURITY_SBOM_REFRESH_SECONDS: '1',
        BEACON_SECURITY_OUTPUT: output,
        BEACON_SECURITY_EVIDENCE_FILE: join(output, 'evidence.jsonl'),
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const inspectStartup = (chunk, stream) => {
      stream.write(chunk);
      startup += chunk.toString('utf8');
      const match = startup.match(/Tomcat started on port\(s\): (\d+)/);
      if (match) settlePort(Number(match[1]));
    };
    application.stdout.on('data', (chunk) => inspectStartup(chunk, process.stdout));
    application.stderr.on('data', (chunk) => inspectStartup(chunk, process.stderr));
    application.once('error', rejectPort);
    application.once('exit', (code, signal) => {
      rejectPort(new Error(`Fixture exited before startup with ${code}, signal ${signal}`));
    });

    const port = await within(portReady, 45000, 'Fixture startup timed out');
    // Tomcat starts before this fixture's CommandLineRunner finishes creating its H2 schema.
    await pause(1000);
    assert.deepEqual(await request(port, '/health'), { status: 'ok' });
    assert.equal(
      (await eventually(
        () => request(port, '/api/sql/constant'),
        'fixture database initialization',
      )).operation,
      'constant-sql',
    );
    for (const value of ['guest', 'alice', "' OR '1'='1", 'guest']) {
      assert.equal((await request(port, `/api/sql?value=${encodeURIComponent(value)}`)).operation,
        'dynamic-sql');
    }
    assert.equal(
      (await request(port, '/api/sql/parameterized?value=guest')).operation,
      'parameterized-sql',
    );
    const findings = await eventually(() => {
      const value = JSON.parse(readFileSync(join(output, 'findings.json'), 'utf8'));
      assert.equal(value.findings.length, 1);
      assert.equal(value.findings[0].occurrences, 4);
      return value;
    }, 'one dynamic-SQL finding and no prepared-statement finding');
    const finding = findings.findings[0];
    assert.equal(findings.schema_version, 2);
    assert.equal(findings.source, 'beacon_security');
    assert.equal(findings.identity.service['service.name'], 'beacon-security-smoke');
    assert.equal(finding.rule, 'sql_injection');
    assert.deepEqual(finding.attack_evidence_counts, { unknown: 0, no_evidence: 3, suspected: 1 });
    assert.equal(finding.representative.attack_evidence.status, 'suspected');
    assert.equal(finding.representative.attack_evidence.outcome, 'not_assessed');
    assert.equal(finding.request.route, '/api/sql');
    assert.equal(finding.representative.event_name, 'beacon.security.finding');
    assert.equal(finding.representative.fingerprint_version, 1);
    assert.equal(finding.representative.instance_id, findings.identity.instance_id);
    assert.ok(findings.identity.instance_id);
    assert.ok(!Object.hasOwn(findings.identity, 'application_id'));
    assert.ok(!Object.hasOwn(finding.representative, 'application_id'));
    assert.ok(!Object.hasOwn(finding.representative, 'evidence_id'));
    assert.ok(!Object.hasOwn(finding.representative, 'occurrences_total'));
    if (finding.representative.component) {
      assert.ok(finding.representative.component.name);
      assert.ok(!Object.hasOwn(finding.representative.component, 'revision'));
    }

    const health = JSON.parse(readFileSync(join(output, 'health.json'), 'utf8'));
    assert.equal(health.collection_status, 'enabled');
    assert.equal(health.effective, true);
    assert.equal(health.delivery_loss, 0);
    assert.notEqual(health.version, 'development');
    await eventually(() => {
      const sbom = JSON.parse(readFileSync(join(output, 'application.cdx.json'), 'utf8'));
      assert.equal(sbom.bomFormat, 'CycloneDX');
      assert.ok(sbom.components.length > 0, 'Runtime SBOM must contain observed components');
    }, 'asynchronously collected runtime SBOM');

    assert.equal((await request(port,
      `/api/sql/dynamic-prepared?value=${encodeURIComponent("' OR '1'='1")}`)).operation,
    'dynamic-prepared-sql');
    const evidence = await eventually(() => {
      const records = readFileSync(join(output, 'evidence.jsonl'), 'utf8')
        .trim().split('\n').map((line) => securityPayload(line));
      assert.equal(records.filter((event) => event.event_name === 'beacon.security.finding').length, includeNoEvidence ? 5 : 2);
      return records;
    }, 'request occurrences matching the export policy');
    const prepared = evidence.find((event) => event.event_name === 'beacon.security.finding'
      && event.request.route === '/api/sql/dynamic-prepared');
    assert.equal(prepared.attack_evidence.status, 'suspected');
    assert.ok(!Object.hasOwn(prepared.attack_evidence, 'outcome'));
    const occurrences = evidence.filter((event) => event.event_name === 'beacon.security.finding'
      && event.request.route === '/api/sql');
    const expectedOccurrences = includeNoEvidence ? 4 : 1;
    assert.equal(occurrences.length, expectedOccurrences);
    assert.equal(new Set(occurrences.map((event) => event.finding_id)).size, 1);
    assert.equal(new Set(occurrences.map((event) => event.occurrence_id)).size, expectedOccurrences);
    assert.equal(new Set(occurrences.map((event) => event.trace_id)).size, expectedOccurrences);
    assert(occurrences.every((event) => /^[0-9a-f]{32}$/.test(event.trace_id)));
    // Priority lanes deliberately permit delivery order to differ from request order.
    const ordinary = occurrences.filter((event) => event.attack_evidence.status === 'no_evidence');
    const attacks = occurrences.filter((event) => event.attack_evidence.status === 'suspected');
    assert.equal(ordinary.length, includeNoEvidence ? 3 : 0);
    assert.equal(ordinary.filter((event) => event.evidence_sampled).length, includeNoEvidence ? 1 : 0);
    assert.equal(attacks.length, 1);
    assert.equal(attacks[0].evidence_sampled, true);
    assert(occurrences.every((event) => !Object.hasOwn(event, 'execution_observation')));
    for (const route of ['file', 'lines']) {
      await request(port, `/api/coverage/${route}?name=sample.txt`);
    }
    await request(port, `/api/coverage/https?target=${encodeURIComponent('https://fixture.invalid/path')}`);
    const attackValue = encodeURIComponent("' OR '1'='1");
    await request(port, `/api/coverage/batch?value=${attackValue}`);
    await request(port, `/api/coverage/large-update?value=${attackValue}`);
    await request(port, '/api/coverage/cleared-batch?value=guest');
    await request(port, '/api/coverage/prepared-batch?value=guest');
    await request(port, '/api/coverage/async-timeout');
    await eventually(() => {
      const records = readFileSync(join(output, 'evidence.jsonl'), 'utf8')
        .trim().split('\n').map((line) => securityPayload(line));
      const covered = records.filter((event) => event.event_name === 'beacon.security.finding');
      for (const [route, rule] of [['file', 'path_traversal'], ['lines', 'path_traversal'],
        ['https', 'ssrf'], ['batch', 'sql_injection'], ['large-update', 'sql_injection']]) {
        assert(covered.some((event) => event.request.route === `/api/coverage/${route}` && event.rule === rule),
          `Missing coverage for ${route}`);
      }
      assert(!covered.some((event) => ['/api/coverage/cleared-batch', '/api/coverage/prepared-batch'].includes(event.request.route)),
        'Cleared batches and fixed parameter binding must not produce findings');
      const current = JSON.parse(readFileSync(join(output, 'health.json'), 'utf8'));
      assert.equal(current.active_requests, 0, 'HTTP async timeout must release its request lease');
    }, 'file, HTTPS, batch, large update, and async lifecycle coverage');
    await eventually(() => {
      assert.deepEqual(receiverErrors, []);
      const onlineFindings = received.filter(({ payload }) => payload.event_name === 'beacon.security.finding');
      const inventory = received.filter(({ payload }) => payload.event_name === 'beacon.security.sbom.inventory');
      assert(inventory.some(({ payload }) => payload.dependencies.length > 0));
      for (const record of evidence) {
        const online = onlineFindings.find(({ payload }) => payload.occurrence_id === record.occurrence_id);
        assert(online, `Missing Security wire occurrence ${record.occurrence_id}`);
        assert.deepEqual(logicalFinding(online.payload), logicalFinding(record));
      }
      if (!includeNoEvidence) {
        assert(onlineFindings.every(({ payload }) => payload.attack_evidence.status !== 'no_evidence'));
      }
      const jsonl = readFileSync(join(output, 'evidence.jsonl'), 'utf8').trim().split('\n').map(JSON.parse);
      for (const diagnostic of jsonl) {
        const online = onlineFindings.find(r => r.attributes.event_id === diagnostic.attributes.event_id);
        assert(online, 'Missing Security wire occurrence for diagnostic record');
        assert.deepEqual(logicalFinding({ ...JSON.parse(diagnostic.body), occurrence_id: diagnostic.attributes.event_id }), logicalFinding(online.payload));
        assert.equal(diagnostic.time_unix_nano, online.time_unix_nano);
        assert.deepEqual(diagnostic.attributes, online.attributes);
      }
    }, 'dedicated HTTP/protobuf findings with OTel Logs disabled, dependency inventory, and matching diagnostic metadata');
    assert(startup.includes('BEACON_WIRE_APP_DEPENDENCIES_OK'), 'Application protobuf/gRPC isolation check did not run');
    if (process.env.BEACON_SECURITY_SMOKE_CAPTURE) {
      const mode = includeNoEvidence ? 'enabled' : 'default';
      writeFileSync(`${process.env.BEACON_SECURITY_SMOKE_CAPTURE}-${mode}.jsonl`,
        `${received.map(({ time_unix_nano, body, attributes }) => JSON.stringify({ time_unix_nano, body, attributes })).join('\n')}\n`);
    }
    completed = true;
    console.log(`PASS: per-request correlation, evidence upgrades, ordinary SQL classification, parameter binding, and runtime SBOM (no-evidence export: ${includeNoEvidence ? 'enabled' : 'default-disabled'}).`);
  } finally {
    if (application) await stop(application);
    await new Promise((done) => receiver.close(done));
    if (!completed) console.error(`Security smoke output: ${directory}`);
    else rmSync(directory, { recursive: true, force: true });
  }
}

async function main() {
  await verify(false);
  await verify(true, 'smoke-tenant');
}

main().catch((error) => { console.error(error); process.exitCode = 1; });
