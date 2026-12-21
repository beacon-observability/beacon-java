# JDBC database monitoring context propagation

The Beacon Java agent can include service identity and trace context in outbound SQL.
It implements the [Phase 1 SQL comment contract](https://github.com/beacon-observability/beacon-spec/blob/96826568a93065c906321b1726124d141a2bcf5f/spec/trace-dbm-context-propagation.md)
in the synchronous JDBC instrumentation.

## Configuration

Set the options before process startup and restart the JVM to change them.

| Environment variable | JVM system property | Values and default |
| --- | --- | --- |
| `BEACON_DBM_PROPAGATION_MODE` | `beacon.dbm.propagation.mode` | `disabled` (default), `service`, `full` |
| `BEACON_DBM_ALWAYS_APPEND_SQL_COMMENT` | `beacon.dbm.always-append-sql-comment` | `false` (default), `true` |

For each option the first nonblank value wins, with JVM properties taking priority over
environment variables. Values are case-insensitive and ignore surrounding ASCII whitespace.
An invalid selection causes one startup warning per invalid option and uses its default.
Explicit Beacon settings override experimental JDBC SQLCommenter settings. Leaving both
unset preserves upstream behavior. Set the mode to `disabled` and restart to restore
unaltered SQL even when upstream SQLCommenter is enabled.

```sh
export OTEL_SERVICE_NAME=orders
export OTEL_RESOURCE_ATTRIBUTES=deployment.environment.name=prod,service.version=1.0.0
export BEACON_SERVICE_MAPPING=postgresql=orders-db
export BEACON_DBM_PROPAGATION_MODE=full
java -javaagent:/path/to/beacon-javaagent.jar -jar app.jar
```

In `service` mode the agent uses the startup Resource and available JDBC metadata.
It omits blank fields and percent-encodes values as UTF-8. The seven eligible fields are
`db.namespace`, [`db.system.alias`](TRACE-DB-COMPONENT-ALIAS.md), `db.system.name`,
`deployment.environment.name`, `server.address`, `service.name` and `service.version`.
The environment falls back to `deployment.environment`.

In `full` mode eligible direct calls also include `traceparent` from the new database
CLIENT span, including root spans. A valid unsampled context carries its actual flags
(typically `00`) and the backend may have no matching trace. The agent preserves the
full W3C flags byte. Sampled spans can carry `03` when the SDK also sets the random
trace ID flag. Check the low bit for the sampling decision. Without a valid database
span only static attribution is possible. JDBC instrumentation must remain active.

**Privacy:** SQL comments are visible in database logs, slow query logs, session views
and digest tables. Keep sensitive data out of Resource fields and aliases. The agent
does not include bind values, SQL literals or credentials in the comment. JDBC spans
use the original SQL with existing sanitization and independent parameter capture settings.

## Coverage

| JDBC system | Driver and server used for live regression | Direct execute methods in full mode | prepareStatement and prepareCall |
| --- | --- | --- | --- |
| PostgreSQL | pgJDBC 42.7.8, PostgreSQL 16.15 | Static + traceparent | Static only |
| MySQL | Connector/J 9.4.0, MySQL 8.4 | Static + traceparent | Static only |
| MariaDB | MariaDB Connector/J 3.5.6, MariaDB 11.4 | Static + traceparent | Static only |
| Oracle | Guard tests only, no live driver certification | Static only | Static only |
| Microsoft SQL Server | Guard tests only, no live driver certification | Static only | Static only (append) |
| Other or missing systems | Outside the JDBC allowlist | Unchanged | Unchanged |

The agent adds no database round trips. Preparation requires cached connection metadata,
normally captured by Driver.connect. Prepared batches inherit the same template across
requests. Dynamic IDs never enter prepared templates or Oracle and SQL Server shared plan
caches. Plain Statement.addBatch, reactive R2DBC and Vert.x clients, and standalone library
wrappers without the agent are outside this feature.

Comments normally precede SQL after leading whitespace. Enable always-append for routers
that require the first keyword. CALL, MySQL/MariaDB and SQL Server escape syntax, and
top-level PostgreSQL optimizer hints also trigger append. Hint markers inside quoted SQL,
line comments or nested comments do not change placement. PostgreSQL escapes are skipped.
Appending preserves trailing semicolons and skips active line comments or ambiguous quotes.
A DBM block already at either boundary suppresses injection.

## Verification

The tooling tests use all 65 [shared vectors](https://github.com/beacon-observability/beacon-spec/blob/96826568a93065c906321b1726124d141a2bcf5f/test-vectors/trace-dbm-context-propagation.json).
With JDK 25, a JDK 21 toolchain and Docker, run the packaged-agent test against
PostgreSQL pg_stat_activity and MySQL/MariaDB information_schema.PROCESSLIST.
The test runs both Classic and Indy instrumentation. MariaDB general logs also verify
that the first statement on a new connection receives static metadata in both client
and server prepare modes, without additional SQL or trace IDs across requests.

```sh
./gradlew :javaagent-tooling:test --tests '*DbmPropagationTest' :javaagent:assemble
version=$(sed -n 's/^version=//p' beacon/version.properties)
./gradlew -p beacon/testing/jdbc-smoke test --tests '*DbmSmokeTest' \
  "-PagentPath=$PWD/javaagent/build/libs/beacon-javaagent-$version.jar"
```
