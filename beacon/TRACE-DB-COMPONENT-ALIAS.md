# Database component aliases

Set `BEACON_SERVICE_MAPPING` before starting the Beacon Java agent.

```sh
export BEACON_SERVICE_MAPPING='postgresql=orders-db,redis=orders-cache,mongodb=orders-mongo'
java -javaagent:/path/to/beacon-javaagent.jar -jar app.jar
```

The agent adds the string span attribute `db.system.alias` to matching database
`CLIENT` spans. The attribute carries the configured alias, including its case and internal spaces.
Unset and blank configurations disable the mapping. Invalid entries and conflicting keys are
reported by count at startup, and valid rules for other keys still apply.

The agent uses the first nonblank string from `db.system.name` and `db.system`, in that order.
The agent normalizes the selected system and the configured keys using the
[pinned Beacon specification](https://github.com/beacon-observability/beacon-spec/blob/f261913dfae2778f49f8aa7d4235555c430944b4/spec/trace-db-service-mapping.md).
For example, `postgres` and `postgresql` select the same rule.

| Java agent instrumentation | Versions and spans |
| --- | --- |
| JDBC | JDBC on Java 8 and later. Covers statement and transaction client spans from supported drivers. |
| Jedis | The agent's 1.4, 2.0, 3.0, and 4.0 instrumentation paths for Jedis 1.4 and later, with Jedis 2.0 and later in v3 preview. |
| Lettuce | The agent's 4.0, 5.0, and 5.1 instrumentation paths for Lettuce 4.0 and later, including the 5.0 probe used for 5.1+ in v3 preview. Covers database command spans and connection spans that already emit a database system attribute. |
| MongoDB | Command client spans emitted by the `io.opentelemetry.mongo-4.0` scope for MongoDB Java driver core 4.0 and later. The packaged-agent fixture runs `find` with the synchronous Java driver 5.5.2 against MongoDB 7.0.28 in flat and declarative modes. |

The scope allowlist defines which spans are eligible. MongoDB 3.x probe scopes and spans from
application-defined instrumentation scopes are outside the mapping coverage.

The alias works alongside endpoint-based peer rules. PostgreSQL calls can all carry
`db.system.alias=orders-db` while an endpoint rule assigns `billing-db` as the peer
for only one endpoint. Existing database system attributes, peer attributes, endpoint attributes,
Resource identity, span names, and trace context retain their usual values.

A receiver can read `db.system.alias` from span attributes and adapt its grouping or
display to use that value. This Java binding exports the attribute in OTLP. Grouping and display
depend on the receiver or UI integration.
