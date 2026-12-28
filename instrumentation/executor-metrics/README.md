# Java executor metrics

This agent module is disabled by default. Set `otel.instrumentation.executor-metrics.enabled=true`
to collect `jvm.executor.*` for regular JDK thread pools and active thread counts
for Java 21+ thread-per-task executors. Scheduled executors are excluded.

The first worker sets the pool name. Set
`otel.instrumentation.executor-metrics.experimental.name-normalization=all`
to replace every digit group. By default only trailing digits are replaced.

See the [Beacon guide](../../beacon/EXECUTOR-METRICS.md) for configuration examples,
metric definitions, grouping limits and lifecycle behavior.
