# JVM executor metrics

Enable this optional Java agent module to see busy and idle workers, queue pressure,
completed tasks and rejections. It covers JDK fixed, cached and single-thread pools,
custom `ThreadPoolExecutor` subclasses and Spring `ThreadPoolTaskExecutor` delegates.
Java 21+ thread-per-task pools report active threads only. Scheduled pools and
`ForkJoinPool` are excluded. The module does not wrap tasks or measure task durations.

## Enable and roll back

The default is off. Pass `-Dotel.instrumentation.executor-metrics.enabled=true` or set
`OTEL_INSTRUMENTATION_EXECUTOR_METRICS_ENABLED=true` before starting the JVM.
To roll back, remove the setting or set it to false and restart the JVM.
The separate `executors` context propagation module works independently.

Use `otel.instrumentation.executor-metrics.experimental.name-normalization`
(`OTEL_INSTRUMENTATION_EXECUTOR_METRICS_EXPERIMENTAL_NAME_NORMALIZATION`) to group workers.
The default `trailing` replaces the final digit group, turning `pool-1-thread-3` into
`pool-1-thread-*`. The `all` setting produces `pool-*-thread-*`. Invalid values use
`trailing`. The first worker's trimmed name determines the identity for the pool's
lifetime. For example, a Spring worker named `orders-async-12` yields `orders-async-*`.

For declarative configuration, add these entries to the agent configuration file.

```yaml
file_format: "1.1"
distribution:
  javaagent:
    instrumentation:
      enabled: [executor_metrics]
instrumentation/development:
  java:
    executor_metrics:
      name_normalization/development: all
```

Anonymous virtual threads from `Executors.newVirtualThreadPerTaskExecutor()` have
empty names and share the `unknown` group. Use a named factory to distinguish workloads.

```java
ExecutorService orders = Executors.newThreadPerTaskExecutor(
    Thread.ofVirtual().name("orders-vt-", 0).factory());
```

The agent leaves the factory unchanged. It counts successfully started workers until
their threads exit. Cancelling a future does not reduce the count while its worker
keeps running, even if the executor has already reported termination. An open pool
with no running threads reports zero. After shutdown the group disappears once
all its workers have exited and no other pool in the group remains open.

## Metrics and dimensions

The scope is `io.opentelemetry.executor-metrics`. The following development metrics
follow OpenTelemetry Semantic Conventions 1.45.0.

| Metric | Instrument | Unit | Meaning |
| --- | --- | --- | --- |
| `jvm.executor.thread.count` | Observable UpDownCounter | `{thread}` | Active workers and remaining idle workers (at least zero). Thread-per-task executors report only active threads. |
| `jvm.executor.thread.core` | Observable UpDownCounter | `{thread}` | Core pool size |
| `jvm.executor.thread.limit` | Observable UpDownCounter | `{thread}` | Maximum pool size, omitted for unbounded pools |
| `jvm.executor.queue.size` | Observable UpDownCounter | `{task}` | Waiting tasks |
| `jvm.executor.queue.capacity` | Observable UpDownCounter | `{task}` | Initial size plus remaining capacity. A synchronous handoff queue reports zero. Unbounded queues omit this metric. |
| `jvm.executor.task.completed` | Observable Counter | `{task}` | Cumulative tasks completed by workers |
| `jvm.executor.task.rejected` | Counter | `{task}` | Each rejection, regardless of handler outcome. Includes rejections before the first worker once that worker starts. |

Every point includes `jvm.executor.name` and the concrete class name in
`jvm.executor.type`. Only thread count carries `jvm.executor.thread.state`
(`active` or `idle`). The optional `jvm.executor.owner.name` is absent unless an
integration sets it before the first worker starts.

Pools with matching name, type and owner share totals. A limit or capacity at least
`Integer.MAX_VALUE` makes that dimension unbounded for the group. During shutdown,
metrics continue while tasks drain. Once the last regular pool in a group terminates,
only cumulative completed and rejected counts remain. Every metric reader can
observe the final completed count on its own schedule, even if the pool terminated
before its first collection. A new pool in the same group adds to those totals.
Rejected submissions to an already terminated worker pool still count under its original identity.
For a pool garbage collected without shutdown, only completed tasks seen by the
last collection are retained. A pool collected before its first observation can
therefore contribute zero completed tasks.

The process tracks at most 256 groups, including one reserved `unknown` group per
admitted type and owner. Both standard executor types always have a reserved group
without an owner. At the limit, new names use that group. New type and owner
combinations without a reserved group are skipped. The agent warns once. Choose
stable prefixes without request IDs or other dynamic values.

## Container and application metrics

Use the existing JMX rules for Tomcat and Jetty pools exposing matching MBeans.
The agent can collect both sets in the same process.

```sh
java -javaagent:beacon-javaagent.jar \
  -Dotel.instrumentation.executor-metrics.enabled=true \
  '-Dotel.jmx.metrics.experimental.included=tomcat.*,jetty.*' \
  -jar app.jar
```

Container metrics use `tomcat.thread.*` and `jetty.thread.*`. No container-specific
bytecode changes are required. If the Micrometer bridge also exports application
pool bindings, dashboards may show both `executor.*` and `jvm.executor.*`.
Filter or select one family to avoid counting a workload twice.
