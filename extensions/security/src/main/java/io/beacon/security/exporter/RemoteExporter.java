/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.beacon.security.exporter;

import static java.util.concurrent.TimeUnit.MILLISECONDS;
import static java.util.concurrent.TimeUnit.NANOSECONDS;

import com.google.protobuf.InvalidProtocolBufferException;
import com.google.protobuf.Message;
import io.beacon.security.core.Settings;
import io.beacon.security.proto.v1.ExportContext;
import io.beacon.security.proto.v1.ExportFindingsRequest;
import io.beacon.security.proto.v1.Finding;
import io.beacon.security.proto.v1.PartialSuccess;
import io.beacon.security.proto.v1.PublishSbomRequest;
import io.beacon.security.proto.v1.RejectedEvent;
import io.beacon.security.proto.v1.SbomSnapshot;
import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ThreadLocalRandom;
import java.util.function.Consumer;
import java.util.logging.Logger;

/** Independent bounded signal workers. Queue admission never waits for network I/O. */
final class RemoteExporter {
  private static final Logger logger = Logger.getLogger(RemoteExporter.class.getName());
  private final Consumer<String> count;
  private final Consumer<String> loss;
  private final Channel findings;
  private final Channel sbom;
  private volatile boolean accepting = true;
  private volatile long closeDeadline = Long.MAX_VALUE;

  RemoteExporter(Consumer<String> count, Consumer<String> loss) {
    this.count = count;
    this.loss = loss;
    findings = new Channel(false);
    sbom = new Channel(true);
  }

  int sbomMaxBatchBytes() {
    return sbom.transport == null ? 0 : sbom.settings.maxBytes;
  }

  boolean emit(Map<String, Object> event) {
    boolean inventory = "beacon.security.sbom.inventory".equals(event.get("event_name"));
    Channel channel = inventory ? sbom : findings;
    if (channel.transport == null) {
      return !channel.invalid;
    }
    try {
      Message message = inventory ? WireMapper.snapshot(event) : WireMapper.finding(event);
      return channel.offer(new Pending(message, WireMapper.context()));
    } catch (IOException | IllegalArgumentException | ClassCastException ignored) {
      loss.accept(channel.name + ".invalid_event");
      return false;
    }
  }

  void close(long deadline) {
    closeDeadline = Math.min(closeDeadline, deadline);
    accepting = false;
    findings.join(deadline);
    sbom.join(deadline);
    findings.cancel();
    sbom.cancel();
  }

  Map<String, Object> delivery() {
    Map<String, Object> result = new HashMap<>();
    for (Channel channel : new Channel[] {findings, sbom}) {
      result.put(channel.name + ".queue_depth", channel.queue.size() + channel.priority.size());
      result.put(channel.name + ".pending", channel.pending.size());
      result.put(
          channel.name + ".state",
          channel.invalid
              ? "invalid_configuration"
              : channel.transport == null ? "disabled" : accepting ? "enabled" : "closed");
    }
    return result;
  }

  static Map<String, RejectedEvent> rejections(List<String> ids, PartialSuccess partial) {
    Map<String, RejectedEvent> result = new HashMap<>();
    Set<String> requested = new HashSet<>(ids);
    if (partial.getRejectedEvents() != partial.getRejectedCount()
        || partial.getRetryAfterMs() < 0) {
      throw new IllegalArgumentException("invalid_partial_success");
    }
    for (RejectedEvent row : partial.getRejectedList()) {
      if (!requested.contains(row.getEventId()) || result.put(row.getEventId(), row) != null) {
        throw new IllegalArgumentException("invalid_partial_success");
      }
    }
    return result;
  }

  private final class Channel implements Runnable {
    final String name;
    final ExportSettings settings;
    final WireTransport transport;
    final boolean invalid;
    final ArrayBlockingQueue<Pending> queue;
    final ArrayBlockingQueue<Pending> priority;
    final Set<Pending> pending = ConcurrentHashMap.newKeySet();
    final Thread worker;
    final CountDownLatch stopped = new CountDownLatch(1);
    Pending carry;

    Channel(boolean inventory) {
      name = inventory ? "sbom.remote" : "security.remote";
      ExportSettings configuration = null;
      WireTransport client = null;
      boolean failed = false;
      try {
        configuration = new ExportSettings(inventory);
        if (configuration.endpoint != null) {
          client = new WireTransport(configuration);
        }
      } catch (IOException | IllegalArgumentException ignored) {
        failed = true;
        count.accept(name + ".configuration_error");
        logger.warning(
            "[BeaconSecurity] " + name + " invalid exporter configuration; remote signal disabled");
      }
      settings = configuration;
      transport = client;
      invalid = failed;
      queue =
          new ArrayBlockingQueue<>(
              Settings.limit(
                  inventory
                      ? "beacon.security.export.sbom.queue.size"
                      : "beacon.security.export.queue.size",
                  inventory ? 256 : 1024));
      priority =
          new ArrayBlockingQueue<>(
              Settings.limit("beacon.security.export.priority.queue.size", 128));
      worker = new Thread(this, "BeaconSecurity-" + name);
      worker.setDaemon(true);
      if (transport != null) {
        worker.start();
      }
    }

    boolean offer(Pending entry) {
      if (!accepting) {
        loss.accept(name + ".closed");
        return false;
      }
      pending.add(entry);
      boolean suspected =
          entry.value instanceof Finding
              && ((Finding) entry.value).getAttackEvidence().getStatus().equals("suspected");
      if (!(suspected ? priority : queue).offer(entry)) {
        finish(entry, "queue_full", true);
        return false;
      }
      // If close raced with admission, the once-owned pending set still accounts it.
      if (!accepting) {
        finish(entry, "shutdown_pending", true);
      }
      count.accept(name + ".queued");
      return true;
    }

    @Override
    public void run() {
      while (accepting || !pending.isEmpty()) {
        try {
          Pending first = carry;
          carry = null;
          if (first == null) {
            first = poll();
          }
          if (first == null || !pending.contains(first)) {
            continue;
          }
          List<Pending> batch = new ArrayList<>();
          batch.add(first);
          long flush = System.nanoTime() + MILLISECONDS.toNanos(settings.flushMillis);
          while (!settings.sbom && batch.size() < settings.maxEvents) {
            Pending next = priority.poll();
            if (next == null) {
              next = queue.poll();
            }
            if (next == null) {
              if (!accepting || System.nanoTime() >= flush) {
                break;
              }
              if (stopped.await(5, MILLISECONDS)) {
                return;
              }
              continue;
            }
            batch.add(next);
            if (!first.context.equals(next.context)
                || !((Finding) first.value)
                    .getInstanceId()
                    .equals(((Finding) next.value).getInstanceId())
                || request(batch).getSerializedSize() > settings.maxBytes) {
              batch.remove(batch.size() - 1);
              carry = next;
              break;
            }
          }
          deliver(batch, 1, System.nanoTime() + MILLISECONDS.toNanos(settings.maxElapsedMillis));
        } catch (InterruptedException ignored) {
          Thread.currentThread().interrupt();
          return;
        } catch (RuntimeException ignored) {
          // Malformed collector input must not terminate the application's thread.
          count.accept(name + ".worker_error");
          for (Pending entry : pending) {
            finish(entry, "invalid_event", true);
          }
          queue.clear();
          priority.clear();
          carry = null;
        }
      }
    }

    private Pending poll() throws InterruptedException {
      Pending entry = priority.poll();
      return entry == null ? queue.poll(100, MILLISECONDS) : entry;
    }

    private Message request(List<Pending> batch) {
      if (settings.sbom) {
        return PublishSbomRequest.newBuilder()
            .setContext(batch.get(0).context)
            .setSnapshot((SbomSnapshot) batch.get(0).value)
            .build();
      }
      ExportFindingsRequest.Builder request =
          ExportFindingsRequest.newBuilder().setContext(batch.get(0).context);
      for (Pending entry : batch) {
        request.addFindings((Finding) entry.value);
      }
      return request.build();
    }

    private void deliver(List<Pending> entries, int attempt, long deadline)
        throws InterruptedException {
      List<Pending> batch = new ArrayList<>(entries);
      while (!batch.isEmpty()) {
        deadline = Math.min(deadline, closeDeadline);
        batch.removeIf(entry -> !pending.contains(entry));
        if (batch.isEmpty()) {
          return;
        }
        if (attempt > settings.maxAttempts
            || System.nanoTime() >= deadline
            || Thread.currentThread().isInterrupted()) {
          discard(batch, "retry_exhausted");
          return;
        }
        Message request = request(batch);
        if (request.getSerializedSize() > settings.maxBytes) {
          split(batch, attempt, deadline);
          return;
        }
        WireTransport.Result response;
        try {
          count.accept(name + ".attempted");
          response = transport.send(request, deadline);
        } catch (InvalidProtocolBufferException ignored) {
          discard(batch, "invalid_response");
          return;
        } catch (IOException ignored) {
          response = WireTransport.Result.failure(true, false, 0);
        }
        long hint = response.retryAfterMillis;
        if (response.partial != null) {
          List<String> ids = new ArrayList<>();
          for (Pending entry : batch) {
            ids.add(entry.id);
          }
          Map<String, RejectedEvent> rejected;
          try {
            rejected = rejections(ids, response.partial);
          } catch (IllegalArgumentException ignored) {
            discard(batch, "invalid_response");
            return;
          }
          List<Pending> retry = new ArrayList<>();
          for (Pending entry : batch) {
            RejectedEvent row = rejected.get(entry.id);
            if (row == null) {
              finish(entry, "accepted", false);
            } else if (row.getRetryable()) {
              retry.add(entry);
            } else {
              finish(entry, "rejected", true);
            }
          }
          batch = retry;
          hint = Math.max(hint, response.partial.getRetryAfterMs());
        } else if (response.tooLarge && batch.size() == 1) {
          discard(batch, "too_large");
          return;
        } else if (!response.tooLarge && !response.retryable) {
          discard(batch, "transport_rejected");
          return;
        }
        if (batch.isEmpty()) {
          return;
        }
        if (attempt++ >= settings.maxAttempts) {
          discard(batch, "retry_exhausted");
          return;
        }
        long backoff =
            Math.min(
                settings.maxBackoffMillis,
                (long) settings.initialBackoffMillis * (1L << Math.min(30, attempt - 2)));
        long delay =
            Math.max(hint, backoff / 2 + ThreadLocalRandom.current().nextLong(backoff / 2 + 1));
        long remaining = NANOSECONDS.toMillis(Math.max(0, deadline - System.nanoTime()));
        if (delay >= remaining) {
          discard(batch, "retry_exhausted");
          return;
        }
        if (stopped.await(delay, MILLISECONDS)) {
          return;
        }
        if (response.tooLarge) {
          split(batch, attempt, deadline);
          return;
        }
      }
    }

    private void split(List<Pending> batch, int attempt, long deadline)
        throws InterruptedException {
      if (batch.size() == 1) {
        discard(batch, "too_large");
        return;
      }
      int middle = batch.size() / 2;
      deliver(new ArrayList<>(batch.subList(0, middle)), attempt, deadline);
      deliver(new ArrayList<>(batch.subList(middle, batch.size())), attempt, deadline);
    }

    private void discard(List<Pending> batch, String reason) {
      for (Pending entry : batch) {
        finish(entry, reason, true);
      }
    }

    private void finish(Pending entry, String reason, boolean failed) {
      if (pending.remove(entry)) {
        (failed ? loss : count).accept(name + "." + reason);
      }
    }

    void join(long deadline) {
      try {
        long remaining = deadline - System.nanoTime();
        if (remaining > 0) {
          NANOSECONDS.timedJoin(worker, remaining);
        }
      } catch (InterruptedException ignored) {
        Thread.currentThread().interrupt();
      }
    }

    void cancel() {
      for (Pending entry : pending) {
        finish(entry, "shutdown_pending", true);
      }
      queue.clear();
      priority.clear();
      stopped.countDown();
      if (transport != null) {
        transport.close();
      }
    }
  }

  private static final class Pending {
    final String id;
    final Message value;
    final ExportContext context;

    Pending(Message value, ExportContext context) {
      this.value = value;
      this.context = context;
      id =
          value instanceof Finding
              ? ((Finding) value).getEventId()
              : ((SbomSnapshot) value).getEventId();
    }
  }
}
