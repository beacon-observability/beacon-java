/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.opentelemetry.javaagent.instrumentation.executor.metrics;

import static net.bytebuddy.matcher.ElementMatchers.isConstructor;
import static net.bytebuddy.matcher.ElementMatchers.named;
import static net.bytebuddy.matcher.ElementMatchers.takesArguments;

import io.opentelemetry.javaagent.bootstrap.executor.metrics.JdkExecutorMetrics;
import io.opentelemetry.javaagent.extension.instrumentation.TypeInstrumentation;
import io.opentelemetry.javaagent.extension.instrumentation.TypeTransformer;
import java.util.Set;
import java.util.concurrent.Executor;
import net.bytebuddy.asm.Advice;
import net.bytebuddy.description.type.TypeDescription;
import net.bytebuddy.matcher.ElementMatcher;

class ThreadPerTaskExecutorMetricsInstrumentation implements TypeInstrumentation {
  @Override
  public ElementMatcher<TypeDescription> typeMatcher() {
    return named("java.util.concurrent.ThreadPerTaskExecutor");
  }

  @Override
  public void transform(TypeTransformer transformer) {
    transformer.applyAdviceToMethod(
        isConstructor().and(takesArguments(1)), getClass().getName() + "$ConstructorAdvice");
    transformer.applyAdviceToMethod(
        named("start").and(takesArguments(Thread.class)), getClass().getName() + "$WorkerAdvice");
    transformer.applyAdviceToMethod(
        named("tryTerminate").and(takesArguments(0)), getClass().getName() + "$TerminationAdvice");
  }

  @SuppressWarnings("unused")
  public static class ConstructorAdvice {
    @Advice.OnMethodExit(suppress = Throwable.class, inline = false)
    public static void onExit(
        @Advice.This Executor pool, @Advice.FieldValue("threads") Set<Thread> threads) {
      JdkExecutorMetrics.registerPerTask(VirtualFieldHelper.PER_TASK, pool, threads);
    }
  }

  @SuppressWarnings("unused")
  public static class WorkerAdvice {
    @Advice.OnMethodExit(suppress = Throwable.class, inline = false)
    public static void onExit(@Advice.This Executor pool, @Advice.Argument(0) Thread worker) {
      JdkExecutorMetrics.onWorkerThreadStarted(VirtualFieldHelper.PER_TASK.get(pool), pool, worker);
    }
  }

  @SuppressWarnings("unused")
  public static class TerminationAdvice {
    @Advice.OnMethodExit(suppress = Throwable.class, inline = false)
    public static void onExit(@Advice.This Executor pool) {
      JdkExecutorMetrics.unregisterPerTask(VirtualFieldHelper.PER_TASK, pool);
    }
  }
}
