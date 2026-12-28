/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.opentelemetry.javaagent.instrumentation.executor.metrics;

import static io.opentelemetry.javaagent.extension.matcher.AgentElementMatchers.methodIsDeclaredByType;
import static net.bytebuddy.matcher.ElementMatchers.isConstructor;
import static net.bytebuddy.matcher.ElementMatchers.named;
import static net.bytebuddy.matcher.ElementMatchers.takesArguments;

import io.opentelemetry.javaagent.bootstrap.executor.metrics.JdkExecutorMetrics;
import io.opentelemetry.javaagent.extension.instrumentation.TypeInstrumentation;
import io.opentelemetry.javaagent.extension.instrumentation.TypeTransformer;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import net.bytebuddy.asm.Advice;
import net.bytebuddy.description.type.TypeDescription;
import net.bytebuddy.matcher.ElementMatcher;

class ThreadPoolExecutorMetricsInstrumentation implements TypeInstrumentation {
  @Override
  public ElementMatcher<TypeDescription> typeMatcher() {
    return named("java.util.concurrent.ThreadPoolExecutor");
  }

  @Override
  public void transform(TypeTransformer transformer) {
    transformer.applyAdviceToMethod(
        methodIsDeclaredByType(typeMatcher()).and(isConstructor()).and(takesArguments(7)),
        getClass().getName() + "$ConstructorAdvice");
    transformer.applyAdviceToMethod(
        methodIsDeclaredByType(typeMatcher()).and(named("runWorker")).and(takesArguments(1)),
        getClass().getName() + "$WorkerAdvice");
    transformer.applyAdviceToMethod(
        methodIsDeclaredByType(typeMatcher()).and(named("tryTerminate")).and(takesArguments(0)),
        getClass().getName() + "$TerminationAdvice");
    transformer.applyAdviceToMethod(
        methodIsDeclaredByType(typeMatcher())
            .and(named("reject"))
            .and(takesArguments(Runnable.class)),
        getClass().getName() + "$RejectAdvice");
  }

  @SuppressWarnings("unused")
  public static class ConstructorAdvice {
    @Advice.OnMethodExit(suppress = Throwable.class, inline = false)
    public static void onExit(
        @Advice.This ThreadPoolExecutor pool, @Advice.Argument(4) BlockingQueue<?> queue) {
      JdkExecutorMetrics.register(VirtualFieldHelper.POOLS, pool, queue);
    }
  }

  @SuppressWarnings("unused")
  public static class WorkerAdvice {
    @Advice.OnMethodEnter(suppress = Throwable.class, inline = false)
    public static void onEnter(@Advice.This ThreadPoolExecutor pool) {
      JdkExecutorMetrics.onWorkerThreadStarted(
          VirtualFieldHelper.POOLS.get(pool), pool, Thread.currentThread());
    }
  }

  @SuppressWarnings("unused")
  public static class TerminationAdvice {
    @Advice.OnMethodExit(suppress = Throwable.class, inline = false)
    public static void onExit(@Advice.This ThreadPoolExecutor pool) {
      JdkExecutorMetrics.unregisterPool(VirtualFieldHelper.POOLS, VirtualFieldHelper.RETIRED, pool);
    }
  }

  @SuppressWarnings("unused")
  public static class RejectAdvice {
    @Advice.OnMethodEnter(suppress = Throwable.class, inline = false)
    public static void onEnter(@Advice.This ThreadPoolExecutor pool) {
      JdkExecutorMetrics.reject(
          VirtualFieldHelper.POOLS.get(pool), VirtualFieldHelper.RETIRED, pool);
    }
  }
}
