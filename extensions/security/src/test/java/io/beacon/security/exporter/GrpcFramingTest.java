/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.beacon.security.exporter;

import static java.util.Collections.singletonList;
import static java.util.concurrent.TimeUnit.SECONDS;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.google.protobuf.InvalidProtocolBufferException;
import io.beacon.security.proto.v1.ExportFindingsRequest;
import io.beacon.security.proto.v1.ExportFindingsResponse;
import io.beacon.security.proto.v1.PartialSuccess;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Properties;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.zip.GZIPOutputStream;
import okhttp3.Headers;
import okhttp3.Protocol;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okio.Buffer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class GrpcFramingTest {
  @ParameterizedTest
  @ValueSource(ints = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11})
  void rejectsMalformedUnaryAcknowledgements(int variant) throws Exception {
    byte[] frame = new byte[5];
    switch (variant) {
      case 0:
        frame = new byte[0];
        break;
      case 1:
        frame = new byte[4];
        break;
      case 2:
        frame[4] = 1; // Declares a missing payload byte.
        break;
      case 3:
        frame = new byte[10]; // Two unary messages.
        break;
      case 4:
        frame[0] = 2;
        break;
      case 5:
      case 6:
        frame[0] = 1; // Empty gzip stream, or an unsupported compression algorithm.
        break;
      case 7:
        frame = new byte[1048576 + 6];
        break;
      case 10:
      case 11:
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        try (GZIPOutputStream gzip = new GZIPOutputStream(output)) {
          gzip.write(new byte[variant == 10 ? 1048577 : 0]);
        }
        byte[] gzipBytes = output.toByteArray();
        if (variant == 11) {
          gzipBytes[gzipBytes.length - 8] ^= 1; // Corrupt CRC, even for an empty ACK.
        }
        frame =
            ByteBuffer.allocate(gzipBytes.length + 5)
                .put((byte) 1)
                .putInt(gzipBytes.length)
                .put(gzipBytes)
                .array();
        break;
      default:
        break;
    }
    MockResponse response =
        new MockResponse()
            .setHeader("Content-Type", "application/grpc")
            .setHeader("grpc-encoding", variant == 6 ? "deflate" : "gzip")
            .setBody(new Buffer().write(frame));
    if (variant != 8) {
      response.setTrailers(
          new Headers.Builder().add("grpc-status", variant == 9 ? "bad" : "0").build());
    }
    try (MockWebServer server = server(response);
        WireTransport transport = transport(server)) {
      assertThatThrownBy(
              () -> transport.send(ExportFindingsRequest.getDefaultInstance(), Long.MAX_VALUE))
          .isInstanceOf(InvalidProtocolBufferException.class);
    }
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void readsPartialSuccessWithIdentityOrGzipResponse(boolean compressed) throws Exception {
    byte[] payload =
        ExportFindingsResponse.newBuilder()
            .setPartialSuccess(PartialSuccess.newBuilder().setRejectedEvents(3))
            .build()
            .toByteArray();
    if (compressed) {
      ByteArrayOutputStream output = new ByteArrayOutputStream();
      try (GZIPOutputStream gzip = new GZIPOutputStream(output)) {
        gzip.write(payload);
      }
      payload = output.toByteArray();
    }
    byte[] frame =
        ByteBuffer.allocate(payload.length + 5)
            .put((byte) (compressed ? 1 : 0))
            .putInt(payload.length)
            .put(payload)
            .array();
    MockResponse response =
        new MockResponse()
            .setHeader("Content-Type", "application/grpc+proto")
            .setHeader("grpc-encoding", compressed ? "gzip" : "identity")
            .setTrailers(new Headers.Builder().add("grpc-status", "0").build())
            .setBody(new Buffer().write(frame));
    try (MockWebServer server = server(response);
        WireTransport transport = transport(server)) {
      assertThat(
              transport
                  .send(ExportFindingsRequest.getDefaultInstance(), Long.MAX_VALUE)
                  .partial
                  .getRejectedEvents())
          .isEqualTo(3);
      assertThat(server.takeRequest().getHeader("grpc-timeout")).matches("[0-9]{1,8}[numS]");
    }
  }

  @Test
  void honorsTrailersOnlyRetryableFailure() throws Exception {
    MockResponse response =
        new MockResponse()
            .setHeader("Content-Type", "application/grpc")
            .setHeader("grpc-status", "14");
    try (MockWebServer server = server(response);
        WireTransport transport = transport(server)) {
      WireTransport.Result result =
          transport.send(ExportFindingsRequest.getDefaultInstance(), Long.MAX_VALUE);
      assertThat(result.partial).isNull();
      assertThat(result.retryable).isTrue();
      assertThat(result.tooLarge).isFalse();
    }
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void cancelsSlowHttp2BodyOnDeadlineOrClose(boolean close) throws Exception {
    MockResponse acknowledged =
        new MockResponse()
            .setHeader("Content-Type", "application/grpc")
            .setTrailers(new Headers.Builder().add("grpc-status", "0").build())
            .setBody(new Buffer().write(new byte[5]));
    try (MockWebServer server = server(acknowledged);
        WireTransport transport = transport(server)) {
      assertThat(transport.send(ExportFindingsRequest.getDefaultInstance(), Long.MAX_VALUE).partial)
          .isNotNull();
      assertThat(server.takeRequest(5, SECONDS)).isNotNull();
      server.enqueue(acknowledged.clone().setBodyDelay(5, SECONDS));
      FutureTask<WireTransport.Result> result =
          new FutureTask<>(
              () ->
                  transport.send(
                      ExportFindingsRequest.getDefaultInstance(),
                      System.nanoTime() + (close ? SECONDS.toNanos(5) : 300000000L)));
      Thread sender = new Thread(result, "security-http2-cancellation-test");
      sender.setDaemon(true);
      sender.start();
      try {
        assertThat(server.takeRequest(5, SECONDS)).isNotNull();
        long start = System.nanoTime();
        if (close) {
          transport.close();
          transport.close();
        }
        assertThatThrownBy(() -> result.get(2, SECONDS))
            .isInstanceOf(ExecutionException.class)
            .hasCauseInstanceOf(IOException.class);
        assertThat(System.nanoTime() - start).isLessThan(SECONDS.toNanos(2));
      } finally {
        transport.close();
        sender.join(2000);
        assertThat(sender.isAlive()).isFalse();
      }
    }
  }

  private static MockWebServer server(MockResponse response) throws Exception {
    MockWebServer server = new MockWebServer();
    server.setProtocols(singletonList(Protocol.H2_PRIOR_KNOWLEDGE));
    server.enqueue(response);
    server.start();
    return server;
  }

  private static WireTransport transport(MockWebServer server) throws Exception {
    Properties original = (Properties) System.getProperties().clone();
    try {
      System.setProperty("beacon.security.exporter.mode", "grpc");
      System.setProperty("beacon.security.exporter.endpoint", server.url("/").toString());
      System.setProperty("beacon.security.exporter.compression", "none");
      return new WireTransport(new ExportSettings(false));
    } finally {
      System.setProperties(original);
    }
  }
}
