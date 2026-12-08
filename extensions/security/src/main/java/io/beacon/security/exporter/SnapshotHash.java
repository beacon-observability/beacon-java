/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.beacon.security.exporter;

import static java.nio.charset.StandardCharsets.UTF_8;

import io.beacon.security.core.Identity;
import io.beacon.security.proto.v1.Component;
import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.List;

/** The language-neutral snapshot-hash v1 algorithm, independent of protobuf encoding. */
public final class SnapshotHash {
  private SnapshotHash() {}

  public static String hash(List<Component> dependencies) {
    // Identity.digest hashes UTF-8 without Unicode normalization.
    return Identity.digest(canonical(dependencies));
  }

  public static String canonical(List<Component> dependencies) {
    List<byte[]> rows = new ArrayList<>();
    for (Component component : dependencies) {
      if (component.getName().isEmpty()) {
        throw new IllegalArgumentException("invalid_component_name");
      }
      StringBuilder row = new StringBuilder("{");
      if (component.hasArtifactSha256()) {
        field(row, "artifact_sha256", component.getArtifactSha256());
      }
      if (component.hasIdentityHash()) {
        field(row, "identity_hash", component.getIdentityHash());
      }
      field(row, "name", component.getName());
      field(row, "version", component.getVersion());
      rows.add(row.append('}').toString().getBytes(UTF_8));
    }
    rows.sort(SnapshotHash::compareBytes);
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    bytes.write('[');
    for (int index = 0; index < rows.size(); index++) {
      if (index > 0) {
        bytes.write(',');
      }
      byte[] row = rows.get(index);
      bytes.write(row, 0, row.length);
    }
    bytes.write(']');
    return new String(bytes.toByteArray(), UTF_8);
  }

  private static int compareBytes(byte[] left, byte[] right) {
    for (int index = 0; index < Math.min(left.length, right.length); index++) {
      int comparison = Integer.compare(left[index] & 255, right[index] & 255);
      if (comparison != 0) {
        return comparison;
      }
    }
    return Integer.compare(left.length, right.length);
  }

  private static void field(StringBuilder row, String key, String value) {
    if (row.length() > 1) {
      row.append(',');
    }
    row.append('"').append(key).append("\":");
    quote(row, value);
  }

  private static void quote(StringBuilder out, String value) {
    out.append('"');
    for (int index = 0; index < value.length(); index++) {
      char character = value.charAt(index);
      if (Character.isSurrogate(character)) {
        if (!Character.isHighSurrogate(character)
            || index + 1 == value.length()
            || !Character.isLowSurrogate(value.charAt(index + 1))) {
          throw new IllegalArgumentException("invalid_unicode_scalar");
        }
        out.append(character).append(value.charAt(++index));
      } else {
        switch (character) {
          case '"':
            out.append("\\\"");
            break;
          case '\\':
            out.append("\\\\");
            break;
          case '\b':
            out.append("\\b");
            break;
          case '\f':
            out.append("\\f");
            break;
          case '\n':
            out.append("\\n");
            break;
          case '\r':
            out.append("\\r");
            break;
          case '\t':
            out.append("\\t");
            break;
          default:
            if (character < 32) {
              out.append("\\u00")
                  .append(Character.forDigit(character >> 4, 16))
                  .append(Character.forDigit(character & 15, 16));
            } else {
              out.append(character);
            }
        }
      }
    }
    out.append('"');
  }
}
