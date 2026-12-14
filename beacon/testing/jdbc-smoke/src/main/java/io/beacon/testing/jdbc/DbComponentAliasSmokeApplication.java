/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.beacon.testing.jdbc;

import com.mongodb.client.MongoClients;
import com.mongodb.client.model.ReplaceOptions;
import io.lettuce.core.RedisClient;
import io.lettuce.core.RedisURI;
import java.sql.DriverManager;
import java.sql.SQLException;
import org.bson.Document;
import redis.clients.jedis.Jedis;

public class DbComponentAliasSmokeApplication {

  public static void main(String[] args) throws SQLException {
    queryPostgres(args[0], args[2], args[3]);
    queryPostgres(args[1], args[2], args[3]);

    String redisHost = args[4];
    queryRedis(redisHost, Integer.parseInt(args[5]));
    queryRedis(redisHost, Integer.parseInt(args[6]));
    queryMongo(args[7]);
  }

  private static void queryPostgres(String url, String user, String password) throws SQLException {
    try (var connection = DriverManager.getConnection(url, user, password);
        var statement = connection.createStatement();
        var rows = statement.executeQuery("SELECT 12345 AS beacon_alias_probe")) {
      if (!rows.next() || rows.getInt(1) != 12345) {
        throw new IllegalStateException("Unexpected PostgreSQL result");
      }
    }
  }

  private static void queryRedis(String host, int port) {
    try (Jedis jedis = new Jedis(host, port)) {
      jedis.get("beacon-component-alias");
    }
    RedisClient lettuce = RedisClient.create(RedisURI.create(host, port));
    try (var connection = lettuce.connect()) {
      connection.sync().get("beacon-component-alias");
    } finally {
      lettuce.shutdown();
    }
  }

  private static void queryMongo(String uri) {
    try (var client = MongoClients.create(uri)) {
      var collection = client.getDatabase("beacon_smoke").getCollection("alias_probe");
      var filter = new Document("_id", "order-1");
      collection.replaceOne(
          filter, new Document(filter).append("order", 12345), new ReplaceOptions().upsert(true));
      var result = collection.find(filter).first();
      if (result == null || result.getInteger("order") != 12345) {
        throw new IllegalStateException("Unexpected MongoDB result");
      }
    }
  }

  private DbComponentAliasSmokeApplication() {}
}
