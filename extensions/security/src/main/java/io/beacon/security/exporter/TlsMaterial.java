/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.beacon.security.exporter;

import static java.nio.charset.StandardCharsets.UTF_8;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

/** Signal-local TLS material; never changes the application's default SSL context or providers. */
final class TlsMaterial {
  final SSLContext context;
  final X509TrustManager trust;

  TlsMaterial(ExportSettings settings) throws IOException {
    try {
      KeyStore roots = null;
      if (!settings.caFile.isEmpty()) {
        roots = KeyStore.getInstance(KeyStore.getDefaultType());
        roots.load(null, null);
        int index = 0;
        for (Certificate certificate : certificates(settings.caFile)) {
          roots.setCertificateEntry("ca-" + index++, certificate);
        }
      }
      TrustManagerFactory trusts =
          TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
      trusts.init(roots);
      X509TrustManager selected = null;
      for (TrustManager candidate : trusts.getTrustManagers()) {
        if (candidate instanceof X509TrustManager) {
          selected = (X509TrustManager) candidate;
          break;
        }
      }
      if (selected == null) {
        throw new GeneralSecurityException("missing_x509_trust_manager");
      }
      trust = selected;
      KeyManager[] keys = null;
      if (!settings.certFile.isEmpty()) {
        List<Certificate> chain = certificates(settings.certFile);
        String pem = new String(Files.readAllBytes(Paths.get(settings.keyFile)), UTF_8);
        String begin = "-----BEGIN PRIVATE KEY-----";
        String end = "-----END PRIVATE KEY-----";
        int start = pem.indexOf(begin);
        int stop = pem.indexOf(end);
        if (start < 0 || stop <= start) {
          throw new GeneralSecurityException("invalid_pkcs8_key");
        }
        byte[] der =
            Base64.getDecoder()
                .decode(pem.substring(start + begin.length(), stop).replaceAll("\\s", ""));
        String algorithm = ((X509Certificate) chain.get(0)).getPublicKey().getAlgorithm();
        KeyFactory factory;
        if (algorithm.equals("RSA")) {
          factory = KeyFactory.getInstance("RSA");
        } else if (algorithm.equals("EC")) {
          factory = KeyFactory.getInstance("EC");
        } else {
          throw new GeneralSecurityException("unsupported_client_key_algorithm");
        }
        PrivateKey key = factory.generatePrivate(new PKCS8EncodedKeySpec(der));
        KeyStore identity = KeyStore.getInstance(KeyStore.getDefaultType());
        identity.load(null, null);
        char[] password = new char[0];
        identity.setKeyEntry("client", key, password, chain.toArray(new Certificate[0]));
        KeyManagerFactory manager =
            KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        manager.init(identity, password);
        keys = manager.getKeyManagers();
      }
      context = SSLContext.getInstance("TLS");
      context.init(keys, new TrustManager[] {trust}, null);
    } catch (GeneralSecurityException | IllegalArgumentException error) {
      throw new IOException("invalid_security_tls_configuration", error);
    }
  }

  private static List<Certificate> certificates(String path)
      throws IOException, GeneralSecurityException {
    List<Certificate> result;
    try (InputStream input = Files.newInputStream(Paths.get(path))) {
      result = new ArrayList<>(CertificateFactory.getInstance("X.509").generateCertificates(input));
    }
    if (result.isEmpty()) {
      throw new GeneralSecurityException("empty_certificate_chain");
    }
    return result;
  }
}
