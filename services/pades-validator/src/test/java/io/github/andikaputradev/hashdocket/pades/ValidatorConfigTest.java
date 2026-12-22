package io.github.andikaputradev.hashdocket.pades;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ValidatorConfigTest {
  @Test
  void requiresTrustAnchorsAndAppliesDefaults() {
    assertThrows(IllegalArgumentException.class, () -> ValidatorConfig.fromEnv(Map.of()));
    ValidatorConfig c = ValidatorConfig.fromEnv(Map.of("TRUST_ANCHORS_PATH", "/etc/hashdocket/anchors"));
    assertEquals(8082, c.port());
    assertTrue(c.onlineRevocation());
    assertEquals(List.of(), c.allowedOrigins());
  }

  @Test
  void validatesValues() {
    assertThrows(
        IllegalArgumentException.class,
        () -> ValidatorConfig.fromEnv(Map.of("TRUST_ANCHORS_PATH", "/a", "PORT", "70000")));
    assertThrows(
        IllegalArgumentException.class,
        () -> ValidatorConfig.fromEnv(Map.of("TRUST_ANCHORS_PATH", "/a", "ONLINE_REVOCATION", "yes")));
    assertThrows(
        IllegalArgumentException.class,
        () -> ValidatorConfig.fromEnv(Map.of("TRUST_ANCHORS_PATH", "/a", "ALLOWED_ORIGINS", "https://x.example/path")));
    ValidatorConfig c =
        ValidatorConfig.fromEnv(
            Map.of("TRUST_ANCHORS_PATH", "/a", "ALLOWED_ORIGINS", "https://a.example, http://localhost:5173"));
    assertEquals(List.of("https://a.example", "http://localhost:5173"), c.allowedOrigins());
  }

  @Test
  void loadsCaCertificatesAndRefusesEndEntityAnchors(@TempDir Path dir) throws Exception {
    TestPki pki = TestPki.create("Root CA Berkas");
    Files.writeString(dir.resolve("root.pem"), pem(pki.root.getEncoded()), StandardCharsets.US_ASCII);
    Files.writeString(dir.resolve("catatan.txt"), "bukan sertifikat", StandardCharsets.US_ASCII);
    assertEquals(List.of(pki.root), TrustAnchors.load(dir));

    Path leaf = dir.resolve("leaf.pem");
    Files.writeString(leaf, pem(pki.signer.getEncoded()), StandardCharsets.US_ASCII);
    assertThrows(IOException.class, () -> TrustAnchors.load(leaf));
    assertThrows(IOException.class, () -> TrustAnchors.load(dir.resolve("kosong")));
  }

  private static String pem(byte[] der) {
    return "-----BEGIN CERTIFICATE-----\n"
        + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(der)
        + "\n-----END CERTIFICATE-----\n";
  }
}
