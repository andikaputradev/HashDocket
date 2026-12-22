package io.github.andikaputradev.hashdocket.pades;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import eu.europa.esig.dss.spi.client.http.MemoryDataLoader;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Clock;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class HttpApiTest {
  private static final ObjectMapper JSON = new ObjectMapper();
  private static final String ORIGIN = "https://verifikasi.example";
  private static HttpApi api;
  private static HttpClient client;
  private static byte[] signed;
  private static URI base;

  @BeforeAll
  static void start() throws Exception {
    TestPki pki = TestPki.create("Root CA HTTP");
    signed = pki.signedPdf(TestPki.unsignedPdf("Sertifikat uji"));
    PadesValidator validator =
        new PadesValidator(
            Verifiers.withLoader(
                List.of(pki.root), new MemoryDataLoader(Map.of(TestPki.CRL_URL, pki.crl(false)))),
            Clock.systemUTC());
    api = new HttpApi(validator, "127.0.0.1", 0, 512 * 1024, 2, List.of(ORIGIN));
    api.start();
    base = URI.create("http://127.0.0.1:" + api.port());
    client = HttpClient.newHttpClient();
  }

  @AfterAll
  static void stop() {
    api.close();
  }

  private static HttpResponse<String> post(byte[] body, String type, String origin) throws Exception {
    HttpRequest.Builder b =
        HttpRequest.newBuilder(base.resolve("/v0/validate")).POST(HttpRequest.BodyPublishers.ofByteArray(body));
    if (type != null) {
      b.header("Content-Type", type);
    }
    if (origin != null) {
      b.header("Origin", origin);
    }
    return client.send(b.build(), HttpResponse.BodyHandlers.ofString());
  }

  @Test
  void validatesASignedPdf() throws Exception {
    HttpResponse<String> res = post(signed, "application/pdf", ORIGIN);
    assertEquals(200, res.statusCode(), res.body());
    JsonNode body = JSON.readTree(res.body());
    assertEquals("valid", body.get("signatureCheck").asText());
    assertEquals(PadesValidator.sha256Hex(signed), body.get("docHash").asText());
    assertEquals("TOTAL_PASSED", body.get("signatures").get(0).get("indication").asText());
    assertEquals(ORIGIN, res.headers().firstValue("Access-Control-Allow-Origin").orElseThrow());
    assertEquals("nosniff", res.headers().firstValue("X-Content-Type-Options").orElseThrow());
    assertEquals("no-store", res.headers().firstValue("Cache-Control").orElseThrow());
  }

  @Test
  void omitsCorsHeadersForOtherOrigins() throws Exception {
    HttpResponse<String> res = post(signed, "application/pdf", "https://evil.example");
    assertEquals(200, res.statusCode());
    assertFalse(res.headers().firstValue("Access-Control-Allow-Origin").isPresent());
  }

  @Test
  void answersPreflightRequests() throws Exception {
    HttpRequest req =
        HttpRequest.newBuilder(base.resolve("/v0/validate"))
            .method("OPTIONS", HttpRequest.BodyPublishers.noBody())
            .header("Origin", ORIGIN)
            .build();
    HttpResponse<String> res = client.send(req, HttpResponse.BodyHandlers.ofString());
    assertEquals(204, res.statusCode());
    assertEquals("POST", res.headers().firstValue("Access-Control-Allow-Methods").orElseThrow());
  }

  @Test
  void rejectsWrongContentTypeOversizedAndUnreadableBodies() throws Exception {
    assertEquals(415, post(signed, "application/octet-stream", null).statusCode());
    assertEquals(415, post(signed, null, null).statusCode());
    assertEquals(413, post(new byte[512 * 1024 + 1], "application/pdf", null).statusCode());
    HttpResponse<String> junk = post("%PDF-1.7 rusak".getBytes(java.nio.charset.StandardCharsets.US_ASCII), "application/pdf", null);
    assertEquals(422, junk.statusCode());
    assertTrue(junk.body().contains("unreadable_pdf"));
  }

  @Test
  void servesHealthAndRejectsUnknownRoutes() throws Exception {
    HttpResponse<String> health =
        client.send(HttpRequest.newBuilder(base.resolve("/healthz")).build(), HttpResponse.BodyHandlers.ofString());
    assertEquals(200, health.statusCode());
    HttpResponse<String> missing =
        client.send(HttpRequest.newBuilder(base.resolve("/admin")).build(), HttpResponse.BodyHandlers.ofString());
    assertEquals(404, missing.statusCode());
    HttpResponse<String> wrongMethod =
        client.send(HttpRequest.newBuilder(base.resolve("/v0/validate")).build(), HttpResponse.BodyHandlers.ofString());
    assertEquals(405, wrongMethod.statusCode());
  }
}
