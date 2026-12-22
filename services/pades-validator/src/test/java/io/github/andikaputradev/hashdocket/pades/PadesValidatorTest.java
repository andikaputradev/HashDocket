package io.github.andikaputradev.hashdocket.pades;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import eu.europa.esig.dss.spi.client.http.MemoryDataLoader;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class PadesValidatorTest {
  private static TestPki pki;
  private static byte[] unsigned;
  private static byte[] signed;

  @BeforeAll
  static void setUp() {
    pki = TestPki.create("Root CA Uji");
    unsigned = TestPki.unsignedPdf("Ijazah uji HashDocket");
    signed = pki.signedPdf(unsigned);
  }

  private static PadesValidator validator(TestPki anchor, boolean revoked) {
    MemoryDataLoader loader = new MemoryDataLoader(Map.of(TestPki.CRL_URL, pki.crl(revoked)));
    return new PadesValidator(Verifiers.withLoader(List.of(anchor.root), loader), Clock.systemUTC());
  }

  @Test
  void acceptsASignatureChainingToATrustAnchorWithFreshRevocationData() throws Exception {
    ValidationReport report = validator(pki, false).validate(signed);
    assertEquals(SignatureCheck.VALID, report.signatureCheck(), () -> report.signatures().toString());
    assertEquals(1, report.signatures().size());
    SignatureResult sig = report.signatures().get(0);
    assertEquals("TOTAL_PASSED", sig.indication());
    assertEquals("PAdES_BASELINE_B", sig.format());
    assertTrue(sig.signedBy().contains("Penandatangan Uji"));
    assertEquals(PadesValidator.sha256Hex(signed), report.docHash());
  }

  @Test
  void reportsAbsentForAnUnsignedPdf() throws Exception {
    ValidationReport report = validator(pki, false).validate(unsigned);
    assertEquals(SignatureCheck.ABSENT, report.signatureCheck());
    assertTrue(report.signatures().isEmpty());
  }

  @Test
  void rejectsASignedPdfWhoseSignedBytesWereChanged() throws Exception {
    byte[] tampered = signed.clone();
    byte[] needle = "Ijazah uji HashDocket".getBytes(StandardCharsets.US_ASCII);
    int at = indexOf(tampered, needle);
    if (at < 0) {
      at = indexOf(tampered, "/Type /Page".getBytes(StandardCharsets.US_ASCII));
    }
    assertTrue(at > 0, "no byte range to tamper with");
    tampered[at + 1] = (byte) (tampered[at + 1] ^ 0x01);
    ValidationReport report = validator(pki, false).validate(tampered);
    assertEquals(SignatureCheck.INVALID, report.signatureCheck(), () -> report.signatures().toString());
    assertEquals("TOTAL_FAILED", report.signatures().get(0).indication());
  }

  @Test
  void doesNotAcceptASignerOutsideTheTrustAnchors() throws Exception {
    TestPki stranger = TestPki.create("Root CA Lain");
    ValidationReport report = validator(stranger, false).validate(signed);
    assertEquals(SignatureCheck.INDETERMINATE, report.signatureCheck(), () -> report.signatures().toString());
    assertEquals("NO_CERTIFICATE_CHAIN_FOUND", report.signatures().get(0).subIndication());
  }

  @Test
  void doesNotAcceptARevokedSigningCertificate() throws Exception {
    ValidationReport report = validator(pki, true).validate(signed);
    assertNotEquals(SignatureCheck.VALID, report.signatureCheck());
    assertNotEquals("TOTAL_PASSED", report.signatures().get(0).indication());
  }

  @Test
  void refusesInputThatIsNotAPdf() {
    assertThrows(
        InvalidDocumentException.class,
        () -> validator(pki, false).validate("bukan pdf".getBytes(StandardCharsets.UTF_8)));
  }

  @Test
  void refusesATruncatedPdf() {
    byte[] broken = new byte[64];
    System.arraycopy(signed, 0, broken, 0, broken.length);
    assertThrows(InvalidDocumentException.class, () -> validator(pki, false).validate(broken));
  }

  @Test
  void aggregatesSignatureIndications() {
    SignatureResult passed = new SignatureResult("a", "TOTAL_PASSED", null, null, null, null, null);
    SignatureResult failed = new SignatureResult("b", "TOTAL_FAILED", "HASH_FAILURE", null, null, null, null);
    SignatureResult unknown = new SignatureResult("c", "INDETERMINATE", "TRY_LATER", null, null, null, null);
    assertEquals(SignatureCheck.ABSENT, PadesValidator.aggregate(List.of()));
    assertEquals(SignatureCheck.VALID, PadesValidator.aggregate(List.of(passed, passed)));
    assertEquals(SignatureCheck.INDETERMINATE, PadesValidator.aggregate(List.of(passed, unknown)));
    assertEquals(SignatureCheck.INVALID, PadesValidator.aggregate(List.of(unknown, failed, passed)));
  }

  private static int indexOf(byte[] haystack, byte[] needle) {
    outer:
    for (int i = 0; i <= haystack.length - needle.length; i++) {
      for (int j = 0; j < needle.length; j++) {
        if (haystack[i + j] != needle[j]) {
          continue outer;
        }
      }
      return i;
    }
    return -1;
  }
}
