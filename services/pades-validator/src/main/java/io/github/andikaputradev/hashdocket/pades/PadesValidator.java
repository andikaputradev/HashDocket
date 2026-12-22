package io.github.andikaputradev.hashdocket.pades;

import eu.europa.esig.dss.enumerations.Indication;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.enumerations.SubIndication;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.pades.validation.PDFDocumentValidator;
import eu.europa.esig.dss.simplereport.SimpleReport;
import eu.europa.esig.dss.spi.validation.CertificateVerifier;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.encryption.InvalidPasswordException;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;

public final class PadesValidator {
  private static final byte[] PDF_MAGIC = {'%', 'P', 'D', 'F', '-'};
  private static final int HEADER_SEARCH_LIMIT = 1024;

  private final CertificateVerifier certificateVerifier;
  private final Clock clock;

  public PadesValidator(CertificateVerifier certificateVerifier, Clock clock) {
    this.certificateVerifier = Objects.requireNonNull(certificateVerifier);
    this.clock = Objects.requireNonNull(clock);
  }

  public ValidationReport validate(byte[] pdf) throws InvalidDocumentException {
    Objects.requireNonNull(pdf);
    if (!hasPdfHeader(pdf)) {
      throw new InvalidDocumentException("document is not a PDF");
    }
    try (PDDocument parsed = Loader.loadPDF(pdf)) {
      if (parsed.getNumberOfPages() < 1) {
        throw new InvalidDocumentException("PDF has no pages");
      }
    } catch (InvalidPasswordException e) {
      throw new InvalidDocumentException("encrypted PDFs are not supported", e);
    } catch (IOException e) {
      throw new InvalidDocumentException("PDF could not be parsed", e);
    }
    Instant now = clock.instant();
    PDFDocumentValidator validator = new PDFDocumentValidator(new InMemoryDocument(pdf));
    validator.setCertificateVerifier(certificateVerifier);
    validator.setValidationTime(Date.from(now));
    SimpleReport report = validator.validateDocument().getSimpleReport();

    List<SignatureResult> signatures = new ArrayList<>();
    for (String id : report.getSignatureIdList()) {
      Indication indication = report.getIndication(id);
      SubIndication sub = report.getSubIndication(id);
      SignatureLevel format = report.getSignatureFormat(id);
      signatures.add(
          new SignatureResult(
              id,
              indication == null ? null : indication.name(),
              sub == null ? null : sub.name(),
              format == null ? null : format.name(),
              report.getSignedBy(id),
              toInstant(report.getSigningTime(id)),
              toInstant(report.getBestSignatureTime(id))));
    }
    return new ValidationReport(sha256Hex(pdf), aggregate(signatures), now, signatures);
  }

  static SignatureCheck aggregate(List<SignatureResult> signatures) {
    if (signatures.isEmpty()) {
      return SignatureCheck.ABSENT;
    }
    boolean allPassed = true;
    for (SignatureResult s : signatures) {
      if (Indication.TOTAL_FAILED.name().equals(s.indication())) {
        return SignatureCheck.INVALID;
      }
      if (!Indication.TOTAL_PASSED.name().equals(s.indication())) {
        allPassed = false;
      }
    }
    return allPassed ? SignatureCheck.VALID : SignatureCheck.INDETERMINATE;
  }

  static boolean hasPdfHeader(byte[] data) {
    int limit = Math.min(data.length - PDF_MAGIC.length, HEADER_SEARCH_LIMIT);
    outer:
    for (int i = 0; i <= limit; i++) {
      for (int j = 0; j < PDF_MAGIC.length; j++) {
        if (data[i + j] != PDF_MAGIC[j]) {
          continue outer;
        }
      }
      return true;
    }
    return false;
  }

  static String sha256Hex(byte[] data) {
    try {
      return "0x" + HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 is not available", e);
    }
  }

  private static Instant toInstant(Date date) {
    return date == null ? null : date.toInstant();
  }
}
