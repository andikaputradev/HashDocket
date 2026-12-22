package io.github.andikaputradev.hashdocket.pades;

import java.time.Instant;
import java.util.List;

public record ValidationReport(
    String docHash, SignatureCheck signatureCheck, Instant validatedAt, List<SignatureResult> signatures) {

  public ValidationReport {
    signatures = List.copyOf(signatures);
  }
}
