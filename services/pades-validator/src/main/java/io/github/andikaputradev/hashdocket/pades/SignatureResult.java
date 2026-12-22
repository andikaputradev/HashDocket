package io.github.andikaputradev.hashdocket.pades;

import com.fasterxml.jackson.annotation.JsonInclude;
import java.time.Instant;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record SignatureResult(
    String id,
    String indication,
    String subIndication,
    String format,
    String signedBy,
    Instant signingTime,
    Instant bestSignatureTime) {}
