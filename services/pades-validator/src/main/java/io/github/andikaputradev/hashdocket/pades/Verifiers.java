package io.github.andikaputradev.hashdocket.pades;

import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.service.crl.OnlineCRLSource;
import eu.europa.esig.dss.service.http.commons.CommonsDataLoader;
import eu.europa.esig.dss.service.http.commons.OCSPDataLoader;
import eu.europa.esig.dss.service.ocsp.OnlineOCSPSource;
import eu.europa.esig.dss.spi.client.http.DataLoader;
import eu.europa.esig.dss.spi.validation.CertificateVerifier;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.spi.x509.CommonTrustedCertificateSource;
import eu.europa.esig.dss.spi.x509.aia.DefaultAIASource;
import java.security.cert.X509Certificate;
import java.util.List;

public final class Verifiers {
  private Verifiers() {}

  public static CertificateVerifier online(List<X509Certificate> anchors, int timeoutMillis) {
    CommonsDataLoader loader = new CommonsDataLoader();
    loader.setTimeoutConnection(timeoutMillis);
    loader.setTimeoutResponse(timeoutMillis);
    OCSPDataLoader ocspLoader = new OCSPDataLoader();
    ocspLoader.setTimeoutConnection(timeoutMillis);
    ocspLoader.setTimeoutResponse(timeoutMillis);
    return build(anchors, loader, ocspLoader);
  }

  public static CertificateVerifier withLoader(List<X509Certificate> anchors, DataLoader loader) {
    return build(anchors, loader, loader);
  }

  public static CertificateVerifier offline(List<X509Certificate> anchors) {
    CommonCertificateVerifier verifier = new CommonCertificateVerifier();
    verifier.setTrustedCertSources(trusted(anchors));
    return verifier;
  }

  private static CertificateVerifier build(
      List<X509Certificate> anchors, DataLoader crlLoader, DataLoader ocspLoader) {
    CommonCertificateVerifier verifier = new CommonCertificateVerifier();
    verifier.setTrustedCertSources(trusted(anchors));
    verifier.setCrlSource(new OnlineCRLSource(crlLoader));
    verifier.setOcspSource(new OnlineOCSPSource(ocspLoader));
    verifier.setAIASource(new DefaultAIASource(crlLoader));
    return verifier;
  }

  private static CommonTrustedCertificateSource trusted(List<X509Certificate> anchors) {
    if (anchors.isEmpty()) {
      throw new IllegalArgumentException("at least one trust anchor is required");
    }
    CommonTrustedCertificateSource source = new CommonTrustedCertificateSource();
    for (X509Certificate anchor : anchors) {
      source.addCertificate(new CertificateToken(anchor));
    }
    return source;
  }
}
