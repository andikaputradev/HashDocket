package io.github.andikaputradev.hashdocket.pades;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.stream.Stream;

public final class TrustAnchors {
  private TrustAnchors() {}

  public static List<X509Certificate> load(Path path) throws IOException {
    List<Path> files = new ArrayList<>();
    if (Files.isDirectory(path)) {
      try (Stream<Path> stream = Files.list(path)) {
        stream.filter(TrustAnchors::isCertificateFile).sorted().forEach(files::add);
      }
    } else {
      files.add(path);
    }
    List<X509Certificate> certificates = new ArrayList<>();
    for (Path file : files) {
      certificates.addAll(read(file));
    }
    if (certificates.isEmpty()) {
      throw new IOException("no trust anchor certificates found at " + path);
    }
    return List.copyOf(certificates);
  }

  private static boolean isCertificateFile(Path p) {
    String name = p.getFileName().toString().toLowerCase(Locale.ROOT);
    return Files.isRegularFile(p)
        && (name.endsWith(".pem") || name.endsWith(".crt") || name.endsWith(".cer"));
  }

  private static List<X509Certificate> read(Path file) throws IOException {
    try (InputStream in = Files.newInputStream(file)) {
      CertificateFactory factory = CertificateFactory.getInstance("X.509");
      List<X509Certificate> out = new ArrayList<>();
      for (Certificate c : factory.generateCertificates(in)) {
        X509Certificate x509 = (X509Certificate) c;
        if (x509.getBasicConstraints() < 0) {
          throw new IOException(file + " contains a certificate that is not a CA certificate");
        }
        out.add(x509);
      }
      return out;
    } catch (CertificateException e) {
      throw new IOException("cannot parse certificates in " + file, e);
    }
  }
}
