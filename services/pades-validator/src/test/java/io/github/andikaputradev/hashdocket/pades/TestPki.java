package io.github.andikaputradev.hashdocket.pades;

import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.model.SignatureValue;
import eu.europa.esig.dss.model.ToBeSigned;
import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.pades.PAdESSignatureParameters;
import eu.europa.esig.dss.pades.signature.PAdESService;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.font.PDType1Font;
import org.apache.pdfbox.pdmodel.font.Standard14Fonts;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CRLDistPoint;
import org.bouncycastle.asn1.x509.CRLReason;
import org.bouncycastle.asn1.x509.DistributionPoint;
import org.bouncycastle.asn1.x509.DistributionPointName;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

final class TestPki {
  static final String CRL_URL = "http://crl.hashdocket.test/root.crl";
  private static final AtomicLong SERIALS = new AtomicLong(1000);

  final KeyPair rootKeys;
  final X509Certificate root;
  final KeyPair signerKeys;
  final X509Certificate signer;

  private TestPki(KeyPair rootKeys, X509Certificate root, KeyPair signerKeys, X509Certificate signer) {
    this.rootKeys = rootKeys;
    this.root = root;
    this.signerKeys = signerKeys;
    this.signer = signer;
  }

  static TestPki create(String rootName) {
    try {
      KeyPair rootKeys = rsa();
      Instant now = Instant.now();
      X500Name rootDn = new X500Name("CN=" + rootName + ", O=HashDocket Test, C=ID");
      JcaX509ExtensionUtils ext = new JcaX509ExtensionUtils();
      JcaX509v3CertificateBuilder rb =
          new JcaX509v3CertificateBuilder(
              rootDn,
              BigInteger.valueOf(SERIALS.incrementAndGet()),
              Date.from(now.minus(Duration.ofDays(30))),
              Date.from(now.plus(Duration.ofDays(3650))),
              rootDn,
              rootKeys.getPublic());
      rb.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
      rb.addExtension(
          Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
      rb.addExtension(
          Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(rootKeys.getPublic()));
      X509Certificate root = sign(rb, rootKeys.getPrivate());

      KeyPair signerKeys = rsa();
      JcaX509v3CertificateBuilder sb =
          new JcaX509v3CertificateBuilder(
              root,
              BigInteger.valueOf(SERIALS.incrementAndGet()),
              Date.from(now.minus(Duration.ofDays(1))),
              Date.from(now.plus(Duration.ofDays(365))),
              new X500Name("CN=Penandatangan Uji, O=HashDocket Test, C=ID"),
              signerKeys.getPublic());
      sb.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
      sb.addExtension(
          Extension.keyUsage,
          true,
          new KeyUsage(KeyUsage.digitalSignature | KeyUsage.nonRepudiation));
      sb.addExtension(Extension.authorityKeyIdentifier, false, ext.createAuthorityKeyIdentifier(root));
      sb.addExtension(
          Extension.cRLDistributionPoints,
          false,
          new CRLDistPoint(
              new DistributionPoint[] {
                new DistributionPoint(
                    new DistributionPointName(
                        new GeneralNames(new GeneralName(GeneralName.uniformResourceIdentifier, CRL_URL))),
                    null,
                    null)
              }));
      return new TestPki(rootKeys, root, signerKeys, sign(sb, rootKeys.getPrivate()));
    } catch (GeneralSecurityException | IOException | OperatorCreationException e) {
      throw new IllegalStateException(e);
    }
  }

  byte[] crl(boolean revokeSigner) {
    try {
      Instant now = Instant.now();
      X509v2CRLBuilder b =
          new X509v2CRLBuilder(
              new X500Name(root.getSubjectX500Principal().getName()), Date.from(now.minusSeconds(5)));
      b.setNextUpdate(Date.from(now.plus(Duration.ofDays(7))));
      b.addExtension(
          Extension.authorityKeyIdentifier, false, new JcaX509ExtensionUtils().createAuthorityKeyIdentifier(root));
      if (revokeSigner) {
        b.addCRLEntry(signer.getSerialNumber(), Date.from(now.minus(Duration.ofHours(1))), CRLReason.keyCompromise);
      }
      return b.build(new JcaContentSignerBuilder("SHA256withRSA").build(rootKeys.getPrivate())).getEncoded();
    } catch (GeneralSecurityException | IOException | OperatorCreationException e) {
      throw new IllegalStateException(e);
    }
  }

  byte[] signedPdf(byte[] unsigned) {
    try {
      PAdESService service = new PAdESService(new CommonCertificateVerifier());
      PAdESSignatureParameters params = new PAdESSignatureParameters();
      params.setSignatureLevel(SignatureLevel.PAdES_BASELINE_B);
      params.setDigestAlgorithm(DigestAlgorithm.SHA256);
      params.setSigningCertificate(new CertificateToken(signer));
      params.setCertificateChain(List.of(new CertificateToken(signer), new CertificateToken(root)));
      DSSDocument doc = new InMemoryDocument(unsigned);
      ToBeSigned tbs = service.getDataToSign(doc, params);
      Signature s = Signature.getInstance("SHA256withRSA");
      s.initSign(signerKeys.getPrivate());
      s.update(tbs.getBytes());
      SignatureValue value = new SignatureValue(SignatureAlgorithm.RSA_SHA256, s.sign());
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      service.signDocument(doc, params, value).writeTo(out);
      return out.toByteArray();
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(e);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  static byte[] unsignedPdf(String text) {
    try (PDDocument pdf = new PDDocument(); ByteArrayOutputStream out = new ByteArrayOutputStream()) {
      PDPage page = new PDPage();
      pdf.addPage(page);
      try (PDPageContentStream content = new PDPageContentStream(pdf, page)) {
        content.beginText();
        content.setFont(new PDType1Font(Standard14Fonts.FontName.HELVETICA), 12);
        content.newLineAtOffset(72, 720);
        content.showText(text);
        content.endText();
      }
      pdf.save(out);
      return out.toByteArray();
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  private static KeyPair rsa() throws GeneralSecurityException {
    KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
    g.initialize(2048);
    return g.generateKeyPair();
  }

  private static X509Certificate sign(JcaX509v3CertificateBuilder builder, PrivateKey key)
      throws OperatorCreationException, GeneralSecurityException {
    return new JcaX509CertificateConverter()
        .getCertificate(builder.build(new JcaContentSignerBuilder("SHA256withRSA").build(key)));
  }
}
