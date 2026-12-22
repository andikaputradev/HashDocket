package io.github.andikaputradev.hashdocket.pades;

import eu.europa.esig.dss.spi.validation.CertificateVerifier;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public final class Main {
  private static final Logger LOG = LoggerFactory.getLogger(Main.class);

  private Main() {}

  public static void main(String[] args) throws Exception {
    System.setProperty("sun.net.httpserver.maxReqTime", "30");
    System.setProperty("sun.net.httpserver.maxRspTime", "120");
    ValidatorConfig config = ValidatorConfig.fromEnv(System.getenv());
    List<X509Certificate> anchors = TrustAnchors.load(config.trustAnchors());
    CertificateVerifier verifier =
        config.onlineRevocation()
            ? Verifiers.online(anchors, config.networkTimeoutMillis())
            : Verifiers.offline(anchors);
    HttpApi api =
        new HttpApi(
            new PadesValidator(verifier, Clock.systemUTC()),
            config.host(),
            config.port(),
            config.maxBodyBytes(),
            config.workers(),
            config.allowedOrigins());
    CountDownLatch stopped = new CountDownLatch(1);
    Runtime.getRuntime()
        .addShutdownHook(
            new Thread(
                () -> {
                  LOG.info("shutting down");
                  api.close();
                  stopped.countDown();
                }));
    api.start();
    LOG.info(
        "listening on {}:{} with {} trust anchor(s), online revocation {}",
        config.host(),
        api.port(),
        anchors.size(),
        config.onlineRevocation());
    stopped.await();
  }
}
