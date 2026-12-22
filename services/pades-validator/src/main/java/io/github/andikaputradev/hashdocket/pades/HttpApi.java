package io.github.andikaputradev.hashdocket.pades;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public final class HttpApi implements AutoCloseable {
  private static final Logger LOG = LoggerFactory.getLogger(HttpApi.class);
  private static final ObjectMapper JSON =
      JsonMapper.builder()
          .addModule(new JavaTimeModule())
          .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS)
          .build();

  private final PadesValidator validator;
  private final int maxBodyBytes;
  private final List<String> allowedOrigins;
  private final Semaphore inFlight;
  private final ExecutorService executor;
  private final HttpServer server;

  public HttpApi(
      PadesValidator validator,
      String host,
      int port,
      int maxBodyBytes,
      int workers,
      List<String> allowedOrigins)
      throws IOException {
    this.validator = validator;
    this.maxBodyBytes = maxBodyBytes;
    this.allowedOrigins = List.copyOf(allowedOrigins);
    this.inFlight = new Semaphore(workers);
    this.executor = Executors.newFixedThreadPool(workers + 2);
    this.server = HttpServer.create(new InetSocketAddress(host, port), 64);
    server.setExecutor(executor);
    server.createContext("/", this::handle);
  }

  public void start() {
    server.start();
  }

  public int port() {
    return server.getAddress().getPort();
  }

  @Override
  public void close() {
    server.stop(5);
    executor.shutdown();
    try {
      if (!executor.awaitTermination(10, TimeUnit.SECONDS)) {
        executor.shutdownNow();
      }
    } catch (InterruptedException e) {
      executor.shutdownNow();
      Thread.currentThread().interrupt();
    }
  }

  private void handle(HttpExchange exchange) throws IOException {
    long started = System.nanoTime();
    int status = 500;
    try (exchange) {
      securityHeaders(exchange);
      String path = exchange.getRequestURI().getPath();
      String method = exchange.getRequestMethod();
      if ("/healthz".equals(path) && "GET".equals(method)) {
        status = send(exchange, 200, Map.of("status", "ok"));
      } else if ("/v0/validate".equals(path)) {
        cors(exchange);
        status =
            switch (method) {
              case "OPTIONS" -> preflight(exchange);
              case "POST" -> validate(exchange);
              default -> send(exchange, 405, Map.of("error", "method_not_allowed"));
            };
      } else {
        status = send(exchange, 404, Map.of("error", "not_found"));
      }
    } catch (RuntimeException e) {
      LOG.error("request failed", e);
      throw e;
    } finally {
      LOG.info(
          "{} {} {} {}ms",
          exchange.getRequestMethod(),
          exchange.getRequestURI().getPath(),
          status,
          TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started));
    }
  }

  private int validate(HttpExchange exchange) throws IOException {
    String type = exchange.getRequestHeaders().getFirst("Content-Type");
    byte[] body;
    try (InputStream in = exchange.getRequestBody()) {
      body = in.readNBytes(maxBodyBytes + 1);
      if (body.length > maxBodyBytes) {
        exchange.getResponseHeaders().set("Connection", "close");
        return send(exchange, 413, Map.of("error", "document_too_large"));
      }
    }
    if (type == null || !type.toLowerCase(Locale.ROOT).startsWith("application/pdf")) {
      return send(exchange, 415, Map.of("error", "expected_application_pdf"));
    }
    if (!inFlight.tryAcquire()) {
      exchange.getResponseHeaders().set("Retry-After", "5");
      return send(exchange, 503, Map.of("error", "busy"));
    }
    try {
      return send(exchange, 200, validator.validate(body));
    } catch (InvalidDocumentException e) {
      return send(exchange, 422, Map.of("error", "unreadable_pdf"));
    } finally {
      inFlight.release();
    }
  }

  private int preflight(HttpExchange exchange) throws IOException {
    exchange.getResponseHeaders().set("Access-Control-Allow-Methods", "POST");
    exchange.getResponseHeaders().set("Access-Control-Allow-Headers", "Content-Type");
    exchange.getResponseHeaders().set("Access-Control-Max-Age", "600");
    exchange.sendResponseHeaders(204, -1);
    return 204;
  }

  private void cors(HttpExchange exchange) {
    String origin = exchange.getRequestHeaders().getFirst("Origin");
    if (origin != null && allowedOrigins.contains(origin)) {
      exchange.getResponseHeaders().set("Access-Control-Allow-Origin", origin);
      exchange.getResponseHeaders().add("Vary", "Origin");
    }
  }

  private static void securityHeaders(HttpExchange exchange) {
    var h = exchange.getResponseHeaders();
    h.set("X-Content-Type-Options", "nosniff");
    h.set("Cache-Control", "no-store");
    h.set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'");
    h.set("Referrer-Policy", "no-referrer");
  }

  private static int send(HttpExchange exchange, int status, Object payload) throws IOException {
    byte[] bytes = JSON.writeValueAsBytes(payload);
    exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
    exchange.sendResponseHeaders(status, bytes.length);
    try (OutputStream out = exchange.getResponseBody()) {
      out.write(bytes);
    }
    return status;
  }
}
