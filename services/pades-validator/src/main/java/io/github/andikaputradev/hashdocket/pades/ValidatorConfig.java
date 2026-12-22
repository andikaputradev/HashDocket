package io.github.andikaputradev.hashdocket.pades;

import java.net.URI;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

public record ValidatorConfig(
    String host,
    int port,
    Path trustAnchors,
    boolean onlineRevocation,
    int networkTimeoutMillis,
    int maxBodyBytes,
    int workers,
    List<String> allowedOrigins) {

  public static ValidatorConfig fromEnv(Map<String, String> env) {
    Function<String, String> get = env::get;
    String anchors = get.apply("TRUST_ANCHORS_PATH");
    if (anchors == null || anchors.isBlank()) {
      throw new IllegalArgumentException("TRUST_ANCHORS_PATH is required");
    }
    return new ValidatorConfig(
        orDefault(get.apply("HOST"), "0.0.0.0"),
        intIn(get.apply("PORT"), 8082, 1, 65_535, "PORT"),
        Path.of(anchors),
        bool(get.apply("ONLINE_REVOCATION"), true, "ONLINE_REVOCATION"),
        intIn(get.apply("NETWORK_TIMEOUT_MS"), 10_000, 500, 60_000, "NETWORK_TIMEOUT_MS"),
        intIn(get.apply("MAX_BODY_BYTES"), 20 * 1024 * 1024, 1024, 100 * 1024 * 1024, "MAX_BODY_BYTES"),
        intIn(
            get.apply("WORKERS"),
            Math.max(2, Runtime.getRuntime().availableProcessors()),
            1,
            256,
            "WORKERS"),
        origins(get.apply("ALLOWED_ORIGINS")));
  }

  private static String orDefault(String value, String fallback) {
    return value == null || value.isBlank() ? fallback : value;
  }

  private static int intIn(String raw, int fallback, int min, int max, String name) {
    if (raw == null || raw.isBlank()) {
      return fallback;
    }
    try {
      int v = Integer.parseInt(raw.trim());
      if (v < min || v > max) {
        throw new IllegalArgumentException(name + " must be between " + min + " and " + max);
      }
      return v;
    } catch (NumberFormatException e) {
      throw new IllegalArgumentException(name + " must be an integer", e);
    }
  }

  private static boolean bool(String raw, boolean fallback, String name) {
    if (raw == null || raw.isBlank()) {
      return fallback;
    }
    return switch (raw.trim()) {
      case "true" -> true;
      case "false" -> false;
      default -> throw new IllegalArgumentException(name + " must be true or false");
    };
  }

  private static List<String> origins(String raw) {
    if (raw == null || raw.isBlank()) {
      return List.of();
    }
    List<String> list = Arrays.stream(raw.split(",")).map(String::trim).filter(s -> !s.isEmpty()).toList();
    for (String origin : list) {
      URI uri = URI.create(origin);
      boolean ok =
          ("https".equals(uri.getScheme()) || "http".equals(uri.getScheme()))
              && uri.getHost() != null
              && (uri.getPath() == null || uri.getPath().isEmpty())
              && uri.getQuery() == null;
      if (!ok) {
        throw new IllegalArgumentException("ALLOWED_ORIGINS entry is not an origin: " + origin);
      }
    }
    return List.copyOf(list);
  }
}
