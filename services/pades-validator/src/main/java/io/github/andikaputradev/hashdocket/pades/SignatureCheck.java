package io.github.andikaputradev.hashdocket.pades;

import com.fasterxml.jackson.annotation.JsonValue;
import java.util.Locale;

public enum SignatureCheck {
  VALID,
  INVALID,
  ABSENT,
  INDETERMINATE;

  @JsonValue
  public String wireName() {
    return name().toLowerCase(Locale.ROOT);
  }
}
