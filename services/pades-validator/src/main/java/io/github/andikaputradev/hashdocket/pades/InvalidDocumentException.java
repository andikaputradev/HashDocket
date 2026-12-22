package io.github.andikaputradev.hashdocket.pades;

public final class InvalidDocumentException extends Exception {
  private static final long serialVersionUID = 1L;

  public InvalidDocumentException(String message) {
    super(message);
  }

  public InvalidDocumentException(String message, Throwable cause) {
    super(message, cause);
  }
}
