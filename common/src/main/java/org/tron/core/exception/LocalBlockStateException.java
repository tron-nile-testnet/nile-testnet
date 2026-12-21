package org.tron.core.exception;

/** Block processing stopped because the local parent view could not be read or verified. */
public class LocalBlockStateException extends RuntimeException {

  public LocalBlockStateException(String message, Throwable cause) {
    super(message, cause);
  }
}
