package ru.cxlab.access.core.exception;

public class AuthenticationFailedException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public AuthenticationFailedException() {
        super("authentication failed");
    }
}
