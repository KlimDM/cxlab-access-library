package ru.cxlab.access.token.exception;

import ru.cxlab.access.token.TokenFailure;

public class InvalidTokenException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    private final TokenFailure failure;

    public InvalidTokenException(TokenFailure failure) {
        super("invalid token");
        this.failure = failure;
    }

    public TokenFailure failure() {
        return failure;
    }
}
