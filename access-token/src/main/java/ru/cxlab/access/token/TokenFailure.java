package ru.cxlab.access.token;

public enum TokenFailure {

    MALFORMED,

    UNKNOWN_KEY,

    BAD_SIGNATURE,

    EXPIRED,

    REVOKED,

    SESSION_CLOSED
}
