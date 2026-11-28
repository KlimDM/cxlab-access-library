package ru.cxlab.access.core.auth;

public interface IdentityVerifier<C> {

    String verify(C credentials);
}
