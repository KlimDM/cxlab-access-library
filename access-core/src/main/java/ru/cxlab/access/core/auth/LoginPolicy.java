package ru.cxlab.access.core.auth;

public interface LoginPolicy {

    boolean isAllowed(String login);
}
