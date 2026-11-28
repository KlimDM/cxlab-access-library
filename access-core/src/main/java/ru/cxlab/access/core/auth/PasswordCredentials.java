package ru.cxlab.access.core.auth;

import java.util.Arrays;
import java.util.Objects;

public final class PasswordCredentials {

    private final String login;
    private final char[] password;
    private final String source;

    public PasswordCredentials(String login, char[] password, String source) {
        this.login = Objects.requireNonNull(login, "login");
        this.password = Objects.requireNonNull(password, "password").clone();
        this.source = Objects.requireNonNull(source, "source");
    }

    public String login() {
        return login;
    }

    public char[] password() {
        return password.clone();
    }

    public String source() {
        return source;
    }

    public void wipe() {
        Arrays.fill(password, '\0');
    }

    @Override
    public String toString() {
        return "PasswordCredentials[login=" + login + ", password=***]";
    }
}
