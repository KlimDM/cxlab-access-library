package ru.cxlab.access.core.account;

import java.util.Map;
import java.util.Objects;
import java.util.regex.Pattern;

public final class Account {

    private static final Pattern SAFE_LOGIN = Pattern.compile("[\\x21-\\x7E]{1,64}");
    private static final Pattern ATTRIBUTE_KEY = Pattern.compile("[A-Za-z][A-Za-z0-9_.-]{0,63}");

    private final String id;
    private final String login;
    private volatile Map<String, String> attributes;
    private volatile AccountState state = AccountState.ACTIVE;

    public Account(String id, String login, Map<String, String> attributes) {
        this.id = requireNonBlank(id, "id");
        Objects.requireNonNull(login, "login");
        if (!SAFE_LOGIN.matcher(login).matches()) {
            throw new IllegalArgumentException("login must be 1-64 printable ASCII characters without spaces");
        }
        this.login = login;
        this.attributes = copyAttributes(attributes);
    }

    public String id() {
        return id;
    }

    public String login() {
        return login;
    }

    public Map<String, String> attributes() {
        return Map.copyOf(attributes);
    }

    public void changeAttributes(Map<String, String> newAttributes) {
        attributes = copyAttributes(newAttributes);
    }

    public AccountState state() {
        return state;
    }

    public boolean isActive() {
        return state == AccountState.ACTIVE;
    }

    public void block() {
        state = AccountState.BLOCKED;
    }

    @Override
    public boolean equals(Object other) {
        return this == other || other instanceof Account account && id.equals(account.id);
    }

    @Override
    public int hashCode() {
        return id.hashCode();
    }

    @Override
    public String toString() {
        return "Account[" + id + "]";
    }

    private static Map<String, String> copyAttributes(Map<String, String> source) {
        Map<String, String> copy = Map.copyOf(Objects.requireNonNull(source, "attributes"));
        for (String key : copy.keySet()) {
            if (!ATTRIBUTE_KEY.matcher(key).matches()) {
                throw new IllegalArgumentException("invalid attribute name");
            }
        }
        return copy;
    }

    private static String requireNonBlank(String value, String name) {
        Objects.requireNonNull(value, name);
        if (value.isBlank()) {
            throw new IllegalArgumentException(name + " must not be blank");
        }
        return value;
    }
}
