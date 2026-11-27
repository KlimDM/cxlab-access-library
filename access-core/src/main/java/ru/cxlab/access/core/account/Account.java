package ru.cxlab.access.core.account;

import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import ru.cxlab.access.core.validation.Validation;

public final class Account {


    private final String id;
    private final String login;
    private volatile Map<String, String> attributes;
    private volatile AccountState state = AccountState.ACTIVE;
    private volatile String passwordHash;

    public Account(String id, String login, Map<String, String> attributes) {
        this.id = Validation.requireNonBlank(id, "id");
        Objects.requireNonNull(login, "login");
        if (!Validation.isSafeLogin(login)) {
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

    public Optional<String> passwordHash() {
        return Optional.ofNullable(passwordHash);
    }

    public void changePasswordHash(String encodedHash) {
        Objects.requireNonNull(encodedHash, "encodedHash");
        if (!encodedHash.startsWith("$")) {
            throw new IllegalArgumentException("password must be stored as an encoded hash");
        }
        passwordHash = encodedHash;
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
            if (!Validation.isName(key)) {
                throw new IllegalArgumentException("invalid attribute name");
            }
        }
        return copy;
    }
}
