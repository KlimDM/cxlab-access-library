package ru.cxlab.access.core.auth;

import java.util.Optional;

public interface PasswordPolicy {

    Optional<String> violation(String login, char[] password);
}
