package ru.cxlab.access.core.auth;

import java.util.Arrays;
import java.util.Optional;
import ru.cxlab.access.core.account.LoginFormat;

public final class DefaultPasswordPolicy implements PasswordPolicy {

    public static final int DEFAULT_MIN_LENGTH = 12;
    public static final int MAX_LENGTH = 128;

    private final int minLength;

    public DefaultPasswordPolicy() {
        this(DEFAULT_MIN_LENGTH);
    }

    public DefaultPasswordPolicy(int minLength) {
        if (minLength < 8 || minLength > MAX_LENGTH) {
            throw new IllegalArgumentException("minLength must be between 8 and " + MAX_LENGTH);
        }
        this.minLength = minLength;
    }

    @Override
    public Optional<String> violation(String login, char[] password) {
        if (password == null || password.length < minLength) {
            return Optional.of("TOO_SHORT");
        }
        if (password.length > MAX_LENGTH) {
            return Optional.of("TOO_LONG");
        }
        if (allSame(password)) {
            return Optional.of("REPEATED_CHARACTER");
        }
        if (characterClasses(password) < 3) {
            return Optional.of("TOO_SIMPLE");
        }
        if (login != null && login.length() >= 3 && containsIgnoreAsciiCase(password, login)) {
            return Optional.of("CONTAINS_LOGIN");
        }
        return Optional.empty();
    }

    private static boolean allSame(char[] password) {
        for (char c : password) {
            if (c != password[0]) {
                return false;
            }
        }
        return true;
    }

    private static int characterClasses(char[] password) {
        boolean lower = false;
        boolean upper = false;
        boolean digit = false;
        boolean other = false;
        for (char c : password) {
            if (Character.isLowerCase(c)) {
                lower = true;
            } else if (Character.isUpperCase(c)) {
                upper = true;
            } else if (Character.isDigit(c)) {
                digit = true;
            } else {
                other = true;
            }
        }
        return (lower ? 1 : 0) + (upper ? 1 : 0) + (digit ? 1 : 0) + (other ? 1 : 0);
    }

    private static boolean containsIgnoreAsciiCase(char[] password, String login) {
        String needle = LoginFormat.normalize(login);
        char[] haystack = password.clone();
        try {
            for (int i = 0; i < haystack.length; i++) {
                if (haystack[i] >= 'A' && haystack[i] <= 'Z') {
                    haystack[i] = (char) (haystack[i] + ('a' - 'A'));
                }
            }
            for (int i = 0; i + needle.length() <= haystack.length; i++) {
                if (matchesAt(haystack, i, needle)) {
                    return true;
                }
            }
            return false;
        } finally {
            Arrays.fill(haystack, '\0');
        }
    }

    private static boolean matchesAt(char[] haystack, int offset, String needle) {
        for (int j = 0; j < needle.length(); j++) {
            if (haystack[offset + j] != needle.charAt(j)) {
                return false;
            }
        }
        return true;
    }
}
