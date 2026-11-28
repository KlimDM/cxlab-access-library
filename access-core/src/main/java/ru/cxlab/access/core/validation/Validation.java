package ru.cxlab.access.core.validation;

import java.util.Objects;
import java.util.regex.Pattern;

public final class Validation {

    private static final Pattern SAFE_LOGIN = Pattern.compile("[\\x21-\\x7E]{1,64}");
    private static final Pattern NAME = Pattern.compile("[A-Za-z][A-Za-z0-9_.-]{0,63}");
    private static final Pattern IDENTIFIER = Pattern.compile("[A-Za-z0-9_.:-]{1,128}");
    private static final Pattern SOURCE = Pattern.compile("[A-Za-z0-9.:_-]{1,64}");

    private Validation() {
    }

    public static String requireNonBlank(String value, String name) {
        Objects.requireNonNull(value, name);
        if (value.isBlank()) {
            throw new IllegalArgumentException(name + " must not be blank");
        }
        return value;
    }

    public static boolean isSafeLogin(String value) {
        return value != null && SAFE_LOGIN.matcher(value).matches();
    }

    public static boolean isName(String value) {
        return value != null && NAME.matcher(value).matches();
    }

    public static boolean isIdentifier(String value) {
        return value != null && IDENTIFIER.matcher(value).matches();
    }

    public static boolean isSource(String value) {
        return value != null && SOURCE.matcher(value).matches();
    }
}
