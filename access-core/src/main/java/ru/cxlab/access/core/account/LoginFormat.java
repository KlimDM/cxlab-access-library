package ru.cxlab.access.core.account;

import java.util.regex.Pattern;

public final class LoginFormat {

    private static final Pattern ALLOWED = Pattern.compile("[A-Za-z]{3,32}");

    private LoginFormat() {
    }

    public static boolean isAllowed(String login) {
        return login != null && ALLOWED.matcher(login).matches();
    }

    public static String normalize(String login) {
        char[] chars = login.toCharArray();
        for (int i = 0; i < chars.length; i++) {
            char c = chars[i];
            if (c >= 'A' && c <= 'Z') {
                chars[i] = (char) (c + ('a' - 'A'));
            }
        }
        return new String(chars);
    }

    public static boolean sameLogin(String first, String second) {
        return normalize(first).equals(normalize(second));
    }
}
