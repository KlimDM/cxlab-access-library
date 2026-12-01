package ru.cxlab.access.core.account;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class LoginFormatTest {

    @Test
    @DisplayName("Допустимы только латинские буквы, длина 3–32")
    void allowedFormat() {
        assertTrue(LoginFormat.isAllowed("dklimenko"));
        assertTrue(LoginFormat.isAllowed("DSKlimenko"));
        assertTrue(LoginFormat.isAllowed("abc"));
        assertTrue(LoginFormat.isAllowed("a".repeat(32)));
    }

    @Test
    @DisplayName("Цифры, спецсимволы, кириллица, неверная длина — недопустимы")
    void rejectedFormat() {
        assertFalse(LoginFormat.isAllowed("ivanov2"), "цифра");
        assertFalse(LoginFormat.isAllowed("i.ivanov"), "точка");
        assertFalse(LoginFormat.isAllowed("иванов"), "кириллица");
        assertFalse(LoginFormat.isAllowed("ivаnov"), "кириллическая «а» среди латиницы");
        assertFalse(LoginFormat.isAllowed("ab"), "короче 3");
        assertFalse(LoginFormat.isAllowed("a".repeat(33)), "длиннее 32");
        assertFalse(LoginFormat.isAllowed(""));
        assertFalse(LoginFormat.isAllowed(null));
    }

    @Test
    @DisplayName("Сравнение без учета регистра: DSKlimenko и dsklimenko — один логин")
    void caseInsensitiveComparison() {
        assertTrue(LoginFormat.sameLogin("DSKlimenko", "dsklimenko"));
        assertFalse(LoginFormat.sameLogin("dklimenko", "dsklimenko"));
        assertEquals("dsklimenko", LoginFormat.normalize("DSKlimenko"));
    }

    @Test
    @DisplayName("Перевод регистра затрагивает только латиницу A–Z")
    void normalizeOnlyAsciiLetters() {
        assertEquals("abc-ПРИВЕТ-İ", LoginFormat.normalize("ABC-ПРИВЕТ-İ"));
    }
}
