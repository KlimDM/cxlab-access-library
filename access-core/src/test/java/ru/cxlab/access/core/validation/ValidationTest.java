package ru.cxlab.access.core.validation;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class ValidationTest {

    @Test
    @DisplayName("Безопасный логин — 1–64 видимых ASCII-символа без пробелов и управляющих символов")
    void safeLogin() {
        assertTrue(Validation.isSafeLogin("DSKlimenko"));
        assertTrue(Validation.isSafeLogin("a.b-c_1!"));
        assertFalse(Validation.isSafeLogin("ivan ov"), "пробел");
        assertFalse(Validation.isSafeLogin("ivanov\nLOGIN_SUCCEEDED"), "перевод строки — подделка записи журнала");
        assertFalse(Validation.isSafeLogin("ivanоv"), "кириллическая «о» вместо латинской");
        assertFalse(Validation.isSafeLogin(""));
        assertFalse(Validation.isSafeLogin("a".repeat(65)));
        assertFalse(Validation.isSafeLogin(null));
    }

    @Test
    @DisplayName("Имя (атрибута, правила, операции, типа ресурса): с латинской буквы, далее буквы, цифры, _ . -; 1–64")
    void name() {
        assertTrue(Validation.isName("department"));
        assertTrue(Validation.isName("cost-center.v2_x"));
        assertTrue(Validation.isName("A" + "b".repeat(63)));
        assertFalse(Validation.isName("2level"), "начинается с цифры");
        assertFalse(Validation.isName("_internal"));
        assertFalse(Validation.isName("отдел"));
        assertFalse(Validation.isName("cost center"));
        assertFalse(Validation.isName("A" + "b".repeat(64)));
        assertFalse(Validation.isName(null));
    }

    @Test
    @DisplayName("Обязательная строка: null — NullPointerException, пустая или из пробелов — IllegalArgumentException")
    void requireNonBlank() {
        org.junit.jupiter.api.Assertions.assertEquals("ivanov", Validation.requireNonBlank("ivanov", "login"));
        org.junit.jupiter.api.Assertions.assertThrows(NullPointerException.class,
                () -> Validation.requireNonBlank(null, "login"));
        org.junit.jupiter.api.Assertions.assertEquals("login must not be blank",
                org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                        () -> Validation.requireNonBlank("   ", "login")).getMessage());
    }

    @Test
    @DisplayName("Идентификатор записи и источник входа")
    void identifierAndSource() {
        assertTrue(Validation.isIdentifier("v-1"));
        assertTrue(Validation.isIdentifier("2f9c:abc_1.x"));
        assertFalse(Validation.isIdentifier("v 1"));
        assertFalse(Validation.isIdentifier("a".repeat(129)));
        assertTrue(Validation.isSource("10.0.0.1"));
        assertTrue(Validation.isSource("::1"));
        assertFalse(Validation.isSource("10.0.0.1\nfake"));
    }
}
