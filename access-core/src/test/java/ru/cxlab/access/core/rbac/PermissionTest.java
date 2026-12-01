package ru.cxlab.access.core.rbac;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class PermissionTest {

    private final Permission updateRequest = new Permission("request", "update");

    @Test
    @DisplayName("Разрешение покрывает точно совпадающую пару «тип ресурса — операция»")
    void coversExactPair() {
        assertTrue(updateRequest.covers("request", "update"));
    }

    @Test
    @DisplayName("Разрешение не покрывает другую операцию или другой тип ресурса")
    void doesNotCoverOtherPair() {
        assertFalse(updateRequest.covers("request", "delete"));
        assertFalse(updateRequest.covers("invoice", "update"));
    }

    @Test
    @DisplayName("Нет шаблонов и частичных совпадений")
    void noWildcardsOrPartialMatch() {
        assertFalse(new Permission("request", "*").covers("request", "update"));
        assertFalse(updateRequest.covers("req", "update"));
        assertFalse(updateRequest.covers("REQUEST", "UPDATE"));
    }

    @Test
    @DisplayName("Null в запросе — не покрывается")
    void nullIsNotCovered() {
        assertFalse(updateRequest.covers(null, "update"));
        assertFalse(updateRequest.covers("request", null));
    }

    @Test
    @DisplayName("Разрешения с одинаковыми значениями равны")
    void valueEquality() {
        assertEquals(updateRequest, new Permission("request", "update"));
    }

    @Test
    @DisplayName("Пустой тип ресурса или операция отклоняются")
    void rejectsBlankOrNull() {
        assertThrows(IllegalArgumentException.class, () -> new Permission(" ", "update"));
        assertThrows(IllegalArgumentException.class, () -> new Permission("request", ""));
        assertThrows(NullPointerException.class, () -> new Permission(null, "update"));
        assertThrows(NullPointerException.class, () -> new Permission("request", null));
    }
}
