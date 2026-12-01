package ru.cxlab.access.core.account;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class AccountTest {

    @Test
    @DisplayName("Новая учетная запись активна")
    void newAccountIsActive() {
        Account account = new Account("1", "ivanov", Map.of());

        assertEquals(AccountState.ACTIVE, account.state());
        assertTrue(account.isActive());
    }

    @Test
    @DisplayName("Заблокированная учетная запись не активна; повторная блокировка ничего не меняет")
    void block() {
        Account account = new Account("1", "ivanov", Map.of());

        account.block();
        account.block();

        assertEquals(AccountState.BLOCKED, account.state());
        assertFalse(account.isActive());
    }

    @Test
    @DisplayName("Атрибуты копируются: изменение исходного отображения не влияет на учетную запись")
    void attributesAreCopied() {
        Map<String, String> source = new HashMap<>();
        source.put("department", "finance");
        Account account = new Account("1", "ivanov", source);

        source.put("department", "it");

        assertEquals(Map.of("department", "finance"), account.attributes());
        assertThrows(UnsupportedOperationException.class, () -> account.attributes().put("x", "y"));
    }

    @Test
    @DisplayName("Базовый инвариант: логин — печатные символы ASCII без пробелов и управляющих символов, 1–64")
    void loginBaseInvariant() {
        assertEquals("DSKlimenko", new Account("1", "DSKlimenko", Map.of()).login(), "хранится как задан");
        assertThrows(IllegalArgumentException.class, () -> new Account("1", "evil\nSUCCESS", Map.of()));
        assertThrows(IllegalArgumentException.class, () -> new Account("1", "iv anov", Map.of()));
        assertThrows(IllegalArgumentException.class, () -> new Account("1", "иванов", Map.of()));
        assertThrows(IllegalArgumentException.class, () -> new Account("1", "a".repeat(65), Map.of()));
        assertThrows(NullPointerException.class, () -> new Account("1", null, Map.of()));
    }

    @Test
    @DisplayName("Атрибуты можно заменить после создания (сотрудник сменил отдел)")
    void changeAttributes() {
        Account account = new Account("1", "ivanov", Map.of("department", "finance"));

        account.changeAttributes(Map.of("department", "it", "position", "engineer"));

        assertEquals(Map.of("department", "it", "position", "engineer"), account.attributes());
    }

    @Test
    @DisplayName("Недопустимое имя атрибута отклоняется; атрибуты при этом не меняются")
    void rejectsInvalidAttributeName() {
        Account account = new Account("1", "ivanov", Map.of("department", "finance"));

        assertThrows(IllegalArgumentException.class, () -> account.changeAttributes(Map.of("bad\nname", "x")));
        assertThrows(IllegalArgumentException.class, () -> new Account("2", "petrov", Map.of("1st", "x")));
        assertEquals(Map.of("department", "finance"), account.attributes());
    }

    @Test
    @DisplayName("Учетные записи равны по идентификатору; пустые идентификатор и логин отклоняются")
    void identityAndValidation() {
        assertEquals(new Account("1", "ivanov", Map.of()), new Account("1", "petrov", Map.of()));
        assertThrows(IllegalArgumentException.class, () -> new Account(" ", "ivanov", Map.of()));
        assertThrows(IllegalArgumentException.class, () -> new Account("1", "", Map.of()));
        assertThrows(NullPointerException.class, () -> new Account("1", "ivanov", null));
    }
}
