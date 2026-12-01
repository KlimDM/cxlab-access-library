package ru.cxlab.access.core.memory;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class InMemoryRoleAssignmentRepositoryTest {

    private final InMemoryRoleAssignmentRepository repository = new InMemoryRoleAssignmentRepository();

    @Test
    @DisplayName("Назначение и отзыв ролей; повторное назначение не дублирует роль")
    void assignAndRevoke() {
        repository.assign("1", "Accountant");
        repository.assign("1", "Accountant");
        repository.assign("1", "Employee");
        repository.revoke("1", "Employee");

        assertEquals(Set.of("Accountant"), repository.rolesOf("1"));
    }

    @Test
    @DisplayName("Нет назначений — пустое множество; отзыв неназначенной роли ничего не делает")
    void emptyAndMissing() {
        repository.revoke("1", "Accountant");

        assertEquals(Set.of(), repository.rolesOf("1"));
    }

    @Test
    @DisplayName("revokeAll удаляет все назначения учетной записи и не трогает другие")
    void revokeAll() {
        repository.assign("1", "Accountant");
        repository.assign("2", "Employee");

        repository.revokeAll("1");

        assertEquals(Set.of(), repository.rolesOf("1"));
        assertEquals(Set.of("Employee"), repository.rolesOf("2"));
    }

    @Test
    @DisplayName("findAll возвращает все назначения; результат нельзя изменить")
    void findAll() {
        repository.assign("1", "Accountant");
        repository.assign("2", "Employee");

        assertEquals(Map.of("1", Set.of("Accountant"), "2", Set.of("Employee")), repository.findAll());
        assertThrows(UnsupportedOperationException.class, () -> repository.findAll().remove("1"));
    }

    @Test
    @DisplayName("Возвращенное множество нельзя изменить")
    void returnedSetIsUnmodifiable() {
        repository.assign("1", "Accountant");

        assertThrows(UnsupportedOperationException.class, () -> repository.rolesOf("1").add("Admin"));
    }
}
