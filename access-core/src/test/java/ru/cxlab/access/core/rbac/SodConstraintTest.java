package ru.cxlab.access.core.rbac;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Set;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class SodConstraintTest {

    private final Role accountant = new Role("Accountant");
    private final Role controller = new Role("FinancialController");
    private final Role auditor = new Role("Auditor");
    private final Role employee = new Role("Employee");

    private final SodConstraint financeSod = new SodConstraint("finance", Set.of("Accountant", "FinancialController"));

    @Test
    @DisplayName("«Бухгалтер» и «Финансовый контролер» вместе нарушают ограничение")
    void violatedByBothRoles() {
        assertTrue(financeSod.isViolatedBy(Set.of(accountant, controller)));
    }

    @Test
    @DisplayName("Одна роль из ограничения и посторонние роли — не нарушение")
    void notViolatedBySingleRole() {
        assertFalse(financeSod.isViolatedBy(Set.of(accountant, employee)));
        assertFalse(financeSod.isViolatedBy(Set.of()));
    }

    @Test
    @DisplayName("Наследование учитывается — старшая роль «содержит» конфликтующую младшую")
    void violatedThroughInheritance() {
        Role chiefAccountant = new Role("ChiefAccountant");
        chiefAccountant.inherit(accountant);

        assertTrue(financeSod.isViolatedBy(Set.of(chiefAccountant, controller)));
    }

    @Test
    @DisplayName("Одна роль, наследующая обе конфликтующие, тоже нарушает ограничение")
    void violatedBySingleRoleInheritingBoth() {
        Role superRole = new Role("Super");
        superRole.inherit(accountant);
        superRole.inherit(controller);

        assertTrue(financeSod.isViolatedBy(Set.of(superRole)));
    }

    @Test
    @DisplayName("В ограничении из трех ролей конфликтует любая пара")
    void anyPairOfThreeConflicts() {
        SodConstraint triple = new SodConstraint("triple", Set.of("Accountant", "FinancialController", "Auditor"));

        assertTrue(triple.isViolatedBy(Set.of(accountant, auditor)));
        assertTrue(triple.isViolatedBy(Set.of(controller, auditor)));
        assertFalse(triple.isViolatedBy(Set.of(auditor, employee)));
    }

    @Test
    @DisplayName("Некорректные ограничения отклоняются: меньше 2 ролей, пустое имя, пустое имя роли")
    void validation() {
        assertThrows(IllegalArgumentException.class, () -> new SodConstraint("x", Set.of("Accountant")));
        assertThrows(IllegalArgumentException.class, () -> new SodConstraint(" ", Set.of("A", "B")));
        assertThrows(IllegalArgumentException.class, () -> new SodConstraint("x", Set.of("A", " ")));
        assertThrows(NullPointerException.class, () -> new SodConstraint("x", null));
    }

    @Test
    @DisplayName("Множество ролей ограничения нельзя изменить снаружи")
    void rolesAreUnmodifiable() {
        assertThrows(UnsupportedOperationException.class, () -> financeSod.roles().add("Admin"));
    }
}
