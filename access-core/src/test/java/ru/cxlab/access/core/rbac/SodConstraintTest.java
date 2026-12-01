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

    private final SodConstraint financeSod = new SodConstraint(
            "finance", SodKind.STATIC, Set.of("Accountant", "FinancialController"), 2);

    @Test
    @DisplayName("«Бухгалтер» и «Финансовый контролер» вместе нарушают ограничение с порогом 2")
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
    @DisplayName("Порог: 2 роли из 3 не нарушают ограничение с порогом 3, а 3 из 3 — нарушают")
    void threshold() {
        SodConstraint threeOfThree = new SodConstraint(
                "triple", SodKind.STATIC, Set.of("Accountant", "FinancialController", "Auditor"), 3);

        assertFalse(threeOfThree.isViolatedBy(Set.of(accountant, controller)));
        assertTrue(threeOfThree.isViolatedBy(Set.of(accountant, controller, auditor)));
    }

    @Test
    @DisplayName("Некорректные ограничения отклоняются: меньше 2 ролей, порог вне 2..n, пустое имя")
    void validation() {
        assertThrows(IllegalArgumentException.class,
                () -> new SodConstraint("x", SodKind.STATIC, Set.of("Accountant"), 2));
        assertThrows(IllegalArgumentException.class,
                () -> new SodConstraint("x", SodKind.STATIC, Set.of("A", "B"), 1));
        assertThrows(IllegalArgumentException.class,
                () -> new SodConstraint("x", SodKind.STATIC, Set.of("A", "B"), 3));
        assertThrows(IllegalArgumentException.class,
                () -> new SodConstraint(" ", SodKind.STATIC, Set.of("A", "B"), 2));
        assertThrows(NullPointerException.class,
                () -> new SodConstraint("x", null, Set.of("A", "B"), 2));
    }

    @Test
    @DisplayName("Множество ролей ограничения нельзя изменить снаружи")
    void rolesAreUnmodifiable() {
        assertThrows(UnsupportedOperationException.class, () -> financeSod.roles().add("Admin"));
    }
}
