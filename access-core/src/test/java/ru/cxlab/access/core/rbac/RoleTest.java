package ru.cxlab.access.core.rbac;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Set;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import ru.cxlab.access.core.exception.HierarchyCycleException;

class RoleTest {

    private static final Permission READ_REQUEST = new Permission("request", "read");
    private static final Permission UPDATE_REQUEST = new Permission("request", "update");
    private static final Permission APPROVE_REQUEST = new Permission("request", "approve");
    private static final Permission READ_REPORT = new Permission("report", "read");

    @Test
    @DisplayName("Эффективные права роли без наследования — ее собственные разрешения")
    void directPermissions() {
        Role employee = new Role("Employee");
        employee.grant(READ_REQUEST);
        employee.grant(UPDATE_REQUEST);

        assertEquals(Set.of(READ_REQUEST, UPDATE_REQUEST), employee.effectivePermissions());
    }

    @Test
    @DisplayName("Отозванное разрешение исчезает из прав роли")
    void revokePermission() {
        Role employee = new Role("Employee");
        employee.grant(READ_REQUEST);
        employee.grant(UPDATE_REQUEST);
        employee.revoke(UPDATE_REQUEST);

        assertEquals(Set.of(READ_REQUEST), employee.effectivePermissions());
    }

    @Test
    @DisplayName("Старшая роль получает права младших транзитивно (A → B → C)")
    void transitiveInheritance() {
        Role employee = new Role("Employee");
        employee.grant(READ_REQUEST);
        Role manager = new Role("Manager");
        manager.grant(APPROVE_REQUEST);
        manager.inherit(employee);
        Role director = new Role("Director");
        director.grant(READ_REPORT);
        director.inherit(manager);

        assertEquals(Set.of(READ_REQUEST, APPROVE_REQUEST, READ_REPORT), director.effectivePermissions());
        assertEquals(Set.of(READ_REQUEST), employee.effectivePermissions(), "младшая роль не получает права старших");
    }

    @Test
    @DisplayName("Изменение прав младшей роли сразу отражается у старшей")
    void inheritanceIsLive() {
        Role employee = new Role("Employee");
        Role manager = new Role("Manager");
        manager.inherit(employee);

        employee.grant(UPDATE_REQUEST);

        assertTrue(manager.effectivePermissions().contains(UPDATE_REQUEST));
    }

    @Test
    @DisplayName("Ромб в иерархии — общая младшая роль учитывается один раз")
    void diamondInheritance() {
        Role base = new Role("Base");
        base.grant(READ_REQUEST);
        Role left = new Role("Left");
        left.inherit(base);
        Role right = new Role("Right");
        right.inherit(base);
        Role top = new Role("Top");
        top.inherit(left);
        top.inherit(right);

        assertEquals(Set.of(READ_REQUEST), top.effectivePermissions());
        assertEquals(Set.of(top, left, right, base), top.juniorsClosure());
    }

    @Test
    @DisplayName("После разрыва наследования права младшей роли не действуют")
    void disinherit() {
        Role employee = new Role("Employee");
        employee.grant(READ_REQUEST);
        Role manager = new Role("Manager");
        manager.inherit(employee);
        manager.disinherit(employee);

        assertEquals(Set.of(), manager.effectivePermissions());
    }

    @Test
    @DisplayName("Цикл в иерархии отклоняется")
    void rejectsCycle() {
        Role a = new Role("A");
        Role b = new Role("B");
        Role c = new Role("C");
        a.inherit(b);
        b.inherit(c);

        assertThrows(HierarchyCycleException.class, () -> c.inherit(a));
        assertEquals(Set.of(), c.juniors(), "неудачная попытка не меняет иерархию");
    }

    @Test
    @DisplayName("Роль не может наследовать саму себя")
    void rejectsSelfInheritance() {
        Role a = new Role("A");

        assertThrows(HierarchyCycleException.class, () -> a.inherit(a));
    }

    @Test
    @DisplayName("Замыкание младших ролей всегда содержит саму роль")
    void closureContainsSelf() {
        Role a = new Role("A");

        assertEquals(Set.of(a), a.juniorsClosure());
    }

    @Test
    @DisplayName("Роли с одинаковым именем равны; пустое имя отклоняется")
    void identityAndValidation() {
        assertEquals(new Role("Accountant"), new Role("Accountant"));
        assertThrows(IllegalArgumentException.class, () -> new Role(" "));
        assertThrows(NullPointerException.class, () -> new Role(null));
    }

    @Test
    @DisplayName("Возвращаемые множества нельзя изменить снаружи")
    void returnedSetsAreUnmodifiable() {
        Role a = new Role("A");
        a.grant(READ_REQUEST);

        assertThrows(UnsupportedOperationException.class, () -> a.permissions().add(UPDATE_REQUEST));
        assertThrows(UnsupportedOperationException.class, () -> a.effectivePermissions().clear());
        assertThrows(UnsupportedOperationException.class, () -> a.juniors().add(new Role("B")));
    }
}
