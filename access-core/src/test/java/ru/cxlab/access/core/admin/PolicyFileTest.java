package ru.cxlab.access.core.admin;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import ru.cxlab.access.core.exception.PolicyFileException;
import ru.cxlab.access.core.exception.SodConflictException;
import ru.cxlab.access.core.memory.InMemoryAccountRepository;
import ru.cxlab.access.core.memory.InMemoryAttributeRuleRepository;
import ru.cxlab.access.core.memory.InMemoryAuditLog;
import ru.cxlab.access.core.memory.InMemoryRoleAssignmentRepository;
import ru.cxlab.access.core.memory.InMemoryRoleRepository;
import ru.cxlab.access.core.memory.InMemorySodConstraintRepository;
import ru.cxlab.access.core.rbac.Permission;
import ru.cxlab.access.core.rbac.SodKind;

class PolicyFileTest {

    private static final String POLICY = """
            # Роли и разрешения
            [roles]
            Employee      = vacation:create, vacation:read, vacation:update
            Manager       = vacation:approve
            Accountant    = payment:create
            Controller    = payment:approve
            SecurityAdmin = audit:read

            [inherits]
            Manager = Employee

            ; разделение обязанностей
            [sod]
            payments = STATIC 2: Accountant, Controller

            [users]
            sidorov  = Manager  | department=finance
            ivanov   = Employee | department=finance, manager=sidorov
            secadmin = SecurityAdmin
            """;

    private final InMemoryAccountRepository accounts = new InMemoryAccountRepository();
    private final InMemoryRoleRepository roles = new InMemoryRoleRepository();
    private final InMemoryRoleAssignmentRepository assignments = new InMemoryRoleAssignmentRepository();
    private final InMemorySodConstraintRepository sod = new InMemorySodConstraintRepository();
    private final InMemoryAuditLog auditLog = new InMemoryAuditLog();
    private final DefaultAccessAdministration admin = new DefaultAccessAdministration(accounts, roles, assignments,
            sod, new InMemoryAttributeRuleRepository(), auditLog, Clock.systemUTC());

    @Test
    @DisplayName("Файл политики: роли, права, наследование, SoD и пользователи применяются через административный API")
    void parseAndApply() {
        Map<String, String> created = PolicyFile.parse(POLICY).applyTo(admin, "system:policy-file");

        assertEquals(Set.of("sidorov", "ivanov", "secadmin"), created.keySet());
        assertTrue(roles.findByName("Manager").orElseThrow().effectivePermissions()
                .contains(new Permission("vacation", "update")), "Manager наследует Employee");
        assertEquals(SodKind.STATIC, sod.findByName("payments").orElseThrow().kind());
        String ivanov = created.get("ivanov");
        assertEquals(Set.of("Employee"), assignments.rolesOf(ivanov));
        assertEquals(Map.of("department", "finance", "manager", "sidorov"),
                accounts.findById(ivanov).orElseThrow().attributes());
        assertEquals(Set.of(), accounts.findById(created.get("secadmin")).orElseThrow().attributes().keySet());
        assertTrue(auditLog.records().stream().allMatch(r -> r.subject().equals("system:policy-file")),
                "каждая операция загрузки — в журнале");
    }

    @Test
    @DisplayName("Файл политики: ограничение SoD действует — нельзя назначить конфликтующие роли при загрузке")
    void sodAppliesDuringLoad() {
        String conflicting = POLICY + "\nbad = Accountant, Controller\n";

        assertThrows(SodConflictException.class, () -> PolicyFile.parse(conflicting).applyTo(admin, "system"));
    }

    @Test
    @DisplayName("Ошибки формата указывают номер строки")
    void formatErrorsReportLine() {
        assertEquals(1, assertThrows(PolicyFileException.class,
                () -> PolicyFile.parse("Employee = vacation:read")).line(), "запись вне секции");
        assertEquals(2, assertThrows(PolicyFileException.class,
                () -> PolicyFile.parse("[roles]\n[groups]")).line(), "неизвестная секция");
        assertEquals(2, assertThrows(PolicyFileException.class,
                () -> PolicyFile.parse("[roles]\nEmployee = vacation")).line(), "разрешение без операции");
        assertEquals(3, assertThrows(PolicyFileException.class,
                () -> PolicyFile.parse("[roles]\nA = x:y\nA = x:z")).line(), "повтор роли");
        assertEquals(2, assertThrows(PolicyFileException.class,
                () -> PolicyFile.parse("[sod]\nx = WEIRD 2: A, B")).line(), "неизвестный вид SoD");
        assertEquals(2, assertThrows(PolicyFileException.class,
                () -> PolicyFile.parse("[sod]\nx = STATIC 5: A, B")).line(), "порог больше числа ролей");
        assertEquals(2, assertThrows(PolicyFileException.class,
                () -> PolicyFile.parse("[users]\nivanov = Employee | department")).line(), "атрибут без значения");
        assertEquals(2, assertThrows(PolicyFileException.class,
                () -> PolicyFile.parse("[roles]\nno equals sign")).line(), "нет '='");
    }

    @Test
    @DisplayName("Разобранная политика доступна для просмотра до применения")
    void inspectBeforeApply() {
        PolicyFile policy = PolicyFile.parse(POLICY);

        assertEquals(Set.of("Employee", "Manager", "Accountant", "Controller", "SecurityAdmin"), policy.roleNames());
        assertEquals(3, policy.users().size());
        assertEquals(1, policy.sodConstraints().size());
    }

    @Test
    @DisplayName("Повторный запуск: политика применяется один раз, при повторе ничего не меняется")
    void applyIfAbsentAppliesOnce() {
        PolicyFile policy = PolicyFile.parse(POLICY);

        assertEquals(Set.of("sidorov", "ivanov", "secadmin"),
                policy.applyIfAbsent(admin, accounts, "system:policy-file").orElseThrow().keySet());
        int recordsAfterFirst = auditLog.records().size();

        assertTrue(policy.applyIfAbsent(admin, accounts, "system:policy-file").isEmpty());
        assertEquals(recordsAfterFirst, auditLog.records().size(), "повтор не выполняет операций");
    }

    @Test
    @DisplayName("Если хотя бы один пользователь из файла уже есть — файл не применяется")
    void applyIfAbsentSkipsWhenAnyUserExists() {
        admin.createAccount("system", "ivanov", Map.of());

        assertTrue(PolicyFile.parse(POLICY).applyIfAbsent(admin, accounts, "system:policy-file").isEmpty());
        assertTrue(roles.findByName("Employee").isEmpty(), "роли не созданы");
    }

    @Test
    @DisplayName("Файл без секции [users]: проверить повторное применение нельзя — явный отказ")
    void applyIfAbsentRequiresUsers() {
        PolicyFile rolesOnly = PolicyFile.parse("[roles]\nEmployee = vacation:read");

        assertThrows(IllegalStateException.class, () -> rolesOnly.applyIfAbsent(admin, accounts, "system"));
    }
}
