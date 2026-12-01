package ru.cxlab.access.core.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Instant;
import java.time.LocalTime;
import java.time.ZoneOffset;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import ru.cxlab.access.core.admin.DefaultAccessAdministration;
import ru.cxlab.access.core.exception.DuplicateAttributeRuleException;
import ru.cxlab.access.core.exception.UnknownAttributeRuleException;
import ru.cxlab.access.core.audit.AuditEventType;
import ru.cxlab.access.core.audit.AuditRecord;
import ru.cxlab.access.core.memory.InMemoryAccountRepository;
import ru.cxlab.access.core.memory.InMemoryAttributeRuleRepository;
import ru.cxlab.access.core.memory.InMemoryAuditLog;
import ru.cxlab.access.core.memory.InMemoryRoleAssignmentRepository;
import ru.cxlab.access.core.memory.InMemoryRoleRepository;
import ru.cxlab.access.core.memory.InMemorySodConstraintRepository;
import ru.cxlab.access.core.policy.condition.AllOf;
import ru.cxlab.access.core.policy.condition.AttributeEquals;
import ru.cxlab.access.core.policy.condition.AttributeIn;
import ru.cxlab.access.core.policy.condition.AttributeSource;
import ru.cxlab.access.core.policy.condition.SubjectEqualsResource;
import ru.cxlab.access.core.policy.condition.TimeWindow;
import ru.cxlab.access.core.rbac.DefaultRoleActivationGuard;
import ru.cxlab.access.core.rbac.Permission;
import ru.cxlab.access.token.session.Session;

class AttributeRulePolicyTest {

    private static final String ADMIN = "admin:1";
    private static final Instant NOW = Instant.parse("2026-11-26T10:00:00Z");
    private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);

    private static final AttributeRule AUTHOR_EDITS_DRAFT = new AttributeRule("author-edits-draft",
            new RuleTarget("request", "update"),
            AllOf.of(new SubjectEqualsResource("id", "authorId"),
                    new AttributeEquals(AttributeSource.RESOURCE, "status", "DRAFT")));

    private final InMemoryAccountRepository accounts = new InMemoryAccountRepository();
    private final InMemoryRoleRepository roles = new InMemoryRoleRepository();
    private final InMemoryRoleAssignmentRepository assignments = new InMemoryRoleAssignmentRepository();
    private final InMemorySodConstraintRepository sodConstraints = new InMemorySodConstraintRepository();
    private final InMemoryAttributeRuleRepository rules = new InMemoryAttributeRuleRepository();
    private final InMemoryAuditLog auditLog = new InMemoryAuditLog();
    private final DefaultAccessAdministration admin = new DefaultAccessAdministration(
            accounts, roles, assignments, sodConstraints, rules, auditLog, CLOCK);
    private final DefaultPolicyDecisionPoint pdp = new DefaultPolicyDecisionPoint(
            accounts, roles, assignments, sodConstraints, rules, auditLog, CLOCK);

    private final Map<String, Map<String, String>> requestsInStorage = new HashMap<>();
    private final AttributeProvider pip = (type, id) -> requestsInStorage.get(id);

    private String ivanov;
    private String petrov;
    private Session ivanovSession;

    @BeforeEach
    void setUp() {
        admin.createRole(ADMIN, "Employee");
        admin.grantPermission(ADMIN, "Employee", new Permission("request", "update"));
        admin.grantPermission(ADMIN, "Employee", new Permission("request", "read"));
        admin.addAttributeRule(ADMIN, AUTHOR_EDITS_DRAFT);

        ivanov = admin.createAccount(ADMIN, "ivanov", Map.of("department", "finance")).id();
        petrov = admin.createAccount(ADMIN, "petrov", Map.of("department", "it")).id();
        admin.assignRole(ADMIN, ivanov, "Employee");

        DefaultRoleActivationGuard guard = new DefaultRoleActivationGuard(
                accounts, roles, assignments, sodConstraints, auditLog, CLOCK);
        ivanovSession = new Session("s1", ivanov, guard, CLOCK);
        ivanovSession.activateRole("Employee");

        requestsInStorage.put("17", Map.of("authorId", ivanov, "status", "DRAFT"));
        requestsInStorage.put("18", Map.of("authorId", petrov, "status", "DRAFT"));
        requestsInStorage.put("19", Map.of("authorId", ivanov, "status", "APPROVED"));
    }

    private Decision update(String requestId) {
        return pdp.decide(AccessRequests.build(pip, ivanovSession, "request", requestId, "update", Map.of()));
    }

    private AuditRecord lastRecord() {
        List<AuditRecord> records = auditLog.records();
        return records.get(records.size() - 1);
    }

    @Test
    @DisplayName("Автор изменяет свою заявку в статусе черновика")
    void authorEditsOwnDraft() {
        assertTrue(update("17").permitted());
    }

    @Test
    @DisplayName("Не автор — отказ ATTRIBUTE_RULE_FAILED, причина в журнале")
    void notAuthorDenied() {
        assertEquals(DecisionReason.ATTRIBUTE_RULE_FAILED, update("18").reason());
        assertEquals("DENIED:ATTRIBUTE_RULE_FAILED", lastRecord().result());
    }

    @Test
    @DisplayName("Заявка не в статусе черновика — отказ")
    void notDraftDenied() {
        assertEquals(DecisionReason.ATTRIBUTE_RULE_FAILED, update("19").reason());
    }

    @Test
    @DisplayName("Правило не применяется к другим операциям — чтение чужой заявки разрешено ролью")
    void ruleAppliesOnlyToItsTarget() {
        Decision read = pdp.decide(AccessRequests.build(pip, ivanovSession, "request", "18", "read", Map.of()));

        assertTrue(read.permitted());
    }

    @Test
    @DisplayName("Правило не дает доступ без ролевого разрешения")
    void ruleCannotGrantAccess() {
        admin.addAttributeRule(ADMIN, new AttributeRule("everyone-approves", new RuleTarget("request", "approve"),
                new AttributeIn(AttributeSource.SUBJECT, "department", Set.of("finance", "it"))));

        Decision approve = pdp.decide(
                AccessRequests.build(pip, ivanovSession, "request", "17", "approve", Map.of()));

        assertEquals(DecisionReason.NO_PERMISSION, approve.reason());
    }

    @Test
    @DisplayName("Отказ источника атрибутов (PIP) — запрет EVALUATION_ERROR")
    void pipFailureDenied() {
        AttributeProvider brokenPip = (type, id) -> {
            throw new IllegalStateException("database unavailable");
        };

        Decision decision = pdp.decide(
                AccessRequests.build(brokenPip, ivanovSession, "request", "17", "update", Map.of()));

        assertEquals(DecisionReason.EVALUATION_ERROR, decision.reason());
        assertEquals("DENIED:EVALUATION_ERROR", lastRecord().result());
    }

    @Test
    @DisplayName("PIP вернул null вместо атрибутов — запрет")
    void pipReturnedNullDenied() {
        assertEquals(DecisionReason.EVALUATION_ERROR, update("missing").reason());
    }

    @Test
    @DisplayName("Сбой хранилища правил — запрет EVALUATION_ERROR")
    void ruleStorageFailureDenied() {
        DefaultPolicyDecisionPoint brokenPdp = new DefaultPolicyDecisionPoint(
                accounts, roles, assignments, sodConstraints, new FailingRuleRepository(), auditLog, CLOCK);

        Decision decision = brokenPdp.decide(
                AccessRequests.build(pip, ivanovSession, "request", "17", "update", Map.of()));

        assertEquals(DecisionReason.EVALUATION_ERROR, decision.reason());
    }

    @Test
    @DisplayName("Атрибуты субъекта из учетной записи; PIP может их переопределить")
    void subjectAttributesFromAccountAndPip() {
        admin.addAttributeRule(ADMIN, new AttributeRule("finance-reads", new RuleTarget("request", "read"),
                new AttributeEquals(AttributeSource.SUBJECT, "department", "finance")));
        AttributeProvider pipWithHr = new AttributeProvider() {
            @Override
            public Map<String, String> resourceAttributes(String type, String id) {
                return Map.of();
            }

            @Override
            public Map<String, String> subjectAttributes(String accountId) {
                return Map.of("department", "it");
            }
        };

        assertTrue(pdp.decide(AccessRequests.build(pip, ivanovSession, "request", "17", "read", Map.of()))
                .permitted());
        assertEquals(DecisionReason.ATTRIBUTE_RULE_FAILED, pdp.decide(
                AccessRequests.build(pipWithHr, ivanovSession, "request", "17", "read", Map.of())).reason());
    }

    @Test
    @DisplayName("Атрибут субъекта «id» задает библиотека — PIP и приложение не могут его подменить")
    void subjectIdCannotBeSpoofed() {
        AttributeProvider spoofingPip = new AttributeProvider() {
            @Override
            public Map<String, String> resourceAttributes(String type, String id) {
                return Map.of("authorId", petrov, "status", "DRAFT");
            }

            @Override
            public Map<String, String> subjectAttributes(String accountId) {
                return Map.of("id", petrov);
            }
        };

        Decision decision = pdp.decide(
                AccessRequests.build(spoofingPip, ivanovSession, "request", "18", "update", Map.of()));

        assertEquals(DecisionReason.ATTRIBUTE_RULE_FAILED, decision.reason());
    }

    @Test
    @DisplayName("Время запроса берется из часов сервера, а не из запроса")
    void timeComesFromServerClock() {
        admin.addAttributeRule(ADMIN, new AttributeRule("night-only", new RuleTarget("request", "read"),
                new TimeWindow(LocalTime.of(22, 0), LocalTime.of(6, 0))));

        Decision decision = pdp.decide(AccessRequests.build(pip, ivanovSession, "request", "17", "read",
                Map.of(TimeWindow.TIME_ATTRIBUTE, "23:00")));

        assertEquals(DecisionReason.ATTRIBUTE_RULE_FAILED, decision.reason());
    }

    @Test
    @DisplayName("Добавление и удаление правила — в журнале; повтор и неизвестное имя отклоняются")
    void ruleAdministration() {
        assertEquals(new AuditRecord(NOW, AuditEventType.RULE_CHANGED, ADMIN, "rule:author-edits-draft",
                "add", "SUCCESS"), auditLog.records().stream()
                .filter(r -> r.type() == AuditEventType.RULE_CHANGED).findFirst().orElseThrow());

        assertThrows(DuplicateAttributeRuleException.class, () -> admin.addAttributeRule(ADMIN, AUTHOR_EDITS_DRAFT));
        assertEquals("DENIED:DUPLICATE_RULE", lastRecord().result());

        admin.removeAttributeRule(ADMIN, "author-edits-draft");
        assertTrue(update("18").permitted(), "после удаления правила действует только ролевое разрешение");

        assertThrows(UnknownAttributeRuleException.class, () -> admin.removeAttributeRule(ADMIN, "missing"));
    }

    @Test
    @DisplayName("Правило: имя проверяется по формату, цель — непустая")
    void ruleValidation() {
        assertThrows(IllegalArgumentException.class, () -> new AttributeRule("bad name",
                new RuleTarget("request", "update"), new AttributeEquals(AttributeSource.RESOURCE, "s", "v")));
        assertThrows(IllegalArgumentException.class, () -> new RuleTarget("request", " "));
        assertFalse(new RuleTarget("request", "update")
                .matches(AccessRequest.of(ivanovSession, Resource.of("request", "1"), "read")));
    }

    private static final class FailingRuleRepository implements AttributeRuleRepository {

        @Override
        public void save(AttributeRule rule) {
            throw new IllegalStateException("storage unavailable");
        }

        @Override
        public Optional<AttributeRule> findByName(String name) {
            throw new IllegalStateException("storage unavailable");
        }

        @Override
        public Collection<AttributeRule> findAll() {
            throw new IllegalStateException("storage unavailable");
        }

        @Override
        public void delete(String name) {
            throw new IllegalStateException("storage unavailable");
        }
    }
}
