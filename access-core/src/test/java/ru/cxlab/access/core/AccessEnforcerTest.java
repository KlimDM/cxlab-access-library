package ru.cxlab.access.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Method;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import ru.cxlab.access.core.admin.PolicyFile;
import ru.cxlab.access.core.audit.AuditRecord;
import ru.cxlab.access.core.exception.AccessDeniedException;
import ru.cxlab.access.core.policy.AttributeRule;
import ru.cxlab.access.core.policy.DecisionReason;
import ru.cxlab.access.core.policy.PermissionCoverage;
import ru.cxlab.access.core.policy.PublicAccess;
import ru.cxlab.access.core.policy.RequiresAuthentication;
import ru.cxlab.access.core.policy.RequiresPermission;
import ru.cxlab.access.core.policy.RuleTarget;
import ru.cxlab.access.core.policy.condition.SubjectEqualsResource;
import ru.cxlab.access.core.rbac.Permission;
import ru.cxlab.access.crypto.CryptoServices;
import ru.cxlab.access.crypto.config.CryptoSettings;
import ru.cxlab.access.token.exception.InvalidTokenException;
import ru.cxlab.access.token.session.Session;

class AccessEnforcerTest {

    private static final String PASSWORD = "Spring-Rain-42";

    @SuppressWarnings("unused")
    static final class Controller {

        @PublicAccess
        void loginPage() {
        }

        @RequiresAuthentication
        void home() {
        }

        @RequiresPermission(resource = "vacation", operation = "create")
        void create() {
        }

        @RequiresPermission(resource = "vacation", operation = "update", idParam = "id")
        void update() {
        }

        @RequiresPermission(resource = "vacation", operation = "approve", idParam = "id")
        void approve() {
        }

        void forgotten() {
        }
    }

    private final AccessControl ac = AccessControl.builder()
            .crypto(CryptoServices.create(CryptoSettings.defaults().withPasswordHashing(1024, 1, 1, 1000)))
            .build();
    private AccessEnforcer enforcer;
    private String ivanovToken;
    private String ivanovId;

    @BeforeEach
    void setUp() {
        Map<String, String> ids = PolicyFile.parse("""
                [roles]
                Employee = vacation:create, vacation:update
                Manager  = vacation:approve
                [users]
                ivanov = Employee
                """).applyTo(ac.administration(), "system");
        ivanovId = ids.get("ivanov");
        ac.passwords().setPassword("system", ivanovId, PASSWORD.toCharArray());
        ac.administration().addAttributeRule("system", new AttributeRule("own-only",
                new RuleTarget("vacation", "update"), new SubjectEqualsResource("id", "authorId")));
        enforcer = ac.enforcer((type, id) -> "v-1".equals(id) ? Map.of("authorId", ivanovId) : Map.of());
        ivanovToken = ac.login("ivanov", PASSWORD.toCharArray(), "10.0.0.1").token();
    }

    private static Method method(String name) throws NoSuchMethodException {
        return Controller.class.getDeclaredMethod(name);
    }

    private static Function<String, String> path(String id) {
        return name -> "id".equals(name) ? id : null;
    }

    @Test
    @DisplayName("Разрешение по роли и правилу — возвращается сеанс")
    void permitted() throws Exception {
        assertEquals(ivanovId, enforcer.enforce(ivanovToken, method("create"), path(null)).orElseThrow().accountId());
        assertTrue(enforcer.enforce(ivanovToken, method("update"), path("v-1")).isPresent());
    }

    @Test
    @DisplayName("Роли нет или правило не выполнено — отказ с причиной решения PDP")
    void deniedByPolicy() {
        assertEquals(DecisionReason.NO_PERMISSION, assertThrows(AccessDeniedException.class,
                () -> enforcer.enforce(ivanovToken, method("approve"), path("v-1"))).reason());
        assertEquals(DecisionReason.ATTRIBUTE_RULE_FAILED, assertThrows(AccessDeniedException.class,
                () -> enforcer.enforce(ivanovToken, method("update"), path("v-2"))).reason());
    }

    @Test
    @DisplayName("Метод без аннотации — запрет по умолчанию, отказ в журнале")
    void unmarkedMethodDenied() {
        assertEquals(DecisionReason.NO_ANNOTATION, assertThrows(AccessDeniedException.class,
                () -> enforcer.enforce(ivanovToken, method("forgotten"), path(null))).reason());

        AuditRecord last = ac.auditRecords().get(ac.auditRecords().size() - 1);
        assertEquals("method:Controller.forgotten", last.object());
        assertEquals("DENIED:NO_ANNOTATION", last.result());
    }

    @Test
    @DisplayName("Нет идентификатора ресурса в адресе или он недопустим — запрет, PDP не вызывается")
    void missingResourceIdDenied() {
        assertEquals(DecisionReason.NO_RESOURCE_ID, assertThrows(AccessDeniedException.class,
                () -> enforcer.enforce(ivanovToken, method("update"), path(null))).reason());
        assertEquals(DecisionReason.INVALID_REQUEST, assertThrows(AccessDeniedException.class,
                () -> enforcer.enforce(ivanovToken, method("update"), path("bad id with spaces"))).reason());
    }

    @Test
    @DisplayName("Без токена или с подделанным токеном — InvalidTokenException (приложение ведет на вход)")
    void tokenRequired() {
        assertThrows(InvalidTokenException.class, () -> enforcer.enforce(null, method("home"), path(null)));
        assertThrows(InvalidTokenException.class,
                () -> enforcer.enforce(ivanovToken + "x", method("create"), path(null)));
    }

    @Test
    @DisplayName("@RequiresAuthentication — нужен только вход; @PublicAccess — доступно без токена")
    void authenticationOnlyAndPublic() throws Exception {
        assertTrue(enforcer.enforce(ivanovToken, method("home"), path(null)).isPresent());
        assertTrue(enforcer.enforce(null, method("loginPage"), path(null)).isEmpty());
    }

    @Test
    @DisplayName("Разрешения сеанса для интерфейса: активные роли ∩ назначенные, с наследованием")
    void permissionsOfSession() {
        Session session = ac.authenticate(ivanovToken);

        assertEquals(Set.of(new Permission("vacation", "create"), new Permission("vacation", "update")),
                ac.permissionsOf(session));

        session.deactivateRole("Employee");
        assertTrue(ac.permissionsOf(session).isEmpty(), "выключенная роль не дает разрешений");
    }

    @Test
    @DisplayName("Проверка разметки: находит методы без аннотации доступа")
    void coverage() throws Exception {
        List<Method> all = List.of(Controller.class.getDeclaredMethods());

        assertEquals(List.of(method("forgotten")), PermissionCoverage.unmarked(all));
        assertEquals("methods without access annotation: Controller.forgotten",
                assertThrows(IllegalStateException.class, () -> PermissionCoverage.requireMarked(all)).getMessage());
    }
}
