package ru.cxlab.access.core.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import ru.cxlab.access.token.session.Session;

class DecisionAndRequestTest {

    private final Session session = new Session("s1", "acc1", (a, r, c) -> { }, Clock.systemUTC());

    @Test
    @DisplayName("Разрешение — только PERMITTED; любая другая причина означает запрет")
    void decisionInvariant() {
        assertTrue(Decision.permit().permitted());
        assertEquals(DecisionReason.PERMITTED, Decision.permit().reason());
        for (DecisionReason reason : DecisionReason.values()) {
            if (reason != DecisionReason.PERMITTED) {
                assertFalse(Decision.deny(reason).permitted());
            }
        }
        assertThrows(IllegalArgumentException.class, () -> Decision.deny(DecisionReason.PERMITTED));
    }

    @Test
    @DisplayName("Ресурс: тип и идентификатор проверяются по формату; идентификатор может отсутствовать")
    void resourceValidation() {
        assertNull(Resource.ofType("request").id());
        assertEquals("17", Resource.of("request", "17").id());
        assertEquals("a1b2-c3", Resource.of("request", "a1b2-c3").id());
        assertThrows(IllegalArgumentException.class, () -> Resource.of("request", "17\nPERMITTED"));
        assertThrows(IllegalArgumentException.class, () -> Resource.ofType("1request"));
        assertThrows(IllegalArgumentException.class, () -> Resource.of("request", ""));
    }

    @Test
    @DisplayName("Запрос: операция проверяется по формату, атрибуты копируются")
    void requestValidation() {
        AccessRequest request = new AccessRequest(session, Map.of("department", "finance"),
                Resource.of("request", "17"), "update", Map.of("time", "10:00"), false);

        assertEquals(Map.of("department", "finance"), request.subjectAttributes());
        assertEquals(Map.of("time", "10:00"), request.environment());
        assertThrows(UnsupportedOperationException.class, () -> request.environment().put("x", "y"));
        assertThrows(IllegalArgumentException.class,
                () -> AccessRequest.of(session, Resource.of("request", "17"), "up date"));
        assertThrows(NullPointerException.class, () -> AccessRequest.of(null, Resource.ofType("request"), "create"));
    }
}
