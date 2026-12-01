package ru.cxlab.access.core.audit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.Optional;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class AuditRecordTest {

    private static final Instant TIME = Instant.parse("2026-11-22T10:00:00Z");

    @Test
    @DisplayName("Запись журнала хранит время, тип, субъект, объект, операцию и результат")
    void holdsAllFields() {
        AuditRecord record = new AuditRecord(
                TIME, AuditEventType.ACCESS_DECISION, "account:1", "request:17", "update", "DENIED:NO_PERMISSION");

        assertEquals(TIME, record.time());
        assertEquals(AuditEventType.ACCESS_DECISION, record.type());
        assertEquals("account:1", record.subject());
        assertEquals("request:17", record.object());
        assertEquals("update", record.operation());
        assertEquals("DENIED:NO_PERMISSION", record.result());
    }

    @Test
    @DisplayName("Запись сама сообщает, отказ ли это и чья учетная запись — без разбора строк в приложении")
    void failureAndAccount() {
        AuditRecord denied = new AuditRecord(TIME, AuditEventType.ACCESS_DECISION, "account:a-1", "request:17",
                "update", "DENIED:NO_PERMISSION");
        AuditRecord locked = new AuditRecord(TIME, AuditEventType.LOGIN_FAILED, "login:ivanov", "source:1",
                "login", "LOCKED:300");
        AuditRecord system = new AuditRecord(TIME, AuditEventType.AUDIT_VERIFIED, "system:policy-file",
                "audit-log", "verify", "INTACT:10");

        assertTrue(denied.isFailure());
        assertTrue(locked.isFailure());
        assertFalse(system.isFailure());
        assertEquals(Optional.of("a-1"), denied.accountId());
        assertEquals(Optional.empty(), system.accountId());
    }

    @Test
    @DisplayName("Неполная запись отклоняется")
    void rejectsMissingFields() {
        assertThrows(NullPointerException.class,
                () -> new AuditRecord(null, AuditEventType.ACCESS_DECISION, "s", "o", "op", "r"));
        assertThrows(NullPointerException.class,
                () -> new AuditRecord(TIME, null, "s", "o", "op", "r"));
        assertThrows(NullPointerException.class,
                () -> new AuditRecord(TIME, AuditEventType.ACCESS_DECISION, null, "o", "op", "r"));
        assertThrows(IllegalArgumentException.class,
                () -> new AuditRecord(TIME, AuditEventType.ACCESS_DECISION, "s", " ", "op", "r"));
        assertThrows(IllegalArgumentException.class,
                () -> new AuditRecord(TIME, AuditEventType.ACCESS_DECISION, "s", "o", "", "r"));
        assertThrows(IllegalArgumentException.class,
                () -> new AuditRecord(TIME, AuditEventType.ACCESS_DECISION, "s", "o", "op", " "));
    }
}
