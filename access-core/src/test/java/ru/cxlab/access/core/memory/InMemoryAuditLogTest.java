package ru.cxlab.access.core.memory;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import ru.cxlab.access.core.audit.AuditEventType;
import ru.cxlab.access.core.audit.AuditRecord;

class InMemoryAuditLogTest {

    private final InMemoryAuditLog log = new InMemoryAuditLog();

    private static AuditRecord record(String subject) {
        return new AuditRecord(Instant.parse("2026-11-22T10:00:00Z"), AuditEventType.ROLE_ASSIGNED,
                subject, "role:Accountant", "assign", "SUCCESS");
    }

    @Test
    @DisplayName("Новый журнал пуст")
    void emptyByDefault() {
        assertTrue(log.records().isEmpty());
    }

    @Test
    @DisplayName("Записи возвращаются в порядке добавления")
    void keepsInsertionOrder() {
        AuditRecord first = record("admin:1");
        AuditRecord second = record("admin:2");
        AuditRecord third = record("admin:3");

        log.append(first);
        log.append(second);
        log.append(third);

        assertEquals(List.of(first, second, third), log.records());
    }

    @Test
    @DisplayName("Возвращенный список нельзя изменить, и он не меняется при новых записях")
    void recordsReturnsImmutableSnapshot() {
        log.append(record("admin:1"));
        List<AuditRecord> snapshot = log.records();

        assertThrows(UnsupportedOperationException.class, () -> snapshot.add(record("intruder")));
        assertThrows(UnsupportedOperationException.class, snapshot::clear);

        log.append(record("admin:2"));
        assertEquals(1, snapshot.size(), "снимок не видит записей, добавленных после него");
        assertEquals(2, log.records().size());
    }

    @Test
    @DisplayName("null вместо записи отклоняется")
    void rejectsNull() {
        assertThrows(NullPointerException.class, () -> log.append(null));
    }

    @Test
    @DisplayName("При параллельной записи из нескольких потоков записи не теряются")
    void concurrentAppendsAreNotLost() throws Exception {
        int threads = 8;
        int perThread = 500;
        ExecutorService executor = Executors.newFixedThreadPool(threads);
        try {
            List<Future<?>> futures = new ArrayList<>();
            for (int t = 0; t < threads; t++) {
                String subject = "admin:" + t;
                futures.add(executor.submit(() -> {
                    for (int i = 0; i < perThread; i++) {
                        log.append(record(subject));
                    }
                }));
            }
            for (Future<?> future : futures) {
                future.get(10, TimeUnit.SECONDS);
            }
        } finally {
            executor.shutdownNow();
        }

        assertEquals(threads * perThread, log.records().size());
    }
}
