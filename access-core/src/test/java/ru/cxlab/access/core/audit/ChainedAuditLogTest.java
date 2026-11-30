package ru.cxlab.access.core.audit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import ru.cxlab.access.crypto.CryptoServices;
import ru.cxlab.access.crypto.MessageAuthenticator;

class ChainedAuditLogTest {

    private static final class EditableStore implements AuditTrailStore {

        private final List<AuditEntry> entries = new ArrayList<>();

        @Override
        public void append(AuditEntry entry) {
            entries.add(entry);
        }

        @Override
        public List<AuditEntry> entries() {
            return List.copyOf(entries);
        }

        @Override
        public Optional<AuditEntry> last() {
            return entries.isEmpty() ? Optional.empty() : Optional.of(entries.get(entries.size() - 1));
        }
    }

    private final CryptoServices crypto = CryptoServices.createDefault();
    private final MessageAuthenticator key = crypto.authenticator(crypto.newMacKey());
    private final EditableStore store = new EditableStore();
    private final ChainedAuditLog log = new ChainedAuditLog(store, key);

    private void fill(int count) {
        for (int i = 1; i <= count; i++) {
            log.append(record(i, "PERMITTED"));
        }
    }

    private static AuditRecord record(int i, String result) {
        return new AuditRecord(Instant.parse("2026-11-26T10:00:00Z").plusSeconds(i), AuditEventType.ACCESS_DECISION,
                "account:a" + i, "vacation:v-" + i, "update", result);
    }

    @Test
    @DisplayName("ФТ-18: нетронутая цепочка проходит проверку")
    void intactChain() {
        fill(12);

        IntegrityReport report = log.verify();

        assertTrue(report.intact());
        assertEquals(12, report.checkedEntries());
        assertEquals(12, log.records().size());
    }

    @Test
    @DisplayName("ФТ-18: изменение записи обнаруживается с точностью до номера")
    void modifiedEntryDetected() {
        fill(8);
        store.entries.set(3, store.entries.get(3).withRecord(record(4, "DENIED:NO_PERMISSION")));

        IntegrityReport report = log.verify();

        assertFalse(report.intact());
        assertEquals(IntegrityProblem.MAC_MISMATCH, report.problem());
        assertEquals(4, report.firstBrokenSequence());
        assertEquals(3, report.checkedEntries());
    }

    @Test
    @DisplayName("ФТ-18: удаление и перестановка записей внутри цепочки обнаруживаются")
    void deletionAndReorderDetected() {
        fill(8);
        store.entries.remove(2);
        assertEquals(IntegrityProblem.SEQUENCE_BROKEN, log.verify().problem());
        assertEquals(3, log.verify().firstBrokenSequence());

        EditableStore other = new EditableStore();
        ChainedAuditLog second = new ChainedAuditLog(other, key);
        second.append(record(1, "PERMITTED"));
        second.append(record(2, "PERMITTED"));
        AuditEntry a = other.entries.get(0);
        AuditEntry b = other.entries.get(1);
        other.entries.set(0, new AuditEntry(1, b.record(), b.mac()));
        other.entries.set(1, new AuditEntry(2, a.record(), a.mac()));
        assertEquals(IntegrityProblem.MAC_MISMATCH, second.verify().problem());
    }

    @Test
    @DisplayName("ФТ-18: подделать цепочку без ключа нельзя; после перезапуска цепочка продолжается")
    void keyRequiredAndChainContinues() {
        fill(3);
        ChainedAuditLog reopened = new ChainedAuditLog(store, key);
        reopened.append(record(4, "PERMITTED"));
        assertTrue(reopened.verify().intact());

        ChainedAuditLog forger = new ChainedAuditLog(store, crypto.authenticator(crypto.newMacKey()));
        assertEquals(1, forger.verify().firstBrokenSequence(), "чужой ключ — первая же запись не сходится");
    }
}
