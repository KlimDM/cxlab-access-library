package ru.cxlab.access.core.data;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import ru.cxlab.access.core.AccessControl;
import ru.cxlab.access.core.audit.AuditEntry;
import ru.cxlab.access.core.audit.AuditEventType;
import ru.cxlab.access.core.audit.AuditRecord;
import ru.cxlab.access.core.audit.AuditTrailStore;
import ru.cxlab.access.core.audit.IntegrityProblem;
import ru.cxlab.access.core.audit.IntegrityReport;
import ru.cxlab.access.core.memory.InMemoryAuditLog;
import ru.cxlab.access.crypto.CryptoServices;
import ru.cxlab.access.crypto.exception.IntegrityException;
import ru.cxlab.access.crypto.config.CryptoProfile;
import ru.cxlab.access.crypto.config.CryptoSettings;
import ru.cxlab.access.crypto.exception.UnknownKeyVersionException;

class ProtectedDataScenarioTest {

    private static final String PHONE = "+7 900 000-00-00";

    private static final class EditableTrail implements AuditTrailStore {

        private final List<AuditEntry> entries = new ArrayList<>();

        @Override
        public synchronized void append(AuditEntry entry) {
            entries.add(entry);
        }

        @Override
        public synchronized List<AuditEntry> entries() {
            return List.copyOf(entries);
        }

        @Override
        public synchronized Optional<AuditEntry> last() {
            return entries.isEmpty() ? Optional.empty() : Optional.of(entries.get(entries.size() - 1));
        }
    }

    private final CryptoServices crypto = CryptoServices.create(
            CryptoSettings.defaults().withPasswordHashing(1024, 1, 1, 1000));
    private final EditableTrail trail = new EditableTrail();
    private final AccessControl ac = AccessControl.builder().crypto(crypto).auditTrail(trail).build();

    private List<AuditRecord> events(AuditEventType type) {
        return ac.auditRecords().stream().filter(r -> r.type() == type).toList();
    }

    @Test
    @DisplayName("Поле хранится шифртекстом; каждое расшифрование — в журнале с субъектом")
    void decryptionIsAudited() {
        ProtectedFields fields = ac.protectedFields();
        String stored = fields.encrypt("vacation", "v-1", "contact", PHONE);

        assertFalse(stored.contains(PHONE));
        assertEquals(PHONE, fields.decrypt("account:ivanov", "vacation", "v-1", "contact", stored));

        AuditRecord event = events(AuditEventType.DATA_DECRYPTED).get(0);
        assertEquals("account:ivanov", event.subject());
        assertEquals("vacation:v-1/contact", event.object());
        assertEquals("SUCCESS", event.result());
        assertFalse(ac.auditRecords().stream().anyMatch(r -> r.toString().contains(PHONE)),
                "открытое значение в журнал не попадает");
    }

    @Test
    @DisplayName("Подмена значения из другой записи — отказ, неудача тоже в журнале")
    void swappedValueRejected() {
        ProtectedFields fields = ac.protectedFields();
        String other = fields.encrypt("vacation", "v-2", "contact", PHONE);

        assertThrows(IntegrityException.class,
                () -> fields.decrypt("account:ivanov", "vacation", "v-1", "contact", other));
        assertEquals("FAILED:INTEGRITY", events(AuditEventType.DATA_DECRYPTED).get(0).result());
    }

    @Test
    @DisplayName("Смена мастер-ключа, перешифрование DEK, вывод старого ключа — с записями в журнале")
    void masterKeyRotation() {
        ProtectedFields fields = ac.protectedFields();
        KeyManagement keys = ac.keyManagement();
        String stored = fields.encrypt("vacation", "v-1", "contact", PHONE);

        assertEquals(2, keys.rotateMasterKey("account:secadmin"));
        String rewrapped = fields.rewrap("account:secadmin", "vacation", "v-1", "contact", stored);
        keys.retireMasterKey("account:secadmin", 1);

        assertEquals(Set.of(2), keys.versions());
        assertEquals(2, fields.keyVersionOf(rewrapped));
        assertEquals(PHONE, fields.decrypt("account:ivanov", "vacation", "v-1", "contact", rewrapped));
        assertThrows(UnknownKeyVersionException.class,
                () -> fields.decrypt("account:ivanov", "vacation", "v-1", "contact", stored));
        assertEquals(1, events(AuditEventType.MASTER_KEY_ROTATED).size());
        assertEquals("SUCCESS:v2", events(AuditEventType.DATA_KEY_REWRAPPED).get(0).result());
        assertEquals("master-key:v1", events(AuditEventType.MASTER_KEY_RETIRED).get(0).object());
        assertEquals("FAILED:UNKNOWN_KEY", events(AuditEventType.DATA_DECRYPTED).get(1).result());
    }

    @Test
    @DisplayName("Журнал по умолчанию защищен MAC-цепочкой; подмена записи обнаруживается, проверка в журнале")
    void auditChainByDefault() {
        ac.keyManagement().rotateMasterKey("account:secadmin");
        ac.protectedFields().encrypt("vacation", "v-1", "contact", PHONE);
        assertTrue(ac.verifyAuditLog("account:secadmin").intact());

        AuditEntry first = trail.entries.get(0);
        AuditRecord original = first.record();
        trail.entries.set(0, first.withRecord(new AuditRecord(original.time(), original.type(), "account:nobody",
                original.object(), original.operation(), original.result())));
        IntegrityReport report = ac.verifyAuditLog("account:secadmin");

        assertFalse(report.intact());
        assertEquals(IntegrityProblem.MAC_MISMATCH, report.problem());
        assertEquals(1, report.firstBrokenSequence());
        assertEquals("BROKEN:MAC_MISMATCH@1", events(AuditEventType.AUDIT_VERIFIED).get(1).result());
    }

    @Test
    @DisplayName("Приложение со своим журналом без цепочки: проверка целостности явно недоступна")
    void customLogIsNotChained() {
        AccessControl custom = AccessControl.builder().crypto(crypto).auditLog(new InMemoryAuditLog()).build();

        assertThrows(IllegalStateException.class, () -> custom.verifyAuditLog("account:secadmin"));
    }

    @Test
    @DisplayName("ГОСТ-профиль: защищаемые поля, ротация мастер-ключа и журнал с цепочкой работают")
    void gostProfile() {
        AccessControl gost = AccessControl.builder()
                .crypto(CryptoServices.create(CryptoSettings.defaults(CryptoProfile.GOST)
                        .withPasswordHashing(1024, 1, 1, 1000)))
                .build();

        String stored = gost.protectedFields().encrypt("vacation", "v-1", "contact", PHONE);
        gost.keyManagement().rotateMasterKey("account:secadmin");

        assertEquals(PHONE, gost.protectedFields().decrypt("account:secadmin", "vacation", "v-1", "contact", stored));
        assertEquals(2, gost.keyManagement().versions().size());
        assertTrue(gost.verifyAuditLog("account:secadmin").intact());
    }
}
