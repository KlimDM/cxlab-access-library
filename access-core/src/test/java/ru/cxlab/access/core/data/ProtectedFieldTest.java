package ru.cxlab.access.core.data;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import ru.cxlab.access.core.AccessControl;
import ru.cxlab.access.core.audit.AuditEventType;
import ru.cxlab.access.core.audit.AuditRecord;
import ru.cxlab.access.crypto.CryptoServices;
import ru.cxlab.access.crypto.config.CryptoProfile;
import ru.cxlab.access.crypto.config.CryptoSettings;

class ProtectedFieldTest {

    private static AccessControl accessControl(CryptoProfile profile) {
        return AccessControl.builder()
                .crypto(CryptoServices.create(CryptoSettings.defaults(profile).withPasswordHashing(1024, 1, 1, 1000)))
                .build();
    }

    private final AccessControl ac = accessControl(CryptoProfile.DEFAULT);
    private final ProtectedField comment = ac.protectedField("vacation", "comment");

    private AuditRecord lastDecryption() {
        return ac.auditRecords().stream()
                .filter(r -> r.type() == AuditEventType.DATA_DECRYPTED)
                .reduce((first, second) -> second)
                .orElseThrow();
    }

    @Test
    @DisplayName("Значение хранится зашифрованным, открытие пишется в журнал от имени читателя")
    void sealAndOpen() {
        String stored = comment.seal("v-1", "Еду к морю");

        assertTrue(stored.startsWith("cx1."));
        assertFalse(stored.contains("морю"));

        FieldValue value = comment.open("acc-1", "v-1", stored);
        assertEquals("Еду к морю", value.text());
        assertFalse(value.failed());
        assertEquals("account:acc-1", lastDecryption().subject());
        assertEquals("vacation:v-1/comment", lastDecryption().object());
        assertEquals("SUCCESS", lastDecryption().result());
    }

    @Test
    @DisplayName("Пустое значение не шифруется и открывается как пустое")
    void emptyValue() {
        assertEquals("", comment.seal("v-1", "  "));
        assertEquals("", comment.seal("v-1", null));
        assertTrue(comment.open("acc-1", "v-1", "").isEmpty());
        assertTrue(comment.open("acc-1", "v-1", null).isEmpty());
    }

    @Test
    @DisplayName("Шифротекст другой записи или испорченная строка — неудача без исключения, отказ в журнале")
    void unreadableValue() {
        String stored = comment.seal("v-1", "Еду к морю");

        FieldValue moved = comment.open("acc-1", "v-2", stored);
        assertTrue(moved.failed());
        assertFalse(moved.isEmpty());
        assertEquals("FAILED:INTEGRITY", lastDecryption().result());

        assertTrue(comment.open("acc-1", "v-1", "garbage").failed());
    }

    @Test
    @DisplayName("Открытое значение не попадает в toString")
    void noPlaintextInToString() {
        FieldValue value = comment.open("acc-1", "v-1", comment.seal("v-1", "секрет"));

        assertFalse(value.toString().contains("секрет"));
    }

    @Test
    @DisplayName("Недопустимые имена ресурса и поля отклоняются при создании")
    void invalidNames() {
        assertThrows(IllegalArgumentException.class, () -> ac.protectedField("vacation request", "comment"));
        assertThrows(IllegalArgumentException.class, () -> ac.protectedField("vacation", ""));
    }

    @Test
    @DisplayName("ГОСТ-профиль: поле шифруется «Кузнечиком», подмена шифротекста дает нечитаемое значение")
    void gostProfileSealsAndOpens() {
        ProtectedField gostComment = accessControl(CryptoProfile.GOST).protectedField("vacation", "comment");

        String stored = gostComment.seal("v-1", "Еду к морю");
        String[] parts = stored.split("\\.");
        parts[7] = (parts[7].charAt(0) == 'A' ? "B" : "A") + parts[7].substring(1);

        assertTrue(stored.startsWith("cx1.GOST3412-2015-CTR-CMAC."));
        assertEquals("Еду к морю", gostComment.open("acc-1", "v-1", stored).text());
        assertTrue(gostComment.open("acc-1", "v-1", String.join(".", parts)).failed());
        assertTrue(gostComment.open("acc-1", "v-2", stored).failed());
    }
}
