package ru.cxlab.access.crypto;

import ru.cxlab.access.crypto.cipher.SealedData;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import ru.cxlab.access.crypto.config.CryptoProfile;
import ru.cxlab.access.crypto.config.CryptoSettings;
import ru.cxlab.access.crypto.envelope.EncryptedField;
import ru.cxlab.access.crypto.envelope.EnvelopeEncryption;
import ru.cxlab.access.crypto.keystore.MasterKeyStore;
import ru.cxlab.access.crypto.exception.CryptoException;
import ru.cxlab.access.crypto.exception.IntegrityException;
import ru.cxlab.access.crypto.exception.UnknownKeyVersionException;
import ru.cxlab.access.crypto.keystore.WrappedKey;

class EnvelopeEncryptionTest {

    private static final byte[] CONTEXT = "vacation\nv-1\ncontact".getBytes(StandardCharsets.UTF_8);
    private static final byte[] SECRET = "+7 900 000-00-00".getBytes(StandardCharsets.UTF_8);

    private final CryptoServices crypto = CryptoServices.createDefault();

    @TempDir
    private Path dir;

    @Test
    @DisplayName("Значение шифруется своим DEK, DEK — мастер-ключом; расшифрование возвращает исходное")
    void roundTrip() {
        EnvelopeEncryption envelope = crypto.envelope(crypto.ephemeralMasterKeyStore());

        EncryptedField first = envelope.encrypt(SECRET, CONTEXT);
        EncryptedField second = envelope.encrypt(SECRET, CONTEXT);

        assertArrayEquals(SECRET, envelope.decrypt(first, CONTEXT));
        assertEquals("AES-256-GCM", first.algorithm());
        assertEquals(1, first.keyVersion());
        assertFalse(java.util.Arrays.equals(first.wrappedKey().ciphertext(), second.wrappedKey().ciphertext()),
                "у каждого значения свой DEK");
        assertFalse(java.util.Arrays.equals(first.value().ciphertext(), second.value().ciphertext()));
    }

    @Test
    @DisplayName("Изменение шифртекста или перенос значения в другую запись обнаруживается")
    void tamperingDetected() {
        EnvelopeEncryption envelope = crypto.envelope(crypto.ephemeralMasterKeyStore());
        EncryptedField field = envelope.encrypt(SECRET, CONTEXT);
        byte[] ciphertext = field.value().ciphertext();
        ciphertext[0] ^= 1;
        EncryptedField tampered = new EncryptedField(field.algorithm(), field.keyVersion(), field.wrappedKey(),
                new SealedData(field.value().nonce(), ciphertext, field.value().tag()));

        assertThrows(IntegrityException.class, () -> envelope.decrypt(tampered, CONTEXT));
        assertThrows(IntegrityException.class, () -> envelope.decrypt(field,
                "vacation\nv-2\ncontact".getBytes(StandardCharsets.UTF_8)), "контекст записи входит в AAD");
    }

    @Test
    @DisplayName("Смена мастер-ключа перешифровывает только DEK, шифртекст значения не меняется")
    void rotationRewrapsOnlyDataKey() {
        MasterKeyStore keys = crypto.ephemeralMasterKeyStore();
        EnvelopeEncryption envelope = crypto.envelope(keys);
        EncryptedField old = envelope.encrypt(SECRET, CONTEXT);

        assertEquals(2, keys.rotate());
        EncryptedField rewrapped = envelope.rewrap(old, CONTEXT);

        assertEquals(2, rewrapped.keyVersion());
        assertEquals(old.value(), rewrapped.value(), "значение не расшифровывалось");
        assertArrayEquals(SECRET, envelope.decrypt(rewrapped, CONTEXT));
        assertArrayEquals(SECRET, envelope.decrypt(old, CONTEXT), "старая версия еще в обращении");

        keys.retire(1);
        assertThrows(UnknownKeyVersionException.class, () -> envelope.decrypt(old, CONTEXT));
        assertArrayEquals(SECRET, envelope.decrypt(rewrapped, CONTEXT));
    }

    @Test
    @DisplayName("При компрометации — новый DEK и новый шифртекст значения")
    void reencryptAfterCompromise() {
        MasterKeyStore keys = crypto.ephemeralMasterKeyStore();
        EnvelopeEncryption envelope = crypto.envelope(keys);
        EncryptedField old = envelope.encrypt(SECRET, CONTEXT);
        keys.rotate();

        EncryptedField fresh = envelope.reencrypt(old, CONTEXT);

        assertEquals(2, fresh.keyVersion());
        assertNotEquals(old.value(), fresh.value());
        assertArrayEquals(SECRET, envelope.decrypt(fresh, CONTEXT));
    }

    @Test
    @DisplayName("Текстовая форма поля для хранения: кодирование и разбор, испорченная строка отвергается")
    void encodeDecode() {
        EnvelopeEncryption envelope = crypto.envelope(crypto.ephemeralMasterKeyStore());
        EncryptedField field = envelope.encrypt(SECRET, CONTEXT);

        String stored = field.encode();

        assertTrue(stored.startsWith("cx1.AES-256-GCM.1."));
        assertFalse(stored.contains(new String(SECRET, StandardCharsets.UTF_8)));
        assertArrayEquals(SECRET, envelope.decrypt(EncryptedField.decode(stored), CONTEXT));
        assertThrows(IntegrityException.class, () -> EncryptedField.decode("cx1.AES-256-GCM.1.a.b"));
        assertThrows(IntegrityException.class, () -> EncryptedField.decode(stored.replace("cx1.", "cx9.")));
    }

    @Test
    @DisplayName("Мастер-ключи в файле PKCS#12 переживают перезапуск; неверный пароль — отказ")
    void pkcs12Persistence() throws Exception {
        Path file = dir.resolve("master-keys.p12");
        MasterKeyStore keys = crypto.masterKeyStore(file, "store-Password-1".toCharArray());
        EncryptedField field = crypto.envelope(keys).encrypt(SECRET, CONTEXT);
        keys.rotate();
        byte[] macBefore = keys.authenticator("audit").mac(SECRET);

        assertTrue(Files.size(file) > 0);
        MasterKeyStore reopened = crypto.masterKeyStore(file, "store-Password-1".toCharArray());

        assertEquals(Set.of(1, 2), reopened.versions());
        assertEquals(2, reopened.currentVersion());
        assertArrayEquals(SECRET, crypto.envelope(reopened).decrypt(field, CONTEXT));
        assertArrayEquals(macBefore, reopened.authenticator("audit").mac(SECRET), "ключ MAC журнала сохранен");
        assertThrows(CryptoException.class, () -> crypto.masterKeyStore(file, "wrong".toCharArray()));
    }

    @Test
    @DisplayName("Текущий мастер-ключ нельзя вывести из обращения; DEK с чужим контекстом не разворачивается")
    void keyStoreGuards() {
        MasterKeyStore keys = crypto.ephemeralMasterKeyStore();
        WrappedKey wrapped = keys.wrap(new byte[32], CONTEXT);

        assertThrows(IllegalStateException.class, () -> keys.retire(1));
        assertThrows(IntegrityException.class, () -> keys.unwrap(wrapped, "other".getBytes(StandardCharsets.UTF_8)));
        assertThrows(IllegalArgumentException.class, () -> keys.authenticator("Bad Purpose"));
    }

    @Test
    @DisplayName("ГОСТ-профиль: значение и ключ данных шифруются «Кузнечиком», подмена и перенос обнаруживаются")
    void gostProfileEncrypts() {
        CryptoServices gost = CryptoServices.create(CryptoSettings.defaults(CryptoProfile.GOST));
        MasterKeyStore keys = gost.ephemeralMasterKeyStore();
        EnvelopeEncryption envelope = gost.envelope(keys);

        EncryptedField field = EncryptedField.decode(envelope.encrypt(SECRET, CONTEXT).encode());
        byte[] ciphertext = field.value().ciphertext();
        ciphertext[0] ^= 1;
        EncryptedField tampered = new EncryptedField(field.algorithm(), field.keyVersion(), field.wrappedKey(),
                new SealedData(field.value().nonce(), ciphertext, field.value().tag()));

        assertEquals("GOST3412-2015-CTR-CMAC", field.algorithm());
        assertArrayEquals(SECRET, envelope.decrypt(field, CONTEXT));
        assertThrows(IntegrityException.class, () -> envelope.decrypt(tampered, CONTEXT));
        assertThrows(IntegrityException.class, () -> envelope.decrypt(field,
                "vacation\nv-2\ncontact".getBytes(StandardCharsets.UTF_8)));
        assertThrows(IntegrityException.class, () -> crypto.envelope(crypto.ephemeralMasterKeyStore())
                .decrypt(field, CONTEXT), "строку ГОСТ-профиля международный профиль не принимает");
    }

    @Test
    @DisplayName("ГОСТ-профиль: мастер-ключи «Кузнечика» сохраняются в PKCS#12, ротация перезаворачивает ключ данных")
    void gostMasterKeysPersistAndRotate() {
        CryptoServices gost = CryptoServices.create(CryptoSettings.defaults(CryptoProfile.GOST));
        Path file = dir.resolve("gost-keys.p12");
        MasterKeyStore keys = gost.masterKeyStore(file, "store-Password-1".toCharArray());
        EncryptedField old = gost.envelope(keys).encrypt(SECRET, CONTEXT);
        assertEquals(2, keys.rotate());
        byte[] mac = keys.authenticator("audit").mac(SECRET);

        MasterKeyStore reopened = gost.masterKeyStore(file, "store-Password-1".toCharArray());
        EnvelopeEncryption envelope = gost.envelope(reopened);
        EncryptedField rewrapped = envelope.rewrap(old, CONTEXT);

        assertEquals(Set.of(1, 2), reopened.versions());
        assertEquals(2, rewrapped.keyVersion());
        assertArrayEquals(SECRET, envelope.decrypt(old, CONTEXT));
        assertArrayEquals(SECRET, envelope.decrypt(rewrapped, CONTEXT));
        assertTrue(reopened.authenticator("audit").verify(SECRET, mac),
                "ключ HMAC-Стрибог журнала сохранился в файле вместе с мастер-ключами");
    }
}
