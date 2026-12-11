package ru.cxlab.access.crypto;

import ru.cxlab.access.crypto.cipher.AuthenticatedCipher;
import ru.cxlab.access.crypto.mac.MessageAuthenticator;
import ru.cxlab.access.crypto.password.PasswordHasher;
import ru.cxlab.access.crypto.cipher.SealedData;
import ru.cxlab.access.crypto.signature.TokenSigner;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import ru.cxlab.access.crypto.config.CryptoProfile;
import ru.cxlab.access.crypto.config.CryptoSettings;
import ru.cxlab.access.crypto.exception.IntegrityException;

class CryptoServicesTest {

    private static CryptoServices services(CryptoProfile profile) {
        return CryptoServices.create(CryptoSettings.defaults(profile).withPasswordHashing(1024, 1, 1, 1000));
    }

    private static final byte[] DATA = "v1|token|acc1|2026-11-26".getBytes(StandardCharsets.UTF_8);

    @ParameterizedTest
    @EnumSource(CryptoProfile.class)
    @DisplayName("Пароль хранится как хеш с солью; верный пароль проходит, неверный — нет")
    void passwordHashing(CryptoProfile profile) {
        PasswordHasher hasher = services(profile).passwordHasher();
        char[] password = "Correct-Horse-1".toCharArray();

        String first = hasher.hash(password);
        String second = hasher.hash(password);

        assertNotEquals(first, second, "соль — у каждого хеша своя");
        assertFalse(first.contains("Correct"), "пароль не хранится в открытом виде");
        assertTrue(first.startsWith(profile == CryptoProfile.GOST ? "$pbkdf2-streebog256$" : "$argon2id$"));
        assertTrue(hasher.verify(password, first));
        assertFalse(hasher.verify("correct-horse-1".toCharArray(), first));
    }

    @ParameterizedTest
    @EnumSource(CryptoProfile.class)
    @DisplayName("Параметры сложности записаны в хеше; поврежденный хеш не проходит проверку")
    void passwordHashTampering(CryptoProfile profile) {
        PasswordHasher hasher = services(profile).passwordHasher();
        char[] password = "Correct-Horse-1".toCharArray();
        String hash = hasher.hash(password);

        assertTrue(hash.contains(profile == CryptoProfile.GOST ? "$i=1000$" : "m=1024,t=1,p=1"));
        assertFalse(hasher.verify(password, hash.substring(0, hash.length() - 2) + "AA"));
        assertFalse(hasher.verify(password, "garbage"));
        assertFalse(hasher.verify(password, null));
    }

    @ParameterizedTest
    @EnumSource(CryptoProfile.class)
    @DisplayName("При смене профиля старые хеши паролей продолжают проверяться")
    void verifiesHashesOfOtherProfile(CryptoProfile profile) {
        CryptoProfile other = profile == CryptoProfile.GOST ? CryptoProfile.DEFAULT : CryptoProfile.GOST;
        char[] password = "Correct-Horse-1".toCharArray();
        String oldHash = services(other).passwordHasher().hash(password);

        assertTrue(services(profile).passwordHasher().verify(password, oldHash));
    }

    @ParameterizedTest
    @EnumSource(CryptoProfile.class)
    @DisplayName("Подпись проверяется; измененные данные или чужой ключ — нет")
    void signatures(CryptoProfile profile) {
        CryptoServices crypto = services(profile);
        TokenSigner signer = crypto.signer(crypto.generateSigningKey());
        TokenSigner otherSigner = crypto.signer(crypto.generateSigningKey());

        byte[] signature = signer.sign(DATA);

        assertTrue(signer.verify(DATA, signature));
        byte[] tampered = DATA.clone();
        tampered[0] ^= 1;
        assertFalse(signer.verify(tampered, signature));
        assertFalse(otherSigner.verify(DATA, signature));
        assertFalse(signer.verify(DATA, new byte[] {1, 2, 3}));
        assertEquals(32, signer.keyId().length());
    }

    @ParameterizedTest
    @EnumSource(CryptoProfile.class)
    @DisplayName("MAC проверяется; изменение данных или другой ключ — нет")
    void macs(CryptoProfile profile) {
        CryptoServices crypto = services(profile);
        MessageAuthenticator mac = crypto.authenticator(crypto.newMacKey());
        MessageAuthenticator otherMac = crypto.authenticator(crypto.newMacKey());

        byte[] tag = mac.mac(DATA);

        assertEquals(32, tag.length);
        assertTrue(mac.verify(DATA, tag));
        assertFalse(otherMac.verify(DATA, tag));
        byte[] tampered = DATA.clone();
        tampered[1] ^= 1;
        assertFalse(mac.verify(tampered, tag));
        assertThrows(IllegalArgumentException.class, () -> crypto.authenticator(new byte[8]));
    }

    @ParameterizedTest
    @EnumSource(CryptoProfile.class)
    @DisplayName("Аутентифицированное шифрование — расшифрование возвращает исходные данные")
    void encryptionRoundTrip(CryptoProfile profile) {
        AuthenticatedCipher cipher = services(profile).cipher();
        byte[] key = cipher.newKey();
        byte[] plaintext = "паспорт 4510 123456".getBytes(StandardCharsets.UTF_8);
        byte[] aad = "employee:42:passport".getBytes(StandardCharsets.UTF_8);

        SealedData sealed = cipher.encrypt(key, plaintext, aad);
        SealedData again = cipher.encrypt(key, plaintext, aad);

        assertArrayEquals(plaintext, cipher.decrypt(key, sealed, aad));
        assertNotEquals(sealed, again, "nonce каждый раз новый");
        assertEquals(profile == CryptoProfile.GOST ? 64 : 32, cipher.keyLength());
    }

    @ParameterizedTest
    @EnumSource(CryptoProfile.class)
    @DisplayName("Изменение шифртекста, тега или связанных данных обнаруживается")
    void encryptionDetectsTampering(CryptoProfile profile) {
        AuthenticatedCipher cipher = services(profile).cipher();
        byte[] key = cipher.newKey();
        byte[] aad = "employee:42:passport".getBytes(StandardCharsets.UTF_8);
        SealedData sealed = cipher.encrypt(key, "secret".getBytes(StandardCharsets.UTF_8), aad);

        byte[] ct = sealed.ciphertext();
        ct[0] ^= 1;
        SealedData modifiedCiphertext = new SealedData(sealed.nonce(), ct, sealed.tag());
        byte[] tag = sealed.tag();
        tag[0] ^= 1;
        SealedData modifiedTag = new SealedData(sealed.nonce(), sealed.ciphertext(), tag);

        assertThrows(IntegrityException.class, () -> cipher.decrypt(key, modifiedCiphertext, aad));
        assertThrows(IntegrityException.class, () -> cipher.decrypt(key, modifiedTag, aad));
        assertThrows(IntegrityException.class,
                () -> cipher.decrypt(key, sealed, "employee:43:passport".getBytes(StandardCharsets.UTF_8)));
        assertThrows(IntegrityException.class, () -> cipher.decrypt(cipher.newKey(), sealed, aad));
        assertThrows(IllegalArgumentException.class, () -> cipher.encrypt(new byte[5], new byte[1], aad));
    }

    @ParameterizedTest
    @EnumSource(CryptoProfile.class)
    @DisplayName("Случайные значения — SecureRandom, идентификаторы не повторяются")
    void randomness(CryptoProfile profile) {
        Randomness random = services(profile).random();

        assertEquals(32, random.bytes(32).length);
        assertNotEquals(random.identifier(), random.identifier());
        assertThrows(IllegalArgumentException.class, () -> random.bytes(0));
    }

    @org.junit.jupiter.api.Test
    @DisplayName("Значения по умолчанию — строгие; слишком слабые параметры отклоняются")
    void strictDefaults() {
        CryptoSettings defaults = CryptoSettings.defaults();

        assertEquals(CryptoProfile.DEFAULT, defaults.profile());
        assertEquals(65_536, defaults.argon2MemoryKib());
        assertEquals(600_000, defaults.pbkdf2Iterations());
        assertThrows(IllegalArgumentException.class, () -> defaults.withPasswordHashing(64, 1, 1, 1000));
        assertThrows(IllegalArgumentException.class, () -> defaults.withPasswordHashing(1024, 1, 1, 10));
    }
}
