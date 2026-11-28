package ru.cxlab.access.crypto.jca;

import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Objects;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import ru.cxlab.access.crypto.AuthenticatedCipher;
import ru.cxlab.access.crypto.exception.CryptoException;
import ru.cxlab.access.crypto.exception.IntegrityException;
import ru.cxlab.access.crypto.Randomness;
import ru.cxlab.access.crypto.SealedData;

/**
 * Шифрование AES-256 в режиме GCM — международный профиль. GCM = режим счетчика (шифрование гаммой) + тег
 * целостности GHASH: одна операция и шифрует, и защищает от подмены. Сам AES-GCM выполняет JDK.
 */
public final class AesGcmCipher implements AuthenticatedCipher {

    /** Имя алгоритма в зашифрованных значениях. */
    public static final String ALGORITHM = "AES-256-GCM";

    // Шифр / режим / дополнение: в режиме GCM дополнение до длины блока не нужно.
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    // 32 байта = AES-256.
    private static final int KEY_LENGTH = 32;
    // 12 байт — стандартная длина nonce для GCM (NIST SP 800-38D).
    private static final int NONCE_LENGTH = 12;
    // 16 байт = 128-битный тег, максимальная длина.
    private static final int TAG_LENGTH = 16;

    private final Randomness random;

    /**
     * @param random источник ключей и nonce
     */
    public AesGcmCipher(Randomness random) {
        this.random = Objects.requireNonNull(random, "random");
    }

    @Override
    public String algorithm() {
        return ALGORITHM;
    }

    @Override
    public int keyLength() {
        return KEY_LENGTH;
    }

    @Override
    public byte[] newKey() {
        return random.bytes(KEY_LENGTH);
    }

    @Override
    public SealedData encrypt(byte[] key, byte[] plaintext, byte[] associatedData) {
        requireKey(key);
        // Новый случайный nonce на каждое шифрование: повтор пары «ключ + nonce» в GCM раскрывает данные.
        byte[] nonce = random.bytes(NONCE_LENGTH);
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            // Длина тега задается в битах: 16 * 8 = 128.
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"),
                    new GCMParameterSpec(TAG_LENGTH * 8, nonce));
            // AAD не шифруется, но входит в тег: при другом контексте расшифрование не пройдет.
            cipher.updateAAD(associatedData);
            // JDK возвращает шифротекст и тег одним массивом: [шифротекст | тег 16 байт].
            byte[] output = cipher.doFinal(plaintext);
            int split = output.length - TAG_LENGTH;
            // Разделяем на шифротекст и тег, чтобы хранить их отдельными полями.
            return new SealedData(nonce, Arrays.copyOfRange(output, 0, split),
                    Arrays.copyOfRange(output, split, output.length));
        } catch (GeneralSecurityException e) {
            throw new CryptoException("encryption failed", e);
        }
    }

    @Override
    public byte[] decrypt(byte[] key, SealedData sealed, byte[] associatedData) {
        requireKey(key);
        byte[] ciphertext = sealed.ciphertext();
        byte[] tag = sealed.tag();
        // Обратная склейка: JDK ждет на входе [шифротекст | тег].
        byte[] input = Arrays.copyOf(ciphertext, ciphertext.length + tag.length);
        System.arraycopy(tag, 0, input, ciphertext.length, tag.length);
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
                    new GCMParameterSpec(TAG_LENGTH * 8, sealed.nonce()));
            cipher.updateAAD(associatedData);
            // doFinal сначала проверяет тег и только при совпадении отдает открытый текст.
            return cipher.doFinal(input);
        } catch (AEADBadTagException e) {
            // Тег не совпал: изменен шифротекст, тег, nonce или контекст (AAD).
            throw new IntegrityException("ciphertext or associated data was modified");
        } catch (GeneralSecurityException e) {
            throw new CryptoException("decryption failed", e);
        }
    }

    // Ключ строго 32 байта: другой длины означает ошибку в вызывающем коде.
    private static void requireKey(byte[] key) {
        if (Objects.requireNonNull(key, "key").length != KEY_LENGTH) {
            throw new IllegalArgumentException("invalid key length");
        }
    }
}
