package ru.cxlab.access.crypto.jca;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.Provider;
import java.util.Arrays;
import java.util.Objects;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import ru.cxlab.access.crypto.AuthenticatedCipher;
import ru.cxlab.access.crypto.exception.CryptoException;
import ru.cxlab.access.crypto.exception.IntegrityException;
import ru.cxlab.access.crypto.Randomness;
import ru.cxlab.access.crypto.SealedData;

/**
 * Шифрование «Кузнечиком» (ГОСТ Р 34.12-2015) с имитовставкой — ГОСТ-профиль. Готового режима «шифрование +
 * целостность» (аналога GCM) для «Кузнечика» в Bouncy Castle нет, поэтому схема собрана из двух частей по принципу
 * Encrypt-then-MAC: шифрование в режиме гаммирования (CTR) и имитовставка (CMAC) от AAD, nonce и шифротекста.
 * Для шифрования и имитовставки — разные ключи. Сами «Кузнечик» и имитовставку вычисляет Bouncy Castle.
 */
public final class KuznyechikCtrMacCipher implements AuthenticatedCipher {

    /** Имя алгоритма в зашифрованных значениях. */
    public static final String ALGORITHM = "GOST3412-2015-CTR+GOST3412MAC";

    // «Кузнечик» в режиме счетчика (гаммирования), без дополнения.
    private static final String CIPHER = "GOST3412-2015/CTR/NoPadding";
    private static final String KEY_ALGORITHM = "GOST3412-2015";
    // Имитовставка на основе «Кузнечика».
    private static final String MAC = "GOST3412MAC";
    // Ключ «Кузнечика» — 256 бит.
    private static final int PART_KEY_LENGTH = 32;
    // Общий ключ 64 байта: первая половина — для шифрования, вторая — для имитовставки.
    private static final int KEY_LENGTH = PART_KEY_LENGTH * 2;
    // Синхропосылка CTR по ГОСТ Р 34.13-2015 — половина блока, 8 байт; вторую половину занимает счетчик.
    private static final int IV_LENGTH = 8;

    private final Randomness random;
    private final Provider provider;

    /**
     * @param random   источник ключей и синхропосылок
     * @param provider провайдер Bouncy Castle (в JDK ГОСТ-алгоритмов нет)
     */
    public KuznyechikCtrMacCipher(Randomness random, Provider provider) {
        this.random = Objects.requireNonNull(random, "random");
        this.provider = Objects.requireNonNull(provider, "provider");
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
        // Делим общий ключ на два независимых: один ключ для двух разных операций использовать нельзя.
        byte[] encKey = Arrays.copyOfRange(key, 0, PART_KEY_LENGTH);
        byte[] macKey = Arrays.copyOfRange(key, PART_KEY_LENGTH, KEY_LENGTH);
        // Новая синхропосылка на каждое шифрование: повтор в режиме CTR раскрывает данные.
        byte[] iv = random.bytes(IV_LENGTH);
        try {
            // 1. Шифрование: открытый текст XOR гамма, выработанная «Кузнечиком» из синхропосылки и счетчика.
            Cipher cipher = Cipher.getInstance(CIPHER, provider);
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(encKey, KEY_ALGORITHM), new IvParameterSpec(iv));
            byte[] ciphertext = cipher.doFinal(plaintext);
            // 2. Имитовставка от уже зашифрованных данных (Encrypt-then-MAC).
            byte[] tag = tag(macKey, associatedData, iv, ciphertext);
            return new SealedData(iv, ciphertext, tag);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("encryption failed", e);
        } finally {
            // Затираем копии ключей.
            Arrays.fill(encKey, (byte) 0);
            Arrays.fill(macKey, (byte) 0);
        }
    }

    @Override
    public byte[] decrypt(byte[] key, SealedData sealed, byte[] associatedData) {
        requireKey(key);
        byte[] encKey = Arrays.copyOfRange(key, 0, PART_KEY_LENGTH);
        byte[] macKey = Arrays.copyOfRange(key, PART_KEY_LENGTH, KEY_LENGTH);
        try {
            // 1. Сначала проверяем имитовставку: измененные данные даже не расшифровываются.
            byte[] expected = tag(macKey, associatedData, sealed.nonce(), sealed.ciphertext());
            // Сравнение за постоянное время.
            if (!MessageDigest.isEqual(expected, sealed.tag())) {
                throw new IntegrityException("ciphertext or associated data was modified");
            }
            // 2. Имитовставка совпала — расшифровываем (та же гамма, повторный XOR).
            Cipher cipher = Cipher.getInstance(CIPHER, provider);
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(encKey, KEY_ALGORITHM),
                    new IvParameterSpec(sealed.nonce()));
            return cipher.doFinal(sealed.ciphertext());
        } catch (GeneralSecurityException e) {
            throw new CryptoException("decryption failed", e);
        } finally {
            Arrays.fill(encKey, (byte) 0);
            Arrays.fill(macKey, (byte) 0);
        }
    }

    // Имитовставка от: длина AAD (4 байта) | AAD | синхропосылка | шифротекст.
    private byte[] tag(byte[] macKey, byte[] associatedData, byte[] iv, byte[] ciphertext)
            throws GeneralSecurityException {
        Mac mac = Mac.getInstance(MAC, provider);
        mac.init(new SecretKeySpec(macKey, KEY_ALGORITHM));
        // Длина AAD впереди нужна, чтобы границу между AAD и остальными данными нельзя было сдвинуть:
        // иначе пары ("ab", "c…") и ("a", "bc…") давали бы одинаковую имитовставку.
        mac.update(ByteBuffer.allocate(Integer.BYTES).putInt(associatedData.length).array());
        mac.update(associatedData);
        mac.update(iv);
        mac.update(ciphertext);
        return mac.doFinal();
    }

    // Ключ строго 64 байта (два ключа по 32).
    private static void requireKey(byte[] key) {
        if (Objects.requireNonNull(key, "key").length != KEY_LENGTH) {
            throw new IllegalArgumentException("invalid key length");
        }
    }
}
