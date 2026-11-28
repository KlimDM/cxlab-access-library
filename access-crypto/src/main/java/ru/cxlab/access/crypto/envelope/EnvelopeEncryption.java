package ru.cxlab.access.crypto.envelope;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Objects;
import ru.cxlab.access.crypto.AuthenticatedCipher;
import ru.cxlab.access.crypto.exception.IntegrityException;
import ru.cxlab.access.crypto.SealedData;
import ru.cxlab.access.crypto.keystore.MasterKeyStore;
import ru.cxlab.access.crypto.keystore.WrappedKey;

/**
 * Конвертное шифрование значений (ADR-004, ФТ-13): каждое значение шифруется своим случайным ключом данных (DEK),
 * а DEK — мастер-ключом (KEK) из {@link MasterKeyStore}. Ротация мастер-ключа не требует перешифровывать данные:
 * достаточно перезавернуть короткие ключи данных.
 */
public final class EnvelopeEncryption {

    // Префикс AAD значения отличается от префикса AAD ключа ("cxlab-dek|"), чтобы их нельзя было перепутать.
    private static final byte[] VALUE_PREFIX = "cxlab-field|".getBytes(StandardCharsets.US_ASCII);

    private final AuthenticatedCipher cipher;
    private final MasterKeyStore keys;

    /**
     * @param cipher шифр значений
     * @param keys   хранилище мастер-ключей
     */
    public EnvelopeEncryption(AuthenticatedCipher cipher, MasterKeyStore keys) {
        this.cipher = Objects.requireNonNull(cipher, "cipher");
        this.keys = Objects.requireNonNull(keys, "keys");
    }

    /**
     * Шифрует значение.
     *
     * @param plaintext открытое значение
     * @param context   контекст «тип ресурса / id / поле»: зашифрованное значение нельзя перенести в другую запись
     * @return зашифрованное поле (значение + завернутый ключ данных)
     */
    public EncryptedField encrypt(byte[] plaintext, byte[] context) {
        Objects.requireNonNull(plaintext, "plaintext");
        // 1. Новый ключ данных — у каждого значения свой.
        byte[] dataKey = cipher.newKey();
        try {
            // 2. Шифруем значение ключом данных.
            SealedData value = cipher.encrypt(dataKey, plaintext, valueAad(context));
            // 3. Заворачиваем ключ данных мастер-ключом.
            WrappedKey wrapped = keys.wrap(dataKey, context);
            // 4. Храним вместе: алгоритм, версия мастер-ключа, завернутый ключ, зашифрованное значение.
            return new EncryptedField(cipher.algorithm(), wrapped.version(), wrapped.sealed(), value);
        } finally {
            // Открытый ключ данных нигде не сохраняется.
            Arrays.fill(dataKey, (byte) 0);
        }
    }

    /**
     * Расшифровывает значение.
     *
     * @param field   зашифрованное поле
     * @param context тот же контекст, что при шифровании
     * @return открытое значение
     */
    public byte[] decrypt(EncryptedField field, byte[] context) {
        // Сначала разворачиваем ключ данных, затем им расшифровываем значение.
        byte[] dataKey = unwrap(field, context);
        try {
            return cipher.decrypt(dataKey, field.value(), valueAad(context));
        } finally {
            Arrays.fill(dataKey, (byte) 0);
        }
    }

    /**
     * Перезаворачивает ключ данных текущим мастер-ключом; само значение не перешифровывается.
     * Используется после ротации мастер-ключа, перед выводом старой версии из обращения.
     *
     * @param field   зашифрованное поле
     * @param context контекст значения
     * @return то же значение с ключом, завернутым текущей версией мастер-ключа
     */
    public EncryptedField rewrap(EncryptedField field, byte[] context) {
        byte[] dataKey = unwrap(field, context);
        try {
            WrappedKey wrapped = keys.wrap(dataKey, context);
            // field.value() — прежний шифротекст, без изменений.
            return new EncryptedField(field.algorithm(), wrapped.version(), wrapped.sealed(), field.value());
        } finally {
            Arrays.fill(dataKey, (byte) 0);
        }
    }

    /**
     * Полностью перешифровывает значение: новый ключ данных и новый шифротекст. Нужно, если скомпрометирован
     * сам ключ данных.
     *
     * @param field   зашифрованное поле
     * @param context контекст значения
     * @return заново зашифрованное поле
     */
    public EncryptedField reencrypt(EncryptedField field, byte[] context) {
        byte[] plaintext = decrypt(field, context);
        try {
            return encrypt(plaintext, context);
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }
    }

    /**
     * @return текущая версия мастер-ключа (по ней видно, какие поля пора перезавернуть)
     */
    public int currentKeyVersion() {
        return keys.currentVersion();
    }

    private byte[] unwrap(EncryptedField field, byte[] context) {
        Objects.requireNonNull(field, "field");
        // Поле зашифровано другим алгоритмом — значит, подменено или пришло из другой системы.
        if (!cipher.algorithm().equals(field.algorithm())) {
            throw new IntegrityException("unexpected field algorithm");
        }
        return keys.unwrap(new WrappedKey(field.keyVersion(), field.wrappedKey()), context);
    }

    // AAD значения: "cxlab-field|" + контекст.
    private static byte[] valueAad(byte[] context) {
        Objects.requireNonNull(context, "context");
        byte[] result = Arrays.copyOf(VALUE_PREFIX, VALUE_PREFIX.length + context.length);
        System.arraycopy(context, 0, result, VALUE_PREFIX.length, context.length);
        return result;
    }
}
