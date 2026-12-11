package ru.cxlab.access.crypto.envelope;

import java.util.Base64;
import java.util.Objects;
import java.util.regex.Pattern;
import ru.cxlab.access.crypto.exception.IntegrityException;
import ru.cxlab.access.crypto.cipher.SealedData;

/**
 * Зашифрованное значение поля вместе со всем, что нужно для расшифрования. Хранится в базе одной строкой:
 * {@code cx1.<алгоритм>.<версия ключа>.<nonce ключа>.<ключ>.<тег ключа>.<nonce>.<значение>.<тег>}.
 *
 * @param algorithm  алгоритм шифрования, например {@code AES-256-GCM}
 * @param keyVersion версия мастер-ключа, которым завернут ключ данных
 * @param wrappedKey завернутый ключ данных
 * @param value      зашифрованное значение
 */
public record EncryptedField(String algorithm, int keyVersion, SealedData wrappedKey, SealedData value) {

    // Версия формата строки: при изменении формата появится cx2, старые строки останутся читаемыми.
    private static final String FORMAT = "cx1";
    private static final Pattern ALGORITHM = Pattern.compile("[A-Za-z0-9-]{1,32}");
    // base64url: без '+' и '/', поэтому строку безопасно хранить и передавать; '.' служит разделителем.
    private static final Base64.Encoder ENCODER = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder DECODER = Base64.getUrlDecoder();
    // cx1 + алгоритм + версия + 3 части ключа + 3 части значения.
    private static final int PARTS = 9;

    public EncryptedField {
        Objects.requireNonNull(algorithm, "algorithm");
        // Имя алгоритма не может содержать '.', иначе строка разобралась бы неверно.
        if (!ALGORITHM.matcher(algorithm).matches()) {
            throw new IllegalArgumentException("invalid algorithm name");
        }
        if (keyVersion < 1) {
            throw new IllegalArgumentException("invalid key version");
        }
        Objects.requireNonNull(wrappedKey, "wrappedKey");
        Objects.requireNonNull(value, "value");
    }

    /**
     * @return строка для хранения в базе
     */
    public String encode() {
        return String.join(".", FORMAT, algorithm, Integer.toString(keyVersion),
                b64(wrappedKey.nonce()), b64(wrappedKey.ciphertext()), b64(wrappedKey.tag()),
                b64(value.nonce()), b64(value.ciphertext()), b64(value.tag()));
    }

    /**
     * Разбирает строку из базы.
     *
     * @param encoded строка, полученная {@link #encode()}
     * @return зашифрованное поле
     * @throws IntegrityException если строка испорчена
     */
    public static EncryptedField decode(String encoded) {
        Objects.requireNonNull(encoded, "encoded");
        // -1 — сохранять пустые части в конце, чтобы обрезанная строка не прошла проверку числа частей.
        String[] parts = encoded.split("\\.", -1);
        if (parts.length != PARTS || !FORMAT.equals(parts[0])) {
            throw new IntegrityException("malformed encrypted field");
        }
        try {
            return new EncryptedField(parts[1], Integer.parseInt(parts[2]),
                    new SealedData(DECODER.decode(parts[3]), DECODER.decode(parts[4]), DECODER.decode(parts[5])),
                    new SealedData(DECODER.decode(parts[6]), DECODER.decode(parts[7]), DECODER.decode(parts[8])));
        } catch (IllegalArgumentException e) {
            // Не число, не base64, недопустимое имя алгоритма — для вызывающего это одна ошибка: строка испорчена.
            throw new IntegrityException("malformed encrypted field");
        }
    }

    private static String b64(byte[] data) {
        return ENCODER.encodeToString(data);
    }
}
