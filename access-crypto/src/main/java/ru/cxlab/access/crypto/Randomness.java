package ru.cxlab.access.crypto;

import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.Objects;

/**
 * Источник криптографически стойких случайных данных для всей библиотеки: соли паролей, nonce шифрования,
 * ключи данных, идентификаторы сеансов и токенов. Внутри — только {@link SecureRandom} (ADR-003).
 */
public final class Randomness {

    // 16 байт = 128 бит: столько нужно, чтобы идентификатор нельзя было угадать перебором.
    private static final int IDENTIFIER_BYTES = 16;

    private final SecureRandom random;

    /**
     * @param random генератор, обычно {@code new SecureRandom()}, который создает {@link CryptoServices}
     */
    public Randomness(SecureRandom random) {
        this.random = Objects.requireNonNull(random, "random");
    }

    /**
     * Возвращает новый массив случайных байтов.
     *
     * @param length сколько байтов нужно (больше нуля)
     * @return случайные байты
     */
    public byte[] bytes(int length) {
        if (length < 1) {
            throw new IllegalArgumentException("length must be positive");
        }
        byte[] result = new byte[length];
        // SecureRandom заполняет массив случайными байтами из системного источника энтропии.
        random.nextBytes(result);
        return result;
    }

    /**
     * Случайный идентификатор: 16 байт в шестнадцатеричной записи (32 символа), например для id сеанса.
     *
     * @return строка вида {@code "3f9a…"}
     */
    public String identifier() {
        return HexFormat.of().formatHex(bytes(IDENTIFIER_BYTES));
    }
}
