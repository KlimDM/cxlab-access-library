package ru.cxlab.access.crypto.password;

import java.util.Base64;

/**
 * Вспомогательные функции для строк хешей паролей: base64 и разбор параметров вида {@code имя=число}.
 */
final class EncodedHash {

    // Формат PHC требует base64 без хвостовых символов '='.
    private static final Base64.Encoder ENCODER = Base64.getEncoder().withoutPadding();
    // Стандартный декодер понимает строку и с '=', и без них.
    private static final Base64.Decoder DECODER = Base64.getDecoder();

    // Только статические методы — объекты не создаются.
    private EncodedHash() {
    }

    // Байты → текст base64 (соль и хеш внутри строки PHC).
    static String encode(byte[] value) {
        return ENCODER.encodeToString(value);
    }

    // Текст base64 → байты; при неверной строке — IllegalArgumentException.
    static byte[] decode(String value) {
        return DECODER.decode(value);
    }

    // Разбирает часть вида "t=3": проверяет имя и что число лежит в границах [min, max].
    static int intParam(String part, String name, int min, int max) {
        if (!part.startsWith(name + "=")) {
            throw new IllegalArgumentException("missing parameter " + name);
        }
        // Число после "имя=" (NumberFormatException — подкласс IllegalArgumentException).
        int value = Integer.parseInt(part.substring(name.length() + 1));
        if (value < min || value > max) {
            throw new IllegalArgumentException("parameter out of range: " + name);
        }
        return value;
    }
}
