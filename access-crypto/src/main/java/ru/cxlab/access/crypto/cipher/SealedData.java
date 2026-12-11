package ru.cxlab.access.crypto.cipher;

import java.util.Objects;

/**
 * Результат аутентифицированного шифрования: nonce, шифротекст и тег. Неизменяемый: массивы копируются
 * и при создании, и при чтении, чтобы снаружи их нельзя было изменить.
 *
 * @param nonce      случайное одноразовое значение, с которым шифровали (для AES-GCM — 12 байт)
 * @param ciphertext зашифрованные данные (той же длины, что открытые)
 * @param tag        тег целостности (16 байт для AES-GCM, 16 байт имитовставки для «Кузнечика»)
 */
public record SealedData(byte[] nonce, byte[] ciphertext, byte[] tag) {

    public SealedData {
        // Копии: иначе вызывающий код мог бы изменить массив после создания объекта.
        nonce = Objects.requireNonNull(nonce, "nonce").clone();
        ciphertext = Objects.requireNonNull(ciphertext, "ciphertext").clone();
        tag = Objects.requireNonNull(tag, "tag").clone();
    }

    @Override
    public byte[] nonce() {
        return nonce.clone();
    }

    @Override
    public byte[] ciphertext() {
        return ciphertext.clone();
    }

    @Override
    public byte[] tag() {
        return tag.clone();
    }

    // equals и hashCode переопределены: у record по умолчанию массивы сравниваются по ссылке, а не по содержимому.
    @Override
    public boolean equals(Object other) {
        return other instanceof SealedData s && java.util.Arrays.equals(nonce, s.nonce)
                && java.util.Arrays.equals(ciphertext, s.ciphertext) && java.util.Arrays.equals(tag, s.tag);
    }

    @Override
    public int hashCode() {
        return 31 * (31 * java.util.Arrays.hashCode(nonce) + java.util.Arrays.hashCode(ciphertext))
                + java.util.Arrays.hashCode(tag);
    }

    // В журнал и отладку попадает только длина, без самих байтов.
    @Override
    public String toString() {
        return "SealedData[" + ciphertext.length + " bytes]";
    }
}
