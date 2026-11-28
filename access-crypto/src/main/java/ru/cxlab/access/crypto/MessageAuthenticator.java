package ru.cxlab.access.crypto;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.Provider;
import java.util.Objects;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import ru.cxlab.access.crypto.exception.CryptoException;

/**
 * Код аутентификации сообщения (HMAC): контрольная сумма с секретным ключом. Без ключа ее нельзя ни подделать,
 * ни пересчитать после изменения данных. Используется в MAC-цепочке журнала (ФТ-17).
 * Алгоритм: HMAC-SHA-256 или HMAC-Стрибог-256 — по профилю.
 */
public final class MessageAuthenticator {

    // Имя алгоритма для JCA, например "HmacSHA256".
    private final String algorithm;
    // Провайдер Bouncy Castle для ГОСТ; null — стандартный провайдер JDK.
    private final Provider provider;
    private final byte[] key;

    // Создается только через CryptoServices.authenticator(...) (его же вызывает MasterKeyStore).
    MessageAuthenticator(String algorithm, Provider provider, byte[] key) {
        this.algorithm = Objects.requireNonNull(algorithm, "algorithm");
        this.provider = provider;
        // Своя копия ключа: вызывающий код может затереть исходный массив.
        this.key = Objects.requireNonNull(key, "key").clone();
    }

    /**
     * Вычисляет HMAC от данных.
     *
     * @param data данные
     * @return 32 байта кода аутентификации
     */
    public byte[] mac(byte[] data) {
        try {
            // Объект Mac не потокобезопасен — создается на каждый вызов.
            Mac mac = provider == null ? Mac.getInstance(algorithm) : Mac.getInstance(algorithm, provider);
            mac.init(new SecretKeySpec(key, algorithm));
            return mac.doFinal(data);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("MAC computation failed", e);
        }
    }

    /**
     * Проверяет, что код аутентификации соответствует данным.
     *
     * @param data     данные
     * @param expected сохраненный код
     * @return {@code true}, если данные не изменялись
     */
    public boolean verify(byte[] data, byte[] expected) {
        // isEqual сравнивает за постоянное время: по времени ответа нельзя угадать, сколько байтов совпало.
        return expected != null && MessageDigest.isEqual(mac(data), expected);
    }
}
