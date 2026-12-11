package ru.cxlab.access.crypto.signature;

import ru.cxlab.access.crypto.CryptoServices;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.Provider;
import java.security.Signature;
import java.security.SignatureException;
import java.util.Objects;
import ru.cxlab.access.crypto.exception.CryptoException;

/**
 * Электронная подпись токенов доступа: подписывает закрытым ключом, проверяет открытым.
 * Алгоритм задает {@link CryptoServices} по профилю: ECDSA P-256 с SHA-256 или ГОСТ 34.10-2018 со Стрибогом.
 */
public final class TokenSigner {

    // Имя алгоритма для JCA, например "SHA256withECDSA".
    private final String algorithm;
    // Провайдер Bouncy Castle для ГОСТ; null — взять стандартный провайдер JDK.
    private final Provider provider;
    private final String keyId;
    private final KeyPair keyPair;

    /**
     * Обычно создается через {@code CryptoServices.signer(...)}, который подставляет алгоритм профиля.
     * Закрытый ключ берется из {@link SigningKey} внутри пакета и наружу не выдается.
     *
     * @param algorithm имя алгоритма подписи для JCA, например {@code SHA256withECDSA}
     * @param provider  провайдер JCA или {@code null} для стандартного провайдера JDK
     * @param key       ключ подписи
     */
    public TokenSigner(String algorithm, Provider provider, SigningKey key) {
        this.algorithm = Objects.requireNonNull(algorithm, "algorithm");
        this.provider = provider;
        Objects.requireNonNull(key, "key");
        this.keyId = key.keyId();
        this.keyPair = key.keyPair();
    }

    /**
     * @return идентификатор ключа, которым подписываются токены
     */
    public String keyId() {
        return keyId;
    }

    /**
     * Подписывает данные закрытым ключом.
     *
     * @param data подписываемые байты (тело токена)
     * @return подпись
     */
    public byte[] sign(byte[] data) {
        try {
            Signature signature = instance();
            signature.initSign(keyPair.getPrivate());
            signature.update(data);
            return signature.sign();
        } catch (GeneralSecurityException e) {
            throw new CryptoException("signing failed", e);
        }
    }

    /**
     * Проверяет подпись открытым ключом.
     *
     * @param data           данные, которые якобы подписаны
     * @param signatureBytes подпись из токена
     * @return {@code true}, если подпись верна; {@code false} при неверной или испорченной подписи
     */
    public boolean verify(byte[] data, byte[] signatureBytes) {
        try {
            Signature signature = instance();
            signature.initVerify(keyPair.getPublic());
            signature.update(data);
            return signature.verify(signatureBytes);
        } catch (SignatureException e) {
            // Подпись не разбирается (мусор вместо подписи) — это просто «неверна», а не сбой.
            return false;
        } catch (GeneralSecurityException e) {
            throw new CryptoException("signature verification failed", e);
        }
    }

    // Объект Signature не потокобезопасен, поэтому на каждый вызов создается новый.
    private Signature instance() throws GeneralSecurityException {
        return provider == null ? Signature.getInstance(algorithm) : Signature.getInstance(algorithm, provider);
    }
}
