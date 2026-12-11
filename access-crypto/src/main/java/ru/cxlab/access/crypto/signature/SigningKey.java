package ru.cxlab.access.crypto.signature;

import java.security.KeyPair;
import java.util.Objects;

/**
 * Ключ подписи токенов: пара «закрытый + открытый ключ» и ее идентификатор. Идентификатор записывается
 * в токен, чтобы после смены ключа было понятно, каким ключом токен подписан.
 */
public final class SigningKey {

    private final String keyId;
    private final KeyPair keyPair;

    /**
     * @param keyId   идентификатор ключа
     * @param keyPair пара ключей (ECDSA P-256 или ГОСТ 34.10-2018)
     */
    public SigningKey(String keyId, KeyPair keyPair) {
        this.keyId = Objects.requireNonNull(keyId, "keyId");
        this.keyPair = Objects.requireNonNull(keyPair, "keyPair");
    }

    /**
     * @return идентификатор ключа
     */
    public String keyId() {
        return keyId;
    }

    // Доступ только внутри пакета: сами ключи получает лишь CryptoServices при создании TokenSigner.
    KeyPair keyPair() {
        return keyPair;
    }

    // Без ключей: закрытый ключ не должен попасть в журнал.
    @Override
    public String toString() {
        return "SigningKey[" + keyId + "]";
    }
}
