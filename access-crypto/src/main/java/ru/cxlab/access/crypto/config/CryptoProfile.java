package ru.cxlab.access.crypto.config;

/**
 * Набор криптографических алгоритмов библиотеки.
 */
public enum CryptoProfile {

    /** Argon2id, ECDSA P-256, HMAC-SHA-256, AES-256-GCM. */
    INTERNATIONAL,

    /** PBKDF2-HMAC-Стрибог-256, ГОСТ 34.10-2018, HMAC-Стрибог-256, «Кузнечик» CTR + имитовставка. */
    GOST
}
