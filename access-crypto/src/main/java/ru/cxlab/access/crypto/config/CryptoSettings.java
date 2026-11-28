package ru.cxlab.access.crypto.config;

import java.util.Objects;

/**
 * Настройки криптографии: профиль и параметры хеширования паролей. Слишком слабые значения отклоняются
 * при создании (ОТ-3: строгие значения по умолчанию).
 *
 * @param profile           набор алгоритмов
 * @param argon2MemoryKib   память Argon2id в КиБ (m)
 * @param argon2Iterations  проходы Argon2id (t)
 * @param argon2Parallelism полосы Argon2id (p)
 * @param pbkdf2Iterations  итерации PBKDF2-Стрибог
 */
public record CryptoSettings(
        CryptoProfile profile,
        int argon2MemoryKib,
        int argon2Iterations,
        int argon2Parallelism,
        int pbkdf2Iterations) {

    // Значения по умолчанию: Argon2id по рекомендации OWASP и RFC 9106, PBKDF2 — 600 000 итераций (OWASP).
    public static final int DEFAULT_ARGON2_MEMORY_KIB = 65_536;
    public static final int DEFAULT_ARGON2_ITERATIONS = 3;
    public static final int DEFAULT_ARGON2_PARALLELISM = 1;
    public static final int DEFAULT_PBKDF2_ITERATIONS = 600_000;

    // Допустимые границы: Argon2id от 1 МиБ (так быстро идут тесты) до 1 ГиБ, PBKDF2 — от 1 000 итераций.
    static final int MIN_ARGON2_MEMORY_KIB = 1_024;
    static final int MAX_ARGON2_MEMORY_KIB = 1_048_576;
    static final int MIN_PBKDF2_ITERATIONS = 1_000;

    public CryptoSettings {
        Objects.requireNonNull(profile, "profile");
        if (argon2MemoryKib < MIN_ARGON2_MEMORY_KIB || argon2MemoryKib > MAX_ARGON2_MEMORY_KIB) {
            throw new IllegalArgumentException("argon2MemoryKib out of range");
        }
        if (argon2Iterations < 1 || argon2Parallelism < 1 || argon2Parallelism > 16) {
            throw new IllegalArgumentException("invalid argon2 parameters");
        }
        if (pbkdf2Iterations < MIN_PBKDF2_ITERATIONS) {
            throw new IllegalArgumentException("pbkdf2Iterations too small");
        }
    }

    /**
     * @param profile набор алгоритмов
     * @return настройки по умолчанию для профиля
     */
    public static CryptoSettings defaults(CryptoProfile profile) {
        return new CryptoSettings(profile, DEFAULT_ARGON2_MEMORY_KIB, DEFAULT_ARGON2_ITERATIONS,
                DEFAULT_ARGON2_PARALLELISM, DEFAULT_PBKDF2_ITERATIONS);
    }

    /**
     * @return настройки по умолчанию для международного профиля
     */
    public static CryptoSettings defaults() {
        return defaults(CryptoProfile.INTERNATIONAL);
    }

    /**
     * Копия настроек с другими параметрами хеширования (тесты используют облегченные, чтобы идти быстро).
     *
     * @param memoryKib   память Argon2id в КиБ
     * @param iterations  проходы Argon2id
     * @param parallelism полосы Argon2id
     * @param pbkdf2      итерации PBKDF2
     * @return новые настройки
     */
    public CryptoSettings withPasswordHashing(int memoryKib, int iterations, int parallelism, int pbkdf2) {
        return new CryptoSettings(profile, memoryKib, iterations, parallelism, pbkdf2);
    }
}
