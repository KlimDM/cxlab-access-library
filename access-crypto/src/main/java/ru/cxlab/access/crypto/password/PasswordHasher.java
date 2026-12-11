package ru.cxlab.access.crypto.password;

/**
 * Хеширование паролей. Реализации: Argon2id (международный профиль) и PBKDF2-HMAC-Стрибог (ГОСТ).
 * Результат — строка формата PHC, в которой записаны алгоритм, параметры, соль и хеш.
 */
public interface PasswordHasher {

    /**
     * Вычисляет хеш пароля с новой случайной солью.
     *
     * @param password пароль; массив не затирается — это делает вызывающий код
     * @return строка для хранения в базе, например {@code $argon2id$v=19$m=65536,t=3,p=1$соль$хеш}
     */
    String hash(char[] password);

    /**
     * Проверяет пароль по сохраненной строке: берет из нее соль и параметры и вычисляет хеш заново.
     *
     * @param password    введенный пароль
     * @param encodedHash строка из базы (может быть {@code null} или испорчена — тогда {@code false})
     * @return {@code true}, если пароль совпал
     */
    boolean verify(char[] password, String encodedHash);
}
