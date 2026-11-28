package ru.cxlab.access.crypto.jca;

import java.util.List;
import java.util.Objects;
import ru.cxlab.access.crypto.PasswordHasher;

/**
 * Хешер «один пишет, все проверяют»: новые хеши создает основной алгоритм профиля, а проверять умеет хеши
 * всех известных алгоритмов. Нужен для ФТ-15: после смены профиля старые пароли пользователей продолжают работать.
 */
public final class DelegatingPasswordHasher implements PasswordHasher {

    private final PasswordHasher primary;
    private final List<PasswordHasher> verifiers;

    /**
     * @param primary   алгоритм для новых хешей
     * @param verifiers алгоритмы, которыми можно проверить сохраненный хеш
     */
    public DelegatingPasswordHasher(PasswordHasher primary, List<PasswordHasher> verifiers) {
        this.primary = Objects.requireNonNull(primary, "primary");
        this.verifiers = List.copyOf(verifiers);
    }

    @Override
    public String hash(char[] password) {
        return primary.hash(password);
    }

    @Override
    public boolean verify(char[] password, String encodedHash) {
        // Каждый хешер сам отказывается от чужой строки по префиксу ($argon2id$ / $pbkdf2-streebog256$),
        // поэтому реально вычисление выполнит только подходящий.
        for (PasswordHasher verifier : verifiers) {
            if (verifier.verify(password, encodedHash)) {
                return true;
            }
        }
        return false;
    }
}
