package ru.cxlab.access.crypto.jca;

import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Objects;
import org.bouncycastle.crypto.PBEParametersGenerator;
import org.bouncycastle.crypto.digests.GOST3411_2012_256Digest;
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator;
import org.bouncycastle.crypto.params.KeyParameter;
import ru.cxlab.access.crypto.PasswordHasher;
import ru.cxlab.access.crypto.Randomness;

/**
 * Хеширование паролей PBKDF2 на основе HMAC-Стрибог-256 (ГОСТ Р 34.11-2012) — ГОСТ-профиль. Стоимость подбора
 * задается числом итераций (600 000 по умолчанию): HMAC применяется к своему же результату снова и снова.
 */
public final class Pbkdf2StreebogPasswordHasher implements PasswordHasher {

    /** Имя схемы в строке хеша: {@code $pbkdf2-streebog256$…} (собственное, в перечне PHC такого нет). */
    public static final String SCHEME = "pbkdf2-streebog256";

    private static final int SALT_LENGTH = 16;
    private static final int HASH_LENGTH = 32;

    private final Randomness random;
    private final int iterations;

    /**
     * @param random     источник соли
     * @param iterations число итераций PBKDF2
     */
    public Pbkdf2StreebogPasswordHasher(Randomness random, int iterations) {
        this.random = Objects.requireNonNull(random, "random");
        this.iterations = iterations;
    }

    @Override
    public String hash(char[] password) {
        Objects.requireNonNull(password, "password");
        byte[] salt = random.bytes(SALT_LENGTH);
        byte[] hash = derive(password, salt, iterations, HASH_LENGTH);
        // Строка вида $pbkdf2-streebog256$i=600000$<соль>$<хеш>.
        String encoded = "$" + SCHEME + "$i=" + iterations + "$" + EncodedHash.encode(salt) + "$"
                + EncodedHash.encode(hash);
        Arrays.fill(hash, (byte) 0);
        return encoded;
    }

    @Override
    public boolean verify(char[] password, String encodedHash) {
        Objects.requireNonNull(password, "password");
        // Не наша схема — проверит другой хешер.
        if (encodedHash == null || !encodedHash.startsWith("$" + SCHEME + "$")) {
            return false;
        }
        try {
            // ["", "pbkdf2-streebog256", "i=600000", соль, хеш].
            String[] parts = encodedHash.split("\\$");
            if (parts.length != 5) {
                return false;
            }
            // Верхняя граница не дает испорченной строке заставить сервер считать бесконечно долго.
            int i = EncodedHash.intParam(parts[2], "i", 1, 10_000_000);
            byte[] salt = EncodedHash.decode(parts[3]);
            byte[] expected = EncodedHash.decode(parts[4]);
            byte[] actual = derive(password, salt, i, expected.length);
            // Сравнение за постоянное время.
            boolean equal = MessageDigest.isEqual(expected, actual);
            Arrays.fill(actual, (byte) 0);
            return equal;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    // PBKDF2 (PKCS#5 v2) с HMAC-Стрибог-256 из Bouncy Castle.
    private static byte[] derive(char[] password, byte[] salt, int iterations, int length) {
        // PBKDF2 работает с байтами: переводим пароль в UTF-8, после вычисления затираем.
        byte[] passwordBytes = PBEParametersGenerator.PKCS5PasswordToUTF8Bytes(password);
        try {
            PKCS5S2ParametersGenerator generator = new PKCS5S2ParametersGenerator(new GOST3411_2012_256Digest());
            generator.init(passwordBytes, salt, iterations);
            // Длина результата задается в битах.
            return ((KeyParameter) generator.generateDerivedParameters(length * 8)).getKey();
        } finally {
            Arrays.fill(passwordBytes, (byte) 0);
        }
    }
}
