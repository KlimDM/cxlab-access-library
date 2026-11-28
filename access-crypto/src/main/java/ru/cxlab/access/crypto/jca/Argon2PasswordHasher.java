package ru.cxlab.access.crypto.jca;

import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Objects;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;
import ru.cxlab.access.crypto.PasswordHasher;
import ru.cxlab.access.crypto.Randomness;

/**
 * Хеширование паролей алгоритмом Argon2id (RFC 9106) — международный профиль. Алгоритм требует много памяти
 * на каждую попытку (64 МиБ по умолчанию), поэтому подбор пароля на видеокартах становится дорогим.
 * Сам Argon2 вычисляет Bouncy Castle; класс выбирает соль и параметры и упаковывает результат в строку PHC.
 */
public final class Argon2PasswordHasher implements PasswordHasher {

    /** Имя схемы в строке PHC: {@code $argon2id$…}. */
    public static final String SCHEME = "argon2id";

    // 16 байт соли и 32 байта хеша — рекомендации RFC 9106.
    private static final int SALT_LENGTH = 16;
    private static final int HASH_LENGTH = 32;

    private final Randomness random;
    private final int memoryKib;
    private final int iterations;
    private final int parallelism;

    /**
     * @param random      источник соли
     * @param memoryKib   память на одно вычисление в КиБ (параметр m)
     * @param iterations  число проходов по памяти (параметр t)
     * @param parallelism число параллельных полос (параметр p)
     */
    public Argon2PasswordHasher(Randomness random, int memoryKib, int iterations, int parallelism) {
        this.random = Objects.requireNonNull(random, "random");
        this.memoryKib = memoryKib;
        this.iterations = iterations;
        this.parallelism = parallelism;
    }

    @Override
    public String hash(char[] password) {
        Objects.requireNonNull(password, "password");
        // Новая соль на каждый хеш: одинаковые пароли дают разные строки, готовые таблицы хешей бесполезны.
        byte[] salt = random.bytes(SALT_LENGTH);
        byte[] hash = derive(password, salt, memoryKib, iterations, parallelism, HASH_LENGTH);
        // Строка PHC: $argon2id$v=19$m=65536,t=3,p=1$<соль base64>$<хеш base64>.
        String encoded = "$" + SCHEME + "$v=19$m=" + memoryKib + ",t=" + iterations + ",p=" + parallelism
                + "$" + EncodedHash.encode(salt) + "$" + EncodedHash.encode(hash);
        // Затираем байты хеша в памяти: в строке они уже есть, массив больше не нужен.
        Arrays.fill(hash, (byte) 0);
        return encoded;
    }

    @Override
    public boolean verify(char[] password, String encodedHash) {
        Objects.requireNonNull(password, "password");
        // Чужая схема (например, хеш ГОСТ-профиля) — не наш случай, проверит другой хешер.
        if (encodedHash == null || !encodedHash.startsWith("$" + SCHEME + "$")) {
            return false;
        }
        try {
            // "$argon2id$v=19$m=…,t=…,p=…$соль$хеш" → ["", "argon2id", "v=19", "m=…,t=…,p=…", соль, хеш].
            String[] parts = encodedHash.split("\\$");
            if (parts.length != 6) {
                return false;
            }
            // Поддерживается только версия 19 (Argon2 1.3).
            EncodedHash.intParam(parts[2], "v", 19, 19);
            String[] params = parts[3].split(",");
            if (params.length != 3) {
                return false;
            }
            // Параметры берутся из строки, а не из настроек: хеши со старыми параметрами тоже проверяются.
            // Границы не дают испорченной строке из базы заставить сервер выделить гигабайты памяти.
            int m = EncodedHash.intParam(params[0], "m", 8, 1_048_576);
            int t = EncodedHash.intParam(params[1], "t", 1, 100);
            int p = EncodedHash.intParam(params[2], "p", 1, 16);
            byte[] salt = EncodedHash.decode(parts[4]);
            byte[] expected = EncodedHash.decode(parts[5]);
            // Хешируем введенный пароль с той же солью и параметрами и сравниваем результат.
            byte[] actual = derive(password, salt, m, t, p, expected.length);
            // Сравнение за постоянное время: по времени ответа нельзя понять, сколько байтов совпало.
            boolean equal = MessageDigest.isEqual(expected, actual);
            Arrays.fill(actual, (byte) 0);
            return equal;
        } catch (IllegalArgumentException e) {
            // Испорченная строка (не число, не base64, параметр вне границ) — пароль не подходит.
            return false;
        }
    }

    // Вычисление Argon2id средствами Bouncy Castle («легкий» API, без регистрации провайдера).
    private static byte[] derive(char[] password, byte[] salt, int m, int t, int p, int length) {
        Argon2Parameters parameters = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withSalt(salt)
                .withMemoryAsKB(m)
                .withIterations(t)
                .withParallelism(p)
                .build();
        Argon2BytesGenerator generator = new Argon2BytesGenerator();
        generator.init(parameters);
        byte[] out = new byte[length];
        // Здесь выполняется весь алгоритм: заполнение памяти блоками и t проходов по ней.
        generator.generateBytes(password, out);
        return out;
    }
}
