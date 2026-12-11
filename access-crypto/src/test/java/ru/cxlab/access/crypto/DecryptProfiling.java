package ru.cxlab.access.crypto;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import ru.cxlab.access.crypto.config.CryptoProfile;
import ru.cxlab.access.crypto.config.CryptoSettings;
import ru.cxlab.access.crypto.envelope.EncryptedField;
import ru.cxlab.access.crypto.envelope.EnvelopeEncryption;

/**
 * Нагрузка для профилировщика: много раз подряд расшифровывает одно защищаемое поле в каждом профиле.
 * Не тест (Maven его не запускает): запускается вручную из IDE через «Profile … with IntelliJ Profiler».
 * Аргумент — профиль (DEFAULT или GOST); без аргумента — оба профиля по очереди.
 */
public final class DecryptProfiling {

    // Сколько секунд расшифровывать в каждом профиле: профилировщику нужно несколько секунд работы.
    private static final long SECONDS = 15;
    private static final byte[] COMMENT = "Поездка к морю, связь: +7 900 123-45-67".getBytes(StandardCharsets.UTF_8);
    private static final byte[] CONTEXT = "vacation\nv-1\ncomment".getBytes(StandardCharsets.UTF_8);

    private DecryptProfiling() {
    }

    public static void main(String[] args) throws Exception {
        Path dir = Files.createTempDirectory("decrypt-profiling");
        CryptoProfile[] profiles = args.length == 0
                ? CryptoProfile.values()
                : new CryptoProfile[] {CryptoProfile.valueOf(args[0])};
        for (CryptoProfile profile : profiles) {
            run(profile, dir);
        }
    }

    private static void run(CryptoProfile profile, Path dir) {
        CryptoServices crypto = CryptoServices.create(CryptoSettings.defaults(profile));
        // Хранилище в файле PKCS#12 — как на стенде.
        EnvelopeEncryption envelope = crypto.envelope(
                crypto.masterKeyStore(dir.resolve(profile + ".p12"), "Profiling-Store-1".toCharArray()));
        String stored = envelope.encrypt(COMMENT, CONTEXT).encode();

        long deadline = System.nanoTime() + SECONDS * 1_000_000_000L;
        long count = 0;
        while (System.nanoTime() < deadline) {
            // То же, что делает ProtectedField при открытии заявки: разобрать строку и расшифровать.
            envelope.decrypt(EncryptedField.decode(stored), CONTEXT);
            count++;
        }
        System.out.printf("%s: %d расшифрований за %d с, в среднем %.2f мс%n",
                profile, count, SECONDS, SECONDS * 1000.0 / count);
    }
}
