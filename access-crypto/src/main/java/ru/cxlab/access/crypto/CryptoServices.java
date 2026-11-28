package ru.cxlab.access.crypto;

import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.spec.ECGenParameterSpec;
import java.util.List;
import java.util.Objects;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import ru.cxlab.access.crypto.config.CryptoProfile;
import ru.cxlab.access.crypto.config.CryptoSettings;
import ru.cxlab.access.crypto.envelope.EnvelopeEncryption;
import ru.cxlab.access.crypto.exception.CryptoException;
import ru.cxlab.access.crypto.exception.UnsupportedProfileException;
import ru.cxlab.access.crypto.jca.AesGcmCipher;
import ru.cxlab.access.crypto.jca.Argon2PasswordHasher;
import ru.cxlab.access.crypto.jca.DelegatingPasswordHasher;
import ru.cxlab.access.crypto.jca.KuznyechikCtrMacCipher;
import ru.cxlab.access.crypto.jca.Pbkdf2StreebogPasswordHasher;
import ru.cxlab.access.crypto.keystore.MasterKeyStore;

/**
 * Точка входа модуля: по выбранному профилю (международный или ГОСТ) создает все криптографические инструменты
 * библиотеки — хеширование паролей, шифр, подпись токенов, HMAC, хранилище мастер-ключей, конвертное шифрование.
 * Остальные модули получают инструменты только отсюда и не знают, какие алгоритмы стоят внутри (ADR-003).
 */
public final class CryptoServices {

    /** Длина ключа HMAC в байтах (256 бит). */
    public static final int MAC_KEY_LENGTH = 32;

    private final CryptoSettings settings;
    // Bouncy Castle создается как обычный объект и передается в getInstance(..., provider) явно:
    // без Security.addProvider, чтобы не менять глобальное состояние JVM приложения.
    private final Provider bouncyCastle = new BouncyCastleProvider();
    private final SecureRandom secureRandom = new SecureRandom();
    private final Randomness random = new Randomness(secureRandom);
    private final PasswordHasher passwordHasher;
    private final AuthenticatedCipher cipher;

    private CryptoServices(CryptoSettings settings) {
        this.settings = Objects.requireNonNull(settings, "settings");
        PasswordHasher argon2 = new Argon2PasswordHasher(random, settings.argon2MemoryKib(),
                settings.argon2Iterations(), settings.argon2Parallelism());
        PasswordHasher streebog = new Pbkdf2StreebogPasswordHasher(random, settings.pbkdf2Iterations());
        boolean gost = settings.profile() == CryptoProfile.GOST;
        // Новые хеши — алгоритмом своего профиля, проверка — обоими: после смены профиля
        // старые пароли пользователей продолжают подходить (ФТ-15).
        this.passwordHasher = new DelegatingPasswordHasher(gost ? streebog : argon2, List.of(argon2, streebog));
        this.cipher = gost ? new KuznyechikCtrMacCipher(random, bouncyCastle) : new AesGcmCipher(random);
    }

    /**
     * Создает набор инструментов по настройкам.
     *
     * @param settings профиль и параметры хеширования паролей
     * @return набор криптографических инструментов
     */
    public static CryptoServices create(CryptoSettings settings) {
        return new CryptoServices(settings);
    }

    /**
     * @return набор с безопасными настройками по умолчанию: международный профиль, Argon2id 64 МиБ / 3 прохода
     */
    public static CryptoServices createDefault() {
        return create(CryptoSettings.defaults());
    }

    /**
     * @return выбранный профиль
     */
    public CryptoProfile profile() {
        return settings.profile();
    }

    /**
     * @return источник случайных данных
     */
    public Randomness random() {
        return random;
    }

    /**
     * @return хеширование паролей: Argon2id или PBKDF2-Стрибог по профилю
     */
    public PasswordHasher passwordHasher() {
        return passwordHasher;
    }

    /**
     * @return шифр: AES-256-GCM или «Кузнечик» CTR + имитовставка по профилю
     */
    public AuthenticatedCipher cipher() {
        return cipher;
    }

    /**
     * @return имя алгоритма подписи для JCA: ГОСТ 34.10-2018 со Стрибогом-256 или ECDSA с SHA-256
     */
    public String signatureAlgorithm() {
        return gost() ? "GOST3411-2012-256WITHECGOST3410-2012-256" : "SHA256withECDSA";
    }

    /**
     * @return имя алгоритма HMAC для JCA: HMAC-Стрибог-256 или HMAC-SHA-256
     */
    public String macAlgorithm() {
        return gost() ? "HMACGOST3411-2012-256" : "HmacSHA256";
    }

    /**
     * Создает новую пару ключей для подписи токенов.
     *
     * @return ключ подписи со случайным идентификатором
     */
    public SigningKey generateSigningKey() {
        try {
            // Эллиптические кривые: ГОСТ — через Bouncy Castle, ECDSA — стандартный провайдер JDK.
            KeyPairGenerator generator = gost()
                    ? KeyPairGenerator.getInstance("ECGOST3410-2012", bouncyCastle)
                    : KeyPairGenerator.getInstance("EC");
            // Параметры кривой: набор ТК 26 «paramSetA» (256 бит) или NIST P-256 (secp256r1).
            generator.initialize(new ECGenParameterSpec(gost() ? "Tc26-Gost-3410-12-256-paramSetA" : "secp256r1"),
                    secureRandom);
            KeyPair keyPair = generator.generateKeyPair();
            return new SigningKey(random.identifier(), keyPair);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("signing key generation failed", e);
        }
    }

    /**
     * @param key ключ подписи
     * @return объект, который подписывает и проверяет токены этим ключом
     */
    public TokenSigner signer(SigningKey key) {
        Objects.requireNonNull(key, "key");
        // Провайдер null означает «стандартный провайдер JDK».
        return new TokenSigner(signatureAlgorithm(), gost() ? bouncyCastle : null, key.keyId(), key.keyPair());
    }

    /**
     * @return новый случайный ключ HMAC длиной {@link #MAC_KEY_LENGTH}
     */
    public byte[] newMacKey() {
        return random.bytes(MAC_KEY_LENGTH);
    }

    /**
     * @param key ключ HMAC не короче {@link #MAC_KEY_LENGTH} байт
     * @return объект, который вычисляет и проверяет HMAC этим ключом
     */
    public MessageAuthenticator authenticator(byte[] key) {
        Objects.requireNonNull(key, "key");
        // Короткий ключ ослабляет HMAC — запрещаем сразу.
        if (key.length < MAC_KEY_LENGTH) {
            throw new IllegalArgumentException("MAC key too short");
        }
        return new MessageAuthenticator(macAlgorithm(), gost() ? bouncyCastle : null, key);
    }

    /**
     * Открывает хранилище мастер-ключей в файле PKCS#12; если файла нет — создает его с первым ключом.
     *
     * @param file     путь к файлу {@code .p12}
     * @param password пароль файла
     * @return хранилище мастер-ключей
     */
    public MasterKeyStore masterKeyStore(Path file, char[] password) {
        return openMasterKeyStore(Objects.requireNonNull(file, "file"), password);
    }

    /**
     * Хранилище мастер-ключей только в памяти: ключи пропадают при остановке. Для тестов и демонстрации —
     * после перезапуска ранее зашифрованные данные уже не расшифровать.
     *
     * @return временное хранилище мастер-ключей
     */
    public MasterKeyStore ephemeralMasterKeyStore() {
        // file = null — не сохранять на диск; пароль случайный, потому что его никто не должен знать.
        return openMasterKeyStore(null, random.identifier().toCharArray());
    }

    /**
     * Конвертное шифрование полей: каждое значение — своим ключом данных, ключ данных — мастер-ключом.
     *
     * @param keys хранилище мастер-ключей
     * @return конвертное шифрование
     * @throws UnsupportedProfileException для ГОСТ-профиля (на этапе 3 реализован только международный)
     */
    public EnvelopeEncryption envelope(MasterKeyStore keys) {
        if (gost()) {
            throw new UnsupportedProfileException("envelope encryption", profile());
        }
        return new EnvelopeEncryption(cipher, keys);
    }

    // Для тестов в том же пакете.
    Provider bouncyCastle() {
        return bouncyCastle;
    }

    private MasterKeyStore openMasterKeyStore(Path file, char[] password) {
        // Ключи данных заворачиваются AES-GCM; this::authenticator — как из сырого ключа сделать HMAC-объект.
        return MasterKeyStore.open(file, password, new AesGcmCipher(random), random, this::authenticator,
                profile());
    }

    private boolean gost() {
        return settings.profile() == CryptoProfile.GOST;
    }
}
