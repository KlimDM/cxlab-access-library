package ru.cxlab.access.crypto.keystore;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyStore;
import java.util.Arrays;
import java.util.Collections;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Function;
import java.util.regex.Pattern;
import javax.crypto.spec.SecretKeySpec;
import ru.cxlab.access.crypto.AuthenticatedCipher;
import ru.cxlab.access.crypto.MessageAuthenticator;
import ru.cxlab.access.crypto.Randomness;
import ru.cxlab.access.crypto.SealedData;
import ru.cxlab.access.crypto.config.CryptoProfile;
import ru.cxlab.access.crypto.exception.CryptoException;
import ru.cxlab.access.crypto.exception.UnknownKeyVersionException;
import ru.cxlab.access.crypto.exception.UnsupportedProfileException;

/**
 * Хранилище мастер-ключей (KEK) в файле PKCS#12, защищенном паролем (ФТ-13, ФТ-16). Устроено по модели HSM:
 * мастер-ключ наружу не выдается, хранилище само «заворачивает» и «разворачивает» ключи данных. Поддерживает
 * версии ключей: после ротации новые данные защищаются новым ключом, старые еще читаются старым.
 * Кроме мастер-ключей хранит ключи HMAC по назначению (например, {@code audit} — для MAC-цепочки журнала).
 * В эксплуатации на его место ставится Vault Transit, облачный KMS или HSM.
 */
public final class MasterKeyStore {

    private static final String TYPE = "PKCS12";
    // Имена записей в файле: master-v1, master-v2, … — мастер-ключи по версиям.
    private static final String MASTER_PREFIX = "master-v";
    // mac-audit и т. п. — ключи HMAC по назначению.
    private static final String MAC_PREFIX = "mac-";
    // Допустимое назначение ключа HMAC: строчные латинские буквы, цифры и дефис.
    private static final Pattern PURPOSE = Pattern.compile("[a-z][a-z0-9-]{0,31}");
    private static final int MAC_KEY_LENGTH = 32;

    // null — хранилище только в памяти (ничего не пишется на диск).
    private final Path file;
    private final char[] password;
    private final KeyStore store;
    // Шифр, которым заворачиваются ключи данных (AES-256-GCM).
    private final AuthenticatedCipher cipher;
    private final Randomness random;
    // Как из сырого ключа получить объект HMAC (передает CryptoServices, чтобы алгоритм соответствовал профилю).
    private final Function<byte[], MessageAuthenticator> authenticators;
    private final CryptoProfile profile;

    private MasterKeyStore(Path file, char[] password, AuthenticatedCipher cipher, Randomness random,
            Function<byte[], MessageAuthenticator> authenticators, CryptoProfile profile) {
        this.file = file;
        this.password = Objects.requireNonNull(password, "password").clone();
        this.cipher = Objects.requireNonNull(cipher, "cipher");
        this.random = Objects.requireNonNull(random, "random");
        this.authenticators = Objects.requireNonNull(authenticators, "authenticators");
        this.profile = Objects.requireNonNull(profile, "profile");
        try {
            // Формат PKCS#12 встроен в JDK — отдельной библиотеки не нужно.
            this.store = KeyStore.getInstance(TYPE);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("PKCS12 key store is not available", e);
        }
    }

    /**
     * Открывает хранилище; если файла нет (или {@code file == null}), создает новое с мастер-ключом версии 1.
     * Обычно вызывается через {@code CryptoServices.masterKeyStore(...)}.
     *
     * @param file           путь к файлу {@code .p12} или {@code null} для хранилища в памяти
     * @param password       пароль файла
     * @param cipher         шифр для заворачивания ключей данных
     * @param random         источник новых ключей
     * @param authenticators фабрика объектов HMAC по сырому ключу
     * @param profile        профиль: при ГОСТ заворачивание ключей не поддерживается
     * @return открытое хранилище
     */
    public static MasterKeyStore open(Path file, char[] password, AuthenticatedCipher cipher, Randomness random,
            Function<byte[], MessageAuthenticator> authenticators, CryptoProfile profile) {
        MasterKeyStore keys = new MasterKeyStore(file, password, cipher, random, authenticators, profile);
        keys.load();
        return keys;
    }

    /**
     * @return номер текущей (самой новой) версии мастер-ключа — ею заворачиваются новые ключи данных
     */
    public synchronized int currentVersion() {
        return versions().stream().mapToInt(Integer::intValue).max()
                .orElseThrow(() -> new CryptoException("no master key"));
    }

    /**
     * @return все версии мастер-ключа, которые есть в хранилище
     */
    public synchronized Set<Integer> versions() {
        Set<Integer> versions = new TreeSet<>();
        try {
            // Перебираем имена записей и берем номер из "master-vN".
            for (String alias : Collections.list(store.aliases())) {
                if (alias.startsWith(MASTER_PREFIX)) {
                    versions.add(Integer.parseInt(alias.substring(MASTER_PREFIX.length())));
                }
            }
        } catch (GeneralSecurityException e) {
            throw new CryptoException("master key store is not readable", e);
        }
        return Set.copyOf(versions);
    }

    /**
     * Заворачивает (шифрует) ключ данных текущим мастер-ключом.
     *
     * @param dataKey ключ данных
     * @param context контекст значения («тип / id / поле»): завернутый ключ подойдет только к этому значению
     * @return завернутый ключ с номером версии мастер-ключа
     */
    public synchronized WrappedKey wrap(byte[] dataKey, byte[] context) {
        requireSupported();
        Objects.requireNonNull(dataKey, "dataKey");
        int version = currentVersion();
        byte[] key = secret(MASTER_PREFIX + version);
        try {
            // Версия входит в AAD: завернутый ключ нельзя выдать за завернутый другой версией.
            return new WrappedKey(version, cipher.encrypt(key, dataKey, associatedData(version, context)));
        } finally {
            // Мастер-ключ был в памяти только на время операции.
            Arrays.fill(key, (byte) 0);
        }
    }

    /**
     * Разворачивает (расшифровывает) ключ данных мастер-ключом той версии, которой он был завернут.
     *
     * @param wrapped завернутый ключ
     * @param context тот же контекст, что при заворачивании
     * @return ключ данных
     * @throws UnknownKeyVersionException если такой версии мастер-ключа уже нет (выведена из обращения)
     */
    public synchronized byte[] unwrap(WrappedKey wrapped, byte[] context) {
        requireSupported();
        Objects.requireNonNull(wrapped, "wrapped");
        if (!versions().contains(wrapped.version())) {
            throw new UnknownKeyVersionException(wrapped.version());
        }
        byte[] key = secret(MASTER_PREFIX + wrapped.version());
        try {
            SealedData sealed = wrapped.sealed();
            return cipher.decrypt(key, sealed, associatedData(wrapped.version(), context));
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    /**
     * Ротация: создает мастер-ключ следующей версии и делает его текущим. Старые версии остаются для чтения.
     *
     * @return номер новой версии
     */
    public synchronized int rotate() {
        requireSupported();
        int version = currentVersion() + 1;
        put(MASTER_PREFIX + version, cipher.newKey(), "AES");
        save();
        return version;
    }

    /**
     * Выводит старую версию мастер-ключа из обращения (удаляет). Перед этим все ключи данных этой версии
     * нужно перезавернуть, иначе соответствующие значения станет невозможно расшифровать.
     *
     * @param version удаляемая версия (не текущая)
     */
    public synchronized void retire(int version) {
        if (!versions().contains(version)) {
            throw new UnknownKeyVersionException(version);
        }
        // Текущий ключ удалять нельзя — сначала ротация.
        if (version == currentVersion()) {
            throw new IllegalStateException("current master key cannot be retired; rotate first");
        }
        try {
            store.deleteEntry(MASTER_PREFIX + version);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("master key cannot be retired", e);
        }
        save();
    }

    /**
     * Возвращает объект HMAC с ключом для заданного назначения; при первом обращении ключ создается и сохраняется.
     *
     * @param purpose назначение, например {@code audit}
     * @return объект HMAC (сам ключ наружу не выдается)
     */
    public synchronized MessageAuthenticator authenticator(String purpose) {
        Objects.requireNonNull(purpose, "purpose");
        if (!PURPOSE.matcher(purpose).matches()) {
            throw new IllegalArgumentException("invalid key purpose");
        }
        String alias = MAC_PREFIX + purpose;
        if (!contains(alias)) {
            put(alias, random.bytes(MAC_KEY_LENGTH), "HmacSHA256");
            save();
        }
        byte[] key = secret(alias);
        try {
            // MessageAuthenticator делает себе копию ключа, поэтому наш массив можно затереть.
            return authenticators.apply(key);
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    // Читает файл; если его нет — создает пустое хранилище с первым мастер-ключом.
    private void load() {
        try {
            if (file != null && Files.exists(file)) {
                try (InputStream in = Files.newInputStream(file)) {
                    // Неверный пароль или испорченный файл — исключение здесь.
                    store.load(in, password);
                }
                return;
            }
            // load(null, …) создает пустое хранилище в памяти.
            store.load(null, password);
        } catch (IOException | GeneralSecurityException e) {
            throw new CryptoException("master key store cannot be opened", e);
        }
        put(MASTER_PREFIX + 1, random.bytes(cipher.keyLength()), "AES");
        save();
    }

    // Записывает хранилище на диск атомарно: сначала во временный файл, потом переименование.
    // При сбое посреди записи старый файл остается целым — ключи не теряются.
    private void save() {
        if (file == null) {
            return;
        }
        Path temporary = file.resolveSibling(file.getFileName() + ".tmp");
        try {
            try (OutputStream out = Files.newOutputStream(temporary)) {
                store.store(out, password);
            }
            Files.move(temporary, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException | GeneralSecurityException e) {
            throw new CryptoException("master key store cannot be saved", e);
        }
    }

    // Кладет секретный ключ в хранилище под именем alias и затирает переданный массив.
    private void put(String alias, byte[] key, String algorithm) {
        try {
            store.setEntry(alias, new KeyStore.SecretKeyEntry(new SecretKeySpec(key, algorithm)),
                    new KeyStore.PasswordProtection(password));
        } catch (GeneralSecurityException e) {
            throw new CryptoException("key cannot be stored", e);
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    // Достает байты ключа по имени записи; вызывающий метод обязан затереть их после использования.
    private byte[] secret(String alias) {
        try {
            Key key = store.getKey(alias, password);
            if (key == null) {
                throw new CryptoException("key is missing");
            }
            return key.getEncoded();
        } catch (GeneralSecurityException e) {
            throw new CryptoException("key cannot be read", e);
        }
    }

    private boolean contains(String alias) {
        try {
            return store.containsAlias(alias);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("master key store is not readable", e);
        }
    }

    // Заворачивание ключей реализовано только для международного профиля (этап 3).
    private void requireSupported() {
        if (profile == CryptoProfile.GOST) {
            throw new UnsupportedProfileException("master key wrapping", profile);
        }
    }

    // AAD для заворачивания: "cxlab-dek|<версия>|" + контекст значения.
    private static byte[] associatedData(int version, byte[] context) {
        byte[] prefix = ("cxlab-dek|" + version + "|").getBytes(StandardCharsets.US_ASCII);
        byte[] ctx = Objects.requireNonNull(context, "context");
        byte[] result = Arrays.copyOf(prefix, prefix.length + ctx.length);
        System.arraycopy(ctx, 0, result, prefix.length, ctx.length);
        return result;
    }
}
