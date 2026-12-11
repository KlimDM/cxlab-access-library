package ru.cxlab.access.crypto.cipher;


/**
 * Аутентифицированное шифрование (AEAD): шифрует данные и одновременно защищает их от подмены тегом.
 * Реализации: AES-256-GCM (международный профиль) и «Кузнечик» CTR + имитовставка (ГОСТ).
 */
public interface AuthenticatedCipher {

    /**
     * @return имя алгоритма, которое записывается в зашифрованное значение, например {@code AES-256-GCM}
     */
    String algorithm();

    /**
     * @return длина ключа в байтах
     */
    int keyLength();

    /**
     * @return новый случайный ключ нужной длины
     */
    byte[] newKey();

    /**
     * Шифрует данные. Каждый вызов использует новый случайный nonce.
     *
     * @param key            ключ длины {@link #keyLength()}
     * @param plaintext      открытые данные
     * @param associatedData дополнительные данные (AAD): не шифруются, но входят в тег, — например контекст
     *                       «тип ресурса / id / поле», чтобы шифротекст нельзя было перенести в другую запись
     * @return nonce, шифротекст и тег
     */
    SealedData encrypt(byte[] key, byte[] plaintext, byte[] associatedData);

    /**
     * Проверяет тег и расшифровывает данные.
     *
     * @param key            тот же ключ, что при шифровании
     * @param sealed         результат {@link #encrypt}
     * @param associatedData те же дополнительные данные, что при шифровании
     * @return открытые данные
     * @throws ru.cxlab.access.crypto.exception.IntegrityException если шифротекст, тег или AAD изменены
     */
    byte[] decrypt(byte[] key, SealedData sealed, byte[] associatedData);
}
