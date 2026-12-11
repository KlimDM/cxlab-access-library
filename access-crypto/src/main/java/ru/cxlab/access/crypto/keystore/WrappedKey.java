package ru.cxlab.access.crypto.keystore;

import java.util.Objects;
import ru.cxlab.access.crypto.cipher.SealedData;

/**
 * Ключ данных, зашифрованный («завернутый») мастер-ключом.
 *
 * @param version версия мастер-ключа, которым завернут ключ данных (нужна, чтобы развернуть после ротации)
 * @param sealed  зашифрованный ключ данных: nonce, шифротекст, тег
 */
public record WrappedKey(int version, SealedData sealed) {

    public WrappedKey {
        // Версии мастер-ключей нумеруются с 1.
        if (version < 1) {
            throw new IllegalArgumentException("invalid key version");
        }
        Objects.requireNonNull(sealed, "sealed");
    }
}
