package ru.cxlab.access.crypto.exception;

/**
 * Нужной версии мастер-ключа нет в хранилище (например, она выведена из обращения), поэтому ключ данных
 * развернуть нельзя.
 */
public class UnknownKeyVersionException extends CryptoException {

    private static final long serialVersionUID = 1L;

    private final int version;

    /**
     * @param version отсутствующая версия
     */
    public UnknownKeyVersionException(int version) {
        super("master key version is not available");
        this.version = version;
    }

    /**
     * @return отсутствующая версия мастер-ключа
     */
    public int version() {
        return version;
    }
}
