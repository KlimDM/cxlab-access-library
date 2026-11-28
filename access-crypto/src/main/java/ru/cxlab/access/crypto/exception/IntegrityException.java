package ru.cxlab.access.crypto.exception;

/**
 * Нарушена целостность: шифротекст, тег, контекст (AAD) или строка зашифрованного поля изменены.
 */
public class IntegrityException extends CryptoException {

    private static final long serialVersionUID = 1L;

    /**
     * @param message описание без секретных данных
     */
    public IntegrityException(String message) {
        super(message);
    }
}
