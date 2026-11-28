package ru.cxlab.access.crypto.exception;

/**
 * Сбой криптографической операции (алгоритм недоступен, хранилище ключей не открывается и т. п.).
 * Непроверяемое: вызывающий код обычно не может его исправить, а PDP превращает любой сбой в отказ (ADR-002).
 */
public class CryptoException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    /**
     * @param message описание без секретных данных
     * @param cause   исходное исключение JCA
     */
    public CryptoException(String message, Throwable cause) {
        super(message, cause);
    }

    /**
     * @param message описание без секретных данных
     */
    public CryptoException(String message) {
        super(message);
    }
}
