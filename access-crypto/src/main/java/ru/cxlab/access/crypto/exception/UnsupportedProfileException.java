package ru.cxlab.access.crypto.exception;

import ru.cxlab.access.crypto.config.CryptoProfile;

/**
 * Возможность не реализована для выбранного профиля (сейчас — конвертное шифрование при ГОСТ-профиле).
 */
public class UnsupportedProfileException extends CryptoException {

    private static final long serialVersionUID = 1L;

    /**
     * @param feature название возможности
     * @param profile профиль, для которого она недоступна
     */
    public UnsupportedProfileException(String feature, CryptoProfile profile) {
        super(feature + " is not supported for profile " + profile);
    }
}
