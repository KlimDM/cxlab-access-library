package ru.cxlab.access.core.exception;

public class UnknownAccountException extends AccessAdministrationException {

    private static final long serialVersionUID = 1L;

    public UnknownAccountException(String accountId) {
        super("UNKNOWN_ACCOUNT", "Unknown account: " + accountId);
    }
}
