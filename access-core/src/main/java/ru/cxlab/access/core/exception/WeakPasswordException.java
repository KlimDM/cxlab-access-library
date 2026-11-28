package ru.cxlab.access.core.exception;


public class WeakPasswordException extends AccessAdministrationException {

    private static final long serialVersionUID = 1L;

    public WeakPasswordException(String violation) {
        super("WEAK_PASSWORD", "Password does not meet the policy: " + violation);
    }
}
