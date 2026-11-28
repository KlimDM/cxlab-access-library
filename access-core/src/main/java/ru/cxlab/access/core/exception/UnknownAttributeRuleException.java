package ru.cxlab.access.core.exception;

public class UnknownAttributeRuleException extends AccessAdministrationException {

    private static final long serialVersionUID = 1L;

    public UnknownAttributeRuleException(String ruleName) {
        super("UNKNOWN_RULE", "Unknown attribute rule: " + ruleName);
    }
}
