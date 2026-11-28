package ru.cxlab.access.core.exception;

public class DuplicateAttributeRuleException extends AccessAdministrationException {

    private static final long serialVersionUID = 1L;

    public DuplicateAttributeRuleException(String ruleName) {
        super("DUPLICATE_RULE", "Attribute rule already exists: " + ruleName);
    }
}
