package ru.cxlab.access.core.policy;

public enum DecisionReason {

    PERMITTED,

    ACCOUNT_INACTIVE,

    SOD_CONFLICT,

    NO_PERMISSION,

    ATTRIBUTE_RULE_FAILED,

    EVALUATION_ERROR
}
