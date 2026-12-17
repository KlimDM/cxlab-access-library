package ru.cxlab.access.core.policy;

public enum DecisionReason {

    PERMITTED,

    ACCOUNT_INACTIVE,

    NO_PERMISSION,

    ATTRIBUTE_RULE_FAILED,

    EVALUATION_ERROR,

    NO_ANNOTATION,

    NO_RESOURCE_ID,

    INVALID_REQUEST
}
