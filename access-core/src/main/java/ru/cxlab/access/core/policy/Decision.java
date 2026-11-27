package ru.cxlab.access.core.policy;

import java.util.Objects;

public record Decision(DecisionReason reason) {

    public Decision {
        Objects.requireNonNull(reason, "reason");
    }

    public static Decision permit() {
        return new Decision(DecisionReason.PERMITTED);
    }

    public static Decision deny(DecisionReason reason) {
        Objects.requireNonNull(reason, "reason");
        if (reason == DecisionReason.PERMITTED) {
            throw new IllegalArgumentException("deny reason must not be PERMITTED");
        }
        return new Decision(reason);
    }

    public boolean permitted() {
        return reason == DecisionReason.PERMITTED;
    }
}
