package ru.cxlab.access.core.policy.condition;

import java.util.Objects;
import ru.cxlab.access.core.validation.Validation;

final class AttributeNames {


    private AttributeNames() {
    }

    static String require(String name, String field) {
        Objects.requireNonNull(name, field);
        if (!Validation.isName(name)) {
            throw new IllegalArgumentException("invalid attribute name: " + field);
        }
        return name;
    }
}
