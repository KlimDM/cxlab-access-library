package ru.cxlab.access.core.policy;

import java.util.Map;
import java.util.Objects;
import ru.cxlab.access.core.validation.Validation;

public record Resource(String type, String id, Map<String, String> attributes) {


    public Resource {
        Objects.requireNonNull(type, "type");
        if (!Validation.isName(type)) {
            throw new IllegalArgumentException("invalid resource type");
        }
        if (id != null && !Validation.isIdentifier(id)) {
            throw new IllegalArgumentException("invalid resource id");
        }
        attributes = Map.copyOf(Objects.requireNonNull(attributes, "attributes"));
    }

    public static Resource ofType(String type) {
        return new Resource(type, null, Map.of());
    }

    public static Resource of(String type, String id) {
        return new Resource(type, Objects.requireNonNull(id, "id"), Map.of());
    }

    @Override
    public Map<String, String> attributes() {
        return Map.copyOf(attributes);
    }
}
