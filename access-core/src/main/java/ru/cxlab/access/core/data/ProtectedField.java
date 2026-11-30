package ru.cxlab.access.core.data;

import java.util.Objects;
import ru.cxlab.access.core.validation.Validation;
import ru.cxlab.access.crypto.exception.CryptoException;

public final class ProtectedField {

    private final ProtectedFields fields;
    private final String resourceType;
    private final String field;

    public ProtectedField(ProtectedFields fields, String resourceType, String field) {
        this.fields = Objects.requireNonNull(fields, "fields");
        this.resourceType = requireIdentifier(resourceType, "resourceType");
        this.field = requireIdentifier(field, "field");
    }

    public String resourceType() {
        return resourceType;
    }

    public String field() {
        return field;
    }

    public String seal(String resourceId, String value) {
        if (value == null || value.isBlank()) {
            return "";
        }
        return fields.encrypt(resourceType, resourceId, field, value);
    }

    public FieldValue open(String readerAccountId, String resourceId, String stored) {
        Validation.requireNonBlank(readerAccountId, "readerAccountId");
        if (stored == null || stored.isEmpty()) {
            return FieldValue.empty();
        }
        try {
            return FieldValue.of(fields.decrypt("account:" + readerAccountId, resourceType, resourceId, field, stored));
        } catch (CryptoException e) {
            return FieldValue.unreadable();
        }
    }

    private static String requireIdentifier(String value, String name) {
        Objects.requireNonNull(value, name);
        if (!Validation.isIdentifier(value)) {
            throw new IllegalArgumentException("invalid " + name);
        }
        return value;
    }
}
