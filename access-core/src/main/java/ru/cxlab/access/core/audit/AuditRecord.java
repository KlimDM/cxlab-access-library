package ru.cxlab.access.core.audit;

import java.time.Instant;
import java.util.Objects;

public record AuditRecord(
        Instant time,
        AuditEventType type,
        String subject,
        String object,
        String operation,
        String result) {

    public AuditRecord {
        Objects.requireNonNull(time, "time");
        Objects.requireNonNull(type, "type");
        requireNonBlank(subject, "subject");
        requireNonBlank(object, "object");
        requireNonBlank(operation, "operation");
        requireNonBlank(result, "result");
    }

    private static void requireNonBlank(String value, String name) {
        Objects.requireNonNull(value, name);
        if (value.isBlank()) {
            throw new IllegalArgumentException(name + " must not be blank");
        }
    }
}
