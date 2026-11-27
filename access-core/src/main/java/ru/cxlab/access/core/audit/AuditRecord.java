package ru.cxlab.access.core.audit;

import java.time.Instant;
import java.util.Objects;
import ru.cxlab.access.core.validation.Validation;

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
        Validation.requireNonBlank(subject, "subject");
        Validation.requireNonBlank(object, "object");
        Validation.requireNonBlank(operation, "operation");
        Validation.requireNonBlank(result, "result");
    }
}
