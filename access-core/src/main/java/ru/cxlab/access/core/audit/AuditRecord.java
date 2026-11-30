package ru.cxlab.access.core.audit;

import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import ru.cxlab.access.core.validation.Validation;

public record AuditRecord(
        Instant time,
        AuditEventType type,
        String subject,
        String object,
        String operation,
        String result) {

    private static final List<String> FAILURE_PREFIXES = List.of("DENIED", "FAILED", "LOCKED", "BROKEN");
    private static final String ACCOUNT_PREFIX = "account:";

    public AuditRecord {
        Objects.requireNonNull(time, "time");
        Objects.requireNonNull(type, "type");
        Validation.requireNonBlank(subject, "subject");
        Validation.requireNonBlank(object, "object");
        Validation.requireNonBlank(operation, "operation");
        Validation.requireNonBlank(result, "result");
    }

    public boolean isFailure() {
        return FAILURE_PREFIXES.stream().anyMatch(result::startsWith);
    }

    public Optional<String> accountId() {
        return subject.startsWith(ACCOUNT_PREFIX)
                ? Optional.of(subject.substring(ACCOUNT_PREFIX.length()))
                : Optional.empty();
    }
}
