package ru.cxlab.access.core.memory;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import ru.cxlab.access.core.audit.AuditLog;
import ru.cxlab.access.core.audit.AuditRecord;

public final class InMemoryAuditLog implements AuditLog {

    private final List<AuditRecord> records = new ArrayList<>();

    @Override
    public synchronized void append(AuditRecord record) {
        Objects.requireNonNull(record, "record");
        records.add(record);
    }

    @Override
    public synchronized List<AuditRecord> records() {
        return List.copyOf(records);
    }
}
