package ru.cxlab.access.core.audit;

import java.util.List;

public interface AuditLog {

    void append(AuditRecord record);

    List<AuditRecord> records();
}
