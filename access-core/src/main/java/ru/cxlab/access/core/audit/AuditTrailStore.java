package ru.cxlab.access.core.audit;

import java.util.List;
import java.util.Optional;

public interface AuditTrailStore {

    void append(AuditEntry entry);

    List<AuditEntry> entries();

    Optional<AuditEntry> last();
}
