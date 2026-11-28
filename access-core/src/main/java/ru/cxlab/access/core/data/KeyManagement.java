package ru.cxlab.access.core.data;

import java.time.Clock;
import java.util.Objects;
import java.util.Set;
import ru.cxlab.access.core.audit.AuditEventType;
import ru.cxlab.access.core.audit.AuditLog;
import ru.cxlab.access.core.audit.AuditRecord;
import ru.cxlab.access.crypto.keystore.MasterKeyStore;

public final class KeyManagement {

    private final MasterKeyStore keys;
    private final AuditLog auditLog;
    private final Clock clock;

    public KeyManagement(MasterKeyStore keys, AuditLog auditLog, Clock clock) {
        this.keys = Objects.requireNonNull(keys, "keys");
        this.auditLog = Objects.requireNonNull(auditLog, "auditLog");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    public int currentVersion() {
        return keys.currentVersion();
    }

    public Set<Integer> versions() {
        return keys.versions();
    }

    public int rotateMasterKey(String actor) {
        int version;
        try {
            version = keys.rotate();
        } catch (RuntimeException e) {
            record(actor, AuditEventType.MASTER_KEY_ROTATED, "master-key", "rotate", "FAILED");
            throw e;
        }
        record(actor, AuditEventType.MASTER_KEY_ROTATED, "master-key:v" + version, "rotate", "SUCCESS");
        return version;
    }

    public void retireMasterKey(String actor, int version) {
        String object = "master-key:v" + version;
        try {
            keys.retire(version);
        } catch (RuntimeException e) {
            record(actor, AuditEventType.MASTER_KEY_RETIRED, object, "retire", "FAILED");
            throw e;
        }
        record(actor, AuditEventType.MASTER_KEY_RETIRED, object, "retire", "SUCCESS");
    }

    private void record(String actor, AuditEventType type, String object, String operation, String result) {
        auditLog.append(new AuditRecord(clock.instant(), type, actor, object, operation, result));
    }
}
