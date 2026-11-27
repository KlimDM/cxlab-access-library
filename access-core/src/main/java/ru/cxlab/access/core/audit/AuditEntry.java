package ru.cxlab.access.core.audit;

import java.util.Arrays;
import java.util.Objects;

public record AuditEntry(long sequence, AuditRecord record, byte[] mac) {

    public AuditEntry {
        if (sequence < 1) {
            throw new IllegalArgumentException("sequence must be positive");
        }
        Objects.requireNonNull(record, "record");
        mac = Objects.requireNonNull(mac, "mac").clone();
    }

    @Override
    public byte[] mac() {
        return mac.clone();
    }

    public AuditEntry withRecord(AuditRecord replacement) {
        return new AuditEntry(sequence, replacement, mac);
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof AuditEntry e && sequence == e.sequence && record.equals(e.record)
                && Arrays.equals(mac, e.mac);
    }

    @Override
    public int hashCode() {
        return 31 * (31 * Long.hashCode(sequence) + record.hashCode()) + Arrays.hashCode(mac);
    }

    @Override
    public String toString() {
        return "AuditEntry[" + sequence + ", " + record.type() + "]";
    }
}
