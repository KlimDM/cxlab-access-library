package ru.cxlab.access.core.audit;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import ru.cxlab.access.crypto.mac.MessageAuthenticator;

public final class ChainedAuditLog implements AuditLog {

    private static final byte[] GENESIS = new byte[32];

    private final AuditTrailStore store;
    private final MessageAuthenticator authenticator;
    private long sequence;
    private byte[] previousMac;

    public ChainedAuditLog(AuditTrailStore store, MessageAuthenticator authenticator) {
        this.store = Objects.requireNonNull(store, "store");
        this.authenticator = Objects.requireNonNull(authenticator, "authenticator");
        Optional<AuditEntry> last = store.last();
        this.sequence = last.map(AuditEntry::sequence).orElse(0L);
        this.previousMac = last.map(AuditEntry::mac).orElse(GENESIS.clone());
    }

    @Override
    public synchronized void append(AuditRecord record) {
        Objects.requireNonNull(record, "record");
        long next = sequence + 1;
        byte[] mac = authenticator.mac(serialize(next, record, previousMac));
        store.append(new AuditEntry(next, record, mac));
        sequence = next;
        previousMac = mac;
    }

    @Override
    public List<AuditRecord> records() {
        return store.entries().stream().map(AuditEntry::record).toList();
    }

    public synchronized IntegrityReport verify() {
        List<AuditEntry> entries = store.entries();
        byte[] previous = GENESIS;
        long expected = 1;
        for (AuditEntry entry : entries) {
            int checked = (int) (expected - 1);
            if (entry.sequence() != expected) {
                return IntegrityReport.broken(checked, expected, IntegrityProblem.SEQUENCE_BROKEN);
            }
            if (!authenticator.verify(serialize(entry.sequence(), entry.record(), previous), entry.mac())) {
                return IntegrityReport.broken(checked, entry.sequence(), IntegrityProblem.MAC_MISMATCH);
            }
            previous = entry.mac();
            expected++;
        }
        return IntegrityReport.intact(entries.size());
    }

    private static byte[] serialize(long sequence, AuditRecord record, byte[] previousMac) {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(bytes)) {
            out.writeLong(sequence);
            out.writeLong(record.time().getEpochSecond());
            out.writeInt(record.time().getNano());
            field(out, record.type().name());
            field(out, record.subject());
            field(out, record.object());
            field(out, record.operation());
            field(out, record.result());
            out.write(previousMac);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        return bytes.toByteArray();
    }

    private static void field(DataOutputStream out, String value) throws IOException {
        byte[] data = value.getBytes(StandardCharsets.UTF_8);
        out.writeInt(data.length);
        out.write(data);
    }
}
