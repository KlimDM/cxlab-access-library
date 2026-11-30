package ru.cxlab.access.jdbc;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import javax.sql.DataSource;
import ru.cxlab.access.core.audit.AuditEntry;
import ru.cxlab.access.core.audit.AuditEventType;
import ru.cxlab.access.core.audit.AuditRecord;
import ru.cxlab.access.core.audit.AuditTrailStore;

public final class JdbcAuditTrailStore implements AuditTrailStore {

    private static final HexFormat HEX = HexFormat.of();
    private static final String COLUMNS = "seq_no, epoch_second, nano, event_type, subject, object, operation, "
            + "result, mac";
    private static final String INSERT = "INSERT INTO cx_audit_entry (" + COLUMNS + ") "
            + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)";
    private static final String SELECT_ALL = "SELECT " + COLUMNS + " FROM cx_audit_entry ORDER BY seq_no";
    private static final String SELECT_LAST = "SELECT " + COLUMNS + " FROM cx_audit_entry "
            + "ORDER BY seq_no DESC LIMIT 1";

    private final Jdbc jdbc;

    public JdbcAuditTrailStore(DataSource dataSource) {
        this.jdbc = new Jdbc(dataSource);
    }

    @Override
    public void append(AuditEntry entry) {
        Objects.requireNonNull(entry, "entry");
        AuditRecord record = entry.record();
        jdbc.execute(connection -> Jdbc.update(connection, INSERT, entry.sequence(),
                record.time().getEpochSecond(), record.time().getNano(), record.type().name(), record.subject(),
                record.object(), record.operation(), record.result(), HEX.formatHex(entry.mac())));
    }

    @Override
    public List<AuditEntry> entries() {
        return List.copyOf(jdbc.transaction(connection ->
                Jdbc.query(connection, SELECT_ALL, JdbcAuditTrailStore::entry)));
    }

    @Override
    public Optional<AuditEntry> last() {
        return jdbc.transaction(connection -> Jdbc.single(connection, SELECT_LAST, JdbcAuditTrailStore::entry));
    }

    private static AuditEntry entry(ResultSet rs) throws SQLException {
        AuditRecord record = new AuditRecord(Instant.ofEpochSecond(rs.getLong(2), rs.getInt(3)),
                AuditEventType.valueOf(rs.getString(4)), rs.getString(5), rs.getString(6), rs.getString(7),
                rs.getString(8));
        return new AuditEntry(rs.getLong(1), record, HEX.parseHex(rs.getString(9)));
    }
}
