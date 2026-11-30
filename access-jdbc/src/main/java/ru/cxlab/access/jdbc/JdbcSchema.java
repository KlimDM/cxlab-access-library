package ru.cxlab.access.jdbc;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.sql.Statement;
import java.util.Arrays;
import java.util.List;
import javax.sql.DataSource;
import ru.cxlab.access.jdbc.exception.StorageException;

public final class JdbcSchema {

    private static final String RESOURCE = "/ru/cxlab/access/jdbc/schema.sql";

    private JdbcSchema() {
    }

    public static void create(DataSource dataSource) {
        List<String> statements = statements();
        new Jdbc(dataSource).execute(connection -> {
            try (Statement statement = connection.createStatement()) {
                for (String sql : statements) {
                    statement.execute(sql);
                }
            }
            return null;
        });
    }

    static List<String> statements() {
        try (InputStream in = JdbcSchema.class.getResourceAsStream(RESOURCE)) {
            if (in == null) {
                throw new StorageException("schema resource is missing");
            }
            String script = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            return Arrays.stream(script.split(";")).map(String::strip).filter(s -> !s.isEmpty()).toList();
        } catch (IOException e) {
            throw new StorageException("schema resource cannot be read", e);
        }
    }
}
