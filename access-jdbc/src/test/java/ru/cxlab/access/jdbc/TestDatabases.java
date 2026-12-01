package ru.cxlab.access.jdbc;

import java.util.UUID;
import javax.sql.DataSource;
import org.h2.jdbcx.JdbcDataSource;
import org.postgresql.ds.PGSimpleDataSource;

final class TestDatabases {

    static final String POSTGRES_URL = "CXLAB_PG_URL";

    private TestDatabases() {
    }

    static DataSource h2() {
        JdbcDataSource dataSource = new JdbcDataSource();
        dataSource.setURL("jdbc:h2:mem:" + UUID.randomUUID()
                + ";MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1");
        return dataSource;
    }

    static DataSource postgres() {
        PGSimpleDataSource dataSource = new PGSimpleDataSource();
        dataSource.setUrl(System.getenv(POSTGRES_URL));
        dataSource.setUser(System.getenv().getOrDefault("CXLAB_PG_USER", "postgres"));
        dataSource.setPassword(System.getenv().getOrDefault("CXLAB_PG_PASSWORD", ""));
        return dataSource;
    }
}
