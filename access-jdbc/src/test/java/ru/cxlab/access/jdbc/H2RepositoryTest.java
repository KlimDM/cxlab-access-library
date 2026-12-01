package ru.cxlab.access.jdbc;

import javax.sql.DataSource;

class H2RepositoryTest extends RepositoryContractTest {

    @Override
    protected DataSource createDataSource() {
        return TestDatabases.h2();
    }
}
