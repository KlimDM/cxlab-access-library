CREATE TABLE IF NOT EXISTS cx_account (
    id            VARCHAR(64)  PRIMARY KEY,
    login         VARCHAR(64)  NOT NULL,
    login_key     VARCHAR(64)  NOT NULL UNIQUE,
    state         VARCHAR(32)  NOT NULL,
    password_hash VARCHAR(512)
);

CREATE TABLE IF NOT EXISTS cx_account_attribute (
    account_id VARCHAR(64)   NOT NULL REFERENCES cx_account (id) ON DELETE CASCADE,
    attr_name  VARCHAR(64)   NOT NULL,
    attr_value VARCHAR(1024) NOT NULL,
    PRIMARY KEY (account_id, attr_name)
);

CREATE TABLE IF NOT EXISTS cx_role (
    name VARCHAR(64) PRIMARY KEY
);

CREATE TABLE IF NOT EXISTS cx_role_permission (
    role_name     VARCHAR(64) NOT NULL REFERENCES cx_role (name) ON DELETE CASCADE,
    resource_type VARCHAR(64) NOT NULL,
    operation     VARCHAR(64) NOT NULL,
    PRIMARY KEY (role_name, resource_type, operation)
);

CREATE TABLE IF NOT EXISTS cx_role_inheritance (
    senior VARCHAR(64) NOT NULL REFERENCES cx_role (name) ON DELETE CASCADE,
    junior VARCHAR(64) NOT NULL REFERENCES cx_role (name) ON DELETE CASCADE,
    PRIMARY KEY (senior, junior)
);

CREATE TABLE IF NOT EXISTS cx_role_assignment (
    account_id VARCHAR(64) NOT NULL REFERENCES cx_account (id) ON DELETE CASCADE,
    role_name  VARCHAR(64) NOT NULL REFERENCES cx_role (name) ON DELETE CASCADE,
    PRIMARY KEY (account_id, role_name)
);

CREATE TABLE IF NOT EXISTS cx_sod_constraint (
    name VARCHAR(64) PRIMARY KEY
);

ALTER TABLE cx_sod_constraint DROP COLUMN IF EXISTS kind;

ALTER TABLE cx_sod_constraint DROP COLUMN IF EXISTS threshold;

CREATE TABLE IF NOT EXISTS cx_sod_role (
    constraint_name VARCHAR(64) NOT NULL REFERENCES cx_sod_constraint (name) ON DELETE CASCADE,
    role_name       VARCHAR(64) NOT NULL,
    PRIMARY KEY (constraint_name, role_name)
);

CREATE TABLE IF NOT EXISTS cx_token (
    token_id   VARCHAR(64) PRIMARY KEY,
    account_id VARCHAR(64) NOT NULL,
    session_id VARCHAR(64) NOT NULL,
    expires_at BIGINT      NOT NULL,
    revoked    BOOLEAN     NOT NULL
);

CREATE INDEX IF NOT EXISTS cx_token_account ON cx_token (account_id);

CREATE INDEX IF NOT EXISTS cx_token_session ON cx_token (session_id);

CREATE TABLE IF NOT EXISTS cx_audit_entry (
    seq_no       BIGINT       PRIMARY KEY,
    epoch_second BIGINT       NOT NULL,
    nano         INTEGER      NOT NULL,
    event_type   VARCHAR(64)  NOT NULL,
    subject      VARCHAR(256) NOT NULL,
    object       VARCHAR(512) NOT NULL,
    operation    VARCHAR(64)  NOT NULL,
    result       VARCHAR(256) NOT NULL,
    mac          VARCHAR(128) NOT NULL
);
