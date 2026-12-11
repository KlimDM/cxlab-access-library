package ru.cxlab.access.core.auth;

import java.time.Clock;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;
import ru.cxlab.access.core.account.Account;
import ru.cxlab.access.core.account.AccountRepository;
import ru.cxlab.access.core.exception.UnknownAccountException;
import ru.cxlab.access.core.audit.AuditEventType;
import ru.cxlab.access.core.audit.AuditLog;
import ru.cxlab.access.core.audit.AuditRecord;
import ru.cxlab.access.core.exception.WeakPasswordException;
import ru.cxlab.access.crypto.password.PasswordHasher;

public final class PasswordService {

    private final AccountRepository accounts;
    private final PasswordHasher hasher;
    private final PasswordPolicy policy;
    private final AuditLog auditLog;
    private final Clock clock;

    public PasswordService(AccountRepository accounts, PasswordHasher hasher, PasswordPolicy policy,
            AuditLog auditLog, Clock clock) {
        this.accounts = Objects.requireNonNull(accounts, "accounts");
        this.hasher = Objects.requireNonNull(hasher, "hasher");
        this.policy = Objects.requireNonNull(policy, "policy");
        this.auditLog = Objects.requireNonNull(auditLog, "auditLog");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    public synchronized void setPassword(String actor, String accountId, char[] password) {
        Objects.requireNonNull(actor, "actor");
        Objects.requireNonNull(accountId, "accountId");
        Objects.requireNonNull(password, "password");
        String object = "account:" + accountId;
        try {
            Optional<Account> account = accounts.findById(accountId);
            if (account.isEmpty()) {
                log(actor, object, "DENIED:UNKNOWN_ACCOUNT");
                throw new UnknownAccountException(accountId);
            }
            Optional<String> violation = policy.violation(account.get().login(), password);
            if (violation.isPresent()) {
                log(actor, object, "DENIED:WEAK_PASSWORD");
                throw new WeakPasswordException(violation.get());
            }
            account.get().changePasswordHash(hasher.hash(password));
            accounts.save(account.get());
            log(actor, object, "SUCCESS");
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    private void log(String actor, String object, String result) {
        auditLog.append(new AuditRecord(clock.instant(), AuditEventType.PASSWORD_CHANGED, actor, object,
                "set-password", result));
    }
}
