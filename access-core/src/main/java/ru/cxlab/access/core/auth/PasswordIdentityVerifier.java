package ru.cxlab.access.core.auth;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;
import ru.cxlab.access.core.account.Account;
import ru.cxlab.access.core.account.AccountRepository;
import ru.cxlab.access.core.account.LoginFormat;
import ru.cxlab.access.core.audit.AuditEventType;
import ru.cxlab.access.core.audit.AuditLog;
import ru.cxlab.access.core.audit.AuditRecord;
import ru.cxlab.access.crypto.password.PasswordHasher;
import ru.cxlab.access.crypto.Randomness;
import ru.cxlab.access.core.exception.AuthenticationFailedException;
import ru.cxlab.access.core.validation.Validation;

public final class PasswordIdentityVerifier implements IdentityVerifier<PasswordCredentials> {


    private final AccountRepository accounts;
    private final PasswordHasher hasher;
    private final LoginAttemptLimiter limiter;
    private final AuditLog auditLog;
    private final Clock clock;
    private final String dummyHash;

    public PasswordIdentityVerifier(AccountRepository accounts, PasswordHasher hasher, LoginAttemptLimiter limiter,
            AuditLog auditLog, Clock clock, Randomness random) {
        this.accounts = Objects.requireNonNull(accounts, "accounts");
        this.hasher = Objects.requireNonNull(hasher, "hasher");
        this.limiter = Objects.requireNonNull(limiter, "limiter");
        this.auditLog = Objects.requireNonNull(auditLog, "auditLog");
        this.clock = Objects.requireNonNull(clock, "clock");
        char[] decoy = java.util.HexFormat.of().formatHex(random.bytes(16)).toCharArray();
        this.dummyHash = hasher.hash(decoy);
        Arrays.fill(decoy, '\0');
    }

    @Override
    public String verify(PasswordCredentials credentials) {
        Objects.requireNonNull(credentials, "credentials");
        char[] password = credentials.password();
        try {
            return check(credentials.login(), password, credentials.source());
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    private String check(String login, char[] password, String source) {
        String object = "source:" + (Validation.isSource(source) ? source : "<invalid>");
        String key = LoginFormat.normalize(login) + "|" + source;
        Instant now = clock.instant();
        Optional<Account> account = Validation.isSafeLogin(login)
                ? accounts.findByLogin(login)
                : Optional.empty();
        String subject = account.map(a -> "account:" + a.id())
                .orElse("login:" + (Validation.isSafeLogin(login) ? login : "<invalid>"));

        if (limiter.lockedUntil(key, now).isPresent()) {
            log(AuditEventType.LOGIN_FAILED, subject, object, "DENIED:LOCKED");
            throw new AuthenticationFailedException();
        }

        String storedHash = account.flatMap(Account::passwordHash).orElse(dummyHash);
        boolean passwordMatches = hasher.verify(password, storedHash);
        String reason = null;
        if (account.isEmpty()) {
            reason = "UNKNOWN_ACCOUNT";
        } else if (account.get().passwordHash().isEmpty()) {
            reason = "NO_PASSWORD";
        } else if (!passwordMatches) {
            reason = "BAD_PASSWORD";
        } else if (!account.get().isActive()) {
            reason = "ACCOUNT_INACTIVE";
        }
        if (reason != null) {
            Optional<Duration> lockout = limiter.recordFailure(key, now);
            log(AuditEventType.LOGIN_FAILED, subject, object, "DENIED:" + reason);
            lockout.ifPresent(d -> log(AuditEventType.LOGIN_LOCKED, subject, object, "LOCKED:" + d.toSeconds() + "s"));
            throw new AuthenticationFailedException();
        }

        limiter.reset(key);
        log(AuditEventType.LOGIN_SUCCEEDED, subject, object, "SUCCESS");
        return account.get().id();
    }

    private void log(AuditEventType type, String subject, String object, String result) {
        auditLog.append(new AuditRecord(clock.instant(), type, subject, object, "login", result));
    }
}
