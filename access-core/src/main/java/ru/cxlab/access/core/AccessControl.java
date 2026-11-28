package ru.cxlab.access.core;

import java.time.Clock;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import ru.cxlab.access.core.account.AccountRepository;
import ru.cxlab.access.core.admin.AccessAdministration;
import ru.cxlab.access.core.admin.DefaultAccessAdministration;
import ru.cxlab.access.core.audit.AuditEventType;
import ru.cxlab.access.core.audit.AuditLog;
import ru.cxlab.access.core.audit.AuditRecord;
import ru.cxlab.access.core.audit.AuditTrailStore;
import ru.cxlab.access.core.audit.ChainedAuditLog;
import ru.cxlab.access.core.audit.CheckpointStore;
import ru.cxlab.access.core.audit.IntegrityReport;
import ru.cxlab.access.core.data.KeyManagement;
import ru.cxlab.access.core.data.ProtectedFields;
import ru.cxlab.access.core.auth.DefaultPasswordPolicy;
import ru.cxlab.access.core.auth.LoginAttemptLimiter;
import ru.cxlab.access.core.auth.LoginAttemptSettings;
import ru.cxlab.access.core.auth.PasswordCredentials;
import ru.cxlab.access.core.auth.PasswordIdentityVerifier;
import ru.cxlab.access.core.auth.PasswordPolicy;
import ru.cxlab.access.core.auth.PasswordService;
import ru.cxlab.access.core.memory.InMemoryAccountRepository;
import ru.cxlab.access.core.memory.InMemoryAttributeRuleRepository;
import ru.cxlab.access.core.memory.InMemoryAuditTrailStore;
import ru.cxlab.access.core.memory.InMemoryCheckpointStore;
import ru.cxlab.access.core.memory.InMemoryRoleAssignmentRepository;
import ru.cxlab.access.core.memory.InMemoryRoleRepository;
import ru.cxlab.access.core.memory.InMemorySodConstraintRepository;
import ru.cxlab.access.core.policy.AccessRequest;
import ru.cxlab.access.core.policy.AccessRequests;
import ru.cxlab.access.core.policy.AttributeProvider;
import ru.cxlab.access.core.policy.AttributeRuleRepository;
import ru.cxlab.access.core.policy.DefaultPolicyDecisionPoint;
import ru.cxlab.access.core.policy.PolicyDecisionPoint;
import ru.cxlab.access.core.rbac.DefaultRoleActivationGuard;
import ru.cxlab.access.core.rbac.Permission;
import ru.cxlab.access.core.rbac.RoleAssignmentRepository;
import ru.cxlab.access.core.rbac.RoleRepository;
import ru.cxlab.access.core.rbac.SodConstraintRepository;
import ru.cxlab.access.crypto.CryptoServices;
import ru.cxlab.access.crypto.exception.UnsupportedProfileException;
import ru.cxlab.access.crypto.config.CryptoProfile;
import ru.cxlab.access.crypto.keystore.MasterKeyStore;
import ru.cxlab.access.token.AccessToken;
import ru.cxlab.access.token.InMemoryTokenStore;
import ru.cxlab.access.token.exception.InvalidTokenException;
import ru.cxlab.access.token.TokenFailure;
import ru.cxlab.access.token.TokenService;
import ru.cxlab.access.token.TokenSettings;
import ru.cxlab.access.token.TokenStore;
import ru.cxlab.access.token.exception.RoleActivationDeniedException;
import ru.cxlab.access.token.session.RoleActivationGuard;
import ru.cxlab.access.token.session.Session;
import ru.cxlab.access.token.session.SessionManager;

public final class AccessControl {

    private record Authenticated(AccessToken token, Session session) {
    }

    private record Parts(AccountRepository accounts, RoleRepository roles, RoleAssignmentRepository assignments,
            SodConstraintRepository sodConstraints, AttributeRuleRepository attributeRules, AuditLog auditLog,
            Clock clock, CryptoServices crypto, TokenSettings tokenSettings, TokenStore tokenStore,
            LoginAttemptSettings loginAttemptSettings, PasswordPolicy passwordPolicy, MasterKeyStore masterKeys) {
    }

    private final AuditLog auditLog;
    private final ProtectedFields protectedFields;
    private final KeyManagement keyManagement;
    private final Clock clock;
    private final CryptoServices crypto;
    private final AccessAdministration administration;
    private final RoleActivationGuard activationGuard;
    private final PolicyDecisionPoint decisionPoint;
    private final PasswordService passwords;
    private final PasswordIdentityVerifier identityVerifier;
    private final SessionManager sessions;
    private final TokenService tokens;
    private final RoleRepository roles;
    private final RoleAssignmentRepository assignments;

    private AccessControl(Parts p) {
        this.roles = p.roles();
        this.assignments = p.assignments();
        this.auditLog = p.auditLog();
        this.clock = p.clock();
        this.crypto = p.crypto();
        this.activationGuard = new DefaultRoleActivationGuard(p.accounts(), p.roles(), p.assignments(),
                p.sodConstraints(), p.auditLog(), p.clock());
        this.decisionPoint = new DefaultPolicyDecisionPoint(p.accounts(), p.roles(), p.assignments(),
                p.sodConstraints(), p.attributeRules(), p.auditLog(), p.clock());
        this.passwords = new PasswordService(p.accounts(), p.crypto().passwordHasher(), p.passwordPolicy(),
                p.auditLog(), p.clock());
        this.identityVerifier = new PasswordIdentityVerifier(p.accounts(), p.crypto().passwordHasher(),
                new LoginAttemptLimiter(p.loginAttemptSettings()), p.auditLog(), p.clock(), p.crypto().random());
        this.sessions = new SessionManager(activationGuard, p.crypto().random(), p.clock(),
                p.tokenSettings().idleTimeout());
        this.tokens = new TokenService(p.crypto().signer(p.crypto().generateSigningKey()), p.tokenStore(),
                p.tokenSettings(), p.clock(), p.crypto().random());
        AccessAdministration core = new DefaultAccessAdministration(p.accounts(), p.roles(), p.assignments(),
                p.sodConstraints(), p.attributeRules(), p.auditLog(), p.clock());
        this.administration = new TokenAwareAdministration(core, tokens, sessions, p.auditLog(), p.clock());
        this.keyManagement = new KeyManagement(p.masterKeys(), p.auditLog(), p.clock());
        this.protectedFields = p.crypto().profile() == CryptoProfile.INTERNATIONAL
                ? new ProtectedFields(p.crypto().envelope(p.masterKeys()), p.auditLog(), p.clock())
                : null;
    }

    public static Builder builder() {
        return new Builder();
    }

    public AccessAdministration administration() {
        return administration;
    }

    public PasswordService passwords() {
        return passwords;
    }

    public PolicyDecisionPoint decisionPoint() {
        return decisionPoint;
    }

    public RoleActivationGuard activationGuard() {
        return activationGuard;
    }

    public CryptoServices crypto() {
        return crypto;
    }

    public List<AuditRecord> auditRecords() {
        return auditLog.records();
    }

    public ProtectedFields protectedFields() {
        if (protectedFields == null) {
            throw new UnsupportedProfileException("protected fields", crypto.profile());
        }
        return protectedFields;
    }

    public KeyManagement keyManagement() {
        return keyManagement;
    }

    public IntegrityReport verifyAuditLog(String actor) {
        ChainedAuditLog chained = chainedLog();
        IntegrityReport report = chained.verify();
        auditLog.append(new AuditRecord(clock.instant(), AuditEventType.AUDIT_VERIFIED, actor, "audit-log",
                "verify", report.summary()));
        return report;
    }

    public void checkpointAuditLog() {
        chainedLog().checkpoint();
    }

    private ChainedAuditLog chainedLog() {
        if (!(auditLog instanceof ChainedAuditLog chained)) {
            throw new IllegalStateException("audit log is not protected by a MAC chain");
        }
        return chained;
    }

    public LoginResult login(String login, char[] password, String source) {
        Objects.requireNonNull(password, "password");
        PasswordCredentials credentials = new PasswordCredentials(login, password, source);
        Arrays.fill(password, '\0');
        try {
            String accountId = identityVerifier.verify(credentials);
            Session session = sessions.open(accountId);
            activateAssignedRoles(session);
            return new LoginResult(tokens.issue(session), session.id(), accountId);
        } finally {
            credentials.wipe();
        }
    }

    private void activateAssignedRoles(Session session) {
        for (String role : new TreeSet<>(administration.assignedRoles(session.accountId()))) {
            try {
                session.activateRole(role);
            } catch (RoleActivationDeniedException ignored) {
            }
        }
    }

    public Session authenticate(String token) {
        return authenticated(token).session();
    }

    public String activateRole(String token, String role) {
        Authenticated current = authenticated(token);
        current.session().activateRole(role);
        tokens.revoke(current.token());
        return tokens.issue(current.session());
    }

    public String deactivateRole(String token, String role) {
        Authenticated current = authenticated(token);
        current.session().deactivateRole(role);
        tokens.revoke(current.token());
        return tokens.issue(current.session());
    }

    public void logout(String token) {
        Authenticated current = authenticated(token);
        sessions.close(current.session().id());
        int revoked = tokens.revokeAllForSession(current.session().id());
        auditLog.append(new AuditRecord(clock.instant(), AuditEventType.LOGOUT,
                "account:" + current.session().accountId(), "session", "logout", "SUCCESS:tokens=" + revoked));
    }

    public AccessRequest request(AttributeProvider provider, Session session, String resourceType,
            String resourceId, String operation) {
        return AccessRequests.build(provider, session, resourceType, resourceId, operation, Map.of());
    }

    public Set<Permission> permissionsOf(Session session) {
        Objects.requireNonNull(session, "session");
        Set<String> effective = new HashSet<>(session.activeRoles());
        effective.retainAll(assignments.rolesOf(session.accountId()));
        Set<Permission> result = new HashSet<>();
        for (String name : effective) {
            roles.findByName(name).ifPresent(role -> result.addAll(role.effectivePermissions()));
        }
        return Set.copyOf(result);
    }

    public AccessEnforcer enforcer(AttributeProvider provider) {
        return new AccessEnforcer(this, provider, auditLog, clock);
    }

    private Authenticated authenticated(String token) {
        AccessToken accessToken = tokens.verify(token);
        Session session = sessions.find(accessToken.sessionId()).orElse(null);
        if (session == null || !session.accountId().equals(accessToken.accountId())) {
            tokens.revoke(accessToken);
            throw new InvalidTokenException(TokenFailure.SESSION_CLOSED);
        }
        session.touch();
        return new Authenticated(accessToken, session);
    }

    public static final class Builder {

        private AccountRepository accounts;
        private RoleRepository roles;
        private RoleAssignmentRepository assignments;
        private SodConstraintRepository sodConstraints;
        private AttributeRuleRepository attributeRules;
        private AuditLog auditLog;
        private Clock clock;
        private CryptoServices crypto;
        private TokenSettings tokenSettings;
        private TokenStore tokenStore;
        private LoginAttemptSettings loginAttemptSettings;
        private PasswordPolicy passwordPolicy;
        private MasterKeyStore masterKeys;
        private AuditTrailStore auditTrail;
        private CheckpointStore checkpoints;

        private Builder() {
        }

        public Builder masterKeyStore(MasterKeyStore value) {
            this.masterKeys = Objects.requireNonNull(value, "masterKeys");
            return this;
        }

        public Builder auditTrail(AuditTrailStore value) {
            this.auditTrail = Objects.requireNonNull(value, "auditTrail");
            return this;
        }

        public Builder checkpoints(CheckpointStore value) {
            this.checkpoints = Objects.requireNonNull(value, "checkpoints");
            return this;
        }

        public Builder accounts(AccountRepository value) {
            this.accounts = Objects.requireNonNull(value, "accounts");
            return this;
        }

        public Builder roles(RoleRepository value) {
            this.roles = Objects.requireNonNull(value, "roles");
            return this;
        }

        public Builder assignments(RoleAssignmentRepository value) {
            this.assignments = Objects.requireNonNull(value, "assignments");
            return this;
        }

        public Builder sodConstraints(SodConstraintRepository value) {
            this.sodConstraints = Objects.requireNonNull(value, "sodConstraints");
            return this;
        }

        public Builder attributeRules(AttributeRuleRepository value) {
            this.attributeRules = Objects.requireNonNull(value, "attributeRules");
            return this;
        }

        public Builder auditLog(AuditLog value) {
            this.auditLog = Objects.requireNonNull(value, "auditLog");
            return this;
        }

        public Builder clock(Clock value) {
            this.clock = Objects.requireNonNull(value, "clock");
            return this;
        }

        public Builder crypto(CryptoServices value) {
            this.crypto = Objects.requireNonNull(value, "crypto");
            return this;
        }

        public Builder tokenSettings(TokenSettings value) {
            this.tokenSettings = Objects.requireNonNull(value, "tokenSettings");
            return this;
        }

        public Builder tokenStore(TokenStore value) {
            this.tokenStore = Objects.requireNonNull(value, "tokenStore");
            return this;
        }

        public Builder loginAttempts(LoginAttemptSettings value) {
            this.loginAttemptSettings = Objects.requireNonNull(value, "loginAttemptSettings");
            return this;
        }

        public Builder passwordPolicy(PasswordPolicy value) {
            this.passwordPolicy = Objects.requireNonNull(value, "passwordPolicy");
            return this;
        }

        public AccessControl build() {
            Clock resolvedClock = clock != null ? clock : Clock.systemUTC();
            CryptoServices resolvedCrypto = crypto != null ? crypto : CryptoServices.createDefault();
            MasterKeyStore resolvedKeys = masterKeys != null ? masterKeys : resolvedCrypto.ephemeralMasterKeyStore();
            AuditLog resolvedLog = auditLog != null ? auditLog : new ChainedAuditLog(
                    auditTrail != null ? auditTrail : new InMemoryAuditTrailStore(),
                    checkpoints != null ? checkpoints : new InMemoryCheckpointStore(),
                    resolvedKeys.authenticator("audit"), ChainedAuditLog.DEFAULT_CHECKPOINT_INTERVAL);
            return new AccessControl(new Parts(
                    accounts != null ? accounts : new InMemoryAccountRepository(),
                    roles != null ? roles : new InMemoryRoleRepository(),
                    assignments != null ? assignments : new InMemoryRoleAssignmentRepository(),
                    sodConstraints != null ? sodConstraints : new InMemorySodConstraintRepository(),
                    attributeRules != null ? attributeRules : new InMemoryAttributeRuleRepository(),
                    resolvedLog,
                    resolvedClock,
                    resolvedCrypto,
                    tokenSettings != null ? tokenSettings : TokenSettings.defaults(),
                    tokenStore != null ? tokenStore : new InMemoryTokenStore(resolvedClock),
                    loginAttemptSettings != null ? loginAttemptSettings : LoginAttemptSettings.defaults(),
                    passwordPolicy != null ? passwordPolicy : new DefaultPasswordPolicy(),
                    resolvedKeys));
        }
    }
}
