package ru.cxlab.access.core.policy;

import java.time.Clock;
import java.time.LocalTime;
import java.time.temporal.ChronoUnit;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import ru.cxlab.access.core.account.Account;
import ru.cxlab.access.core.account.AccountRepository;
import ru.cxlab.access.core.audit.AuditEventType;
import ru.cxlab.access.core.audit.AuditLog;
import ru.cxlab.access.core.audit.AuditRecord;
import ru.cxlab.access.core.policy.condition.TimeWindow;
import ru.cxlab.access.core.rbac.Role;
import ru.cxlab.access.core.rbac.RoleAssignmentRepository;
import ru.cxlab.access.core.rbac.RoleRepository;
import ru.cxlab.access.core.rbac.SodConstraintRepository;
import ru.cxlab.access.core.rbac.SodKind;

public final class DefaultPolicyDecisionPoint implements PolicyDecisionPoint {

    public static final String SUBJECT_ID_ATTRIBUTE = "id";

    private static final String UNKNOWN = "unknown";

    private final AccountRepository accounts;
    private final RoleRepository roles;
    private final RoleAssignmentRepository assignments;
    private final SodConstraintRepository sodConstraints;
    private final AttributeRuleRepository attributeRules;
    private final AuditLog auditLog;
    private final Clock clock;

    public DefaultPolicyDecisionPoint(AccountRepository accounts, RoleRepository roles,
            RoleAssignmentRepository assignments, SodConstraintRepository sodConstraints,
            AttributeRuleRepository attributeRules, AuditLog auditLog, Clock clock) {
        this.accounts = Objects.requireNonNull(accounts, "accounts");
        this.roles = Objects.requireNonNull(roles, "roles");
        this.assignments = Objects.requireNonNull(assignments, "assignments");
        this.sodConstraints = Objects.requireNonNull(sodConstraints, "sodConstraints");
        this.attributeRules = Objects.requireNonNull(attributeRules, "attributeRules");
        this.auditLog = Objects.requireNonNull(auditLog, "auditLog");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    @Override
    public Decision decide(AccessRequest request) {
        Decision decision;
        try {
            decision = evaluate(request);
        } catch (RuntimeException e) {
            decision = Decision.deny(DecisionReason.EVALUATION_ERROR);
        }
        try {
            record(request, decision);
        } catch (RuntimeException e) {
            return Decision.deny(DecisionReason.EVALUATION_ERROR);
        }
        return decision;
    }

    private Decision evaluate(AccessRequest request) {
        Objects.requireNonNull(request, "request");
        if (request.attributeSourceFailed()) {
            return Decision.deny(DecisionReason.EVALUATION_ERROR);
        }
        String accountId = request.session().accountId();

        Optional<Account> account = accounts.findById(accountId);
        if (account.isEmpty() || !account.get().isActive()) {
            return Decision.deny(DecisionReason.ACCOUNT_INACTIVE);
        }

        Set<String> effectiveRoleNames = new HashSet<>(request.session().activeRoles());
        effectiveRoleNames.retainAll(assignments.rolesOf(accountId));
        Set<Role> effectiveRoles = new HashSet<>();
        for (String name : effectiveRoleNames) {
            effectiveRoles.add(roles.findByName(name)
                    .orElseThrow(() -> new IllegalStateException("active role does not exist")));
        }

        boolean sodViolated = sodConstraints.findAll().stream()
                .filter(constraint -> constraint.kind() == SodKind.DYNAMIC)
                .anyMatch(constraint -> constraint.isViolatedBy(effectiveRoles));
        if (sodViolated) {
            return Decision.deny(DecisionReason.SOD_CONFLICT);
        }

        String resourceType = request.resource().type();
        String operation = request.operation();
        boolean permitted = effectiveRoles.stream()
                .flatMap(role -> role.effectivePermissions().stream())
                .anyMatch(permission -> permission.covers(resourceType, operation));
        if (!permitted) {
            return Decision.deny(DecisionReason.NO_PERMISSION);
        }

        AccessRequest context = withContext(request, account.get());
        boolean rulesSatisfied = attributeRules.findAll().stream()
                .filter(rule -> rule.appliesTo(context))
                .allMatch(rule -> rule.isSatisfiedBy(context));
        if (!rulesSatisfied) {
            return Decision.deny(DecisionReason.ATTRIBUTE_RULE_FAILED);
        }

        return Decision.permit();
    }

    private AccessRequest withContext(AccessRequest request, Account account) {
        Map<String, String> subject = new HashMap<>(account.attributes());
        subject.putAll(request.subjectAttributes());
        subject.put(SUBJECT_ID_ATTRIBUTE, account.id());
        Map<String, String> environment = new HashMap<>(request.environment());
        environment.put(TimeWindow.TIME_ATTRIBUTE,
                LocalTime.now(clock).truncatedTo(ChronoUnit.MINUTES).toString());
        return new AccessRequest(request.session(), subject, request.resource(), request.operation(),
                environment, false);
    }

    private void record(AccessRequest request, Decision decision) {
        String subject = UNKNOWN;
        String object = UNKNOWN;
        String operation = UNKNOWN;
        if (request != null) {
            subject = "account:" + request.session().accountId();
            Resource resource = request.resource();
            object = resource.type() + ":" + (resource.id() == null ? "*" : resource.id());
            operation = request.operation();
        }
        String result = decision.permitted() ? "PERMITTED" : "DENIED:" + decision.reason();
        auditLog.append(new AuditRecord(clock.instant(), AuditEventType.ACCESS_DECISION,
                subject, object, operation, result));
    }
}
