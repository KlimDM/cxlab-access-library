package ru.cxlab.access.core.admin;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.Reader;
import java.io.StringReader;
import java.io.UncheckedIOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import ru.cxlab.access.core.account.AccountRepository;
import ru.cxlab.access.core.exception.PolicyFileException;
import ru.cxlab.access.core.rbac.Permission;
import ru.cxlab.access.core.rbac.SodConstraint;
import ru.cxlab.access.core.rbac.SodKind;

public final class PolicyFile {

    private static final Set<String> SECTIONS = Set.of("roles", "inherits", "sod", "users");

    public record UserEntry(String login, List<String> roles, Map<String, String> attributes) {

        public UserEntry {
            roles = List.copyOf(roles);
            attributes = Map.copyOf(attributes);
        }

        @Override
        public List<String> roles() {
            return List.copyOf(roles);
        }

        @Override
        public Map<String, String> attributes() {
            return Map.copyOf(attributes);
        }
    }

    private final Map<String, List<Permission>> roles;
    private final Map<String, List<String>> inherits;
    private final List<SodConstraint> sodConstraints;
    private final List<UserEntry> users;

    private PolicyFile(Map<String, List<Permission>> roles, Map<String, List<String>> inherits,
            List<SodConstraint> sodConstraints, List<UserEntry> users) {
        this.roles = Map.copyOf(roles);
        this.inherits = Map.copyOf(inherits);
        this.sodConstraints = List.copyOf(sodConstraints);
        this.users = List.copyOf(users);
    }

    public static PolicyFile parse(String text) {
        return parse(new StringReader(Objects.requireNonNull(text, "text")));
    }

    public static PolicyFile parse(Reader reader) {
        Objects.requireNonNull(reader, "reader");
        Map<String, List<Permission>> roles = new LinkedHashMap<>();
        Map<String, List<String>> inherits = new LinkedHashMap<>();
        List<SodConstraint> sod = new ArrayList<>();
        Map<String, UserEntry> users = new LinkedHashMap<>();
        String section = null;
        int lineNumber = 0;
        try (BufferedReader lines = new BufferedReader(reader)) {
            String raw;
            while ((raw = lines.readLine()) != null) {
                lineNumber++;
                String line = raw.strip();
                if (line.isEmpty() || line.startsWith("#") || line.startsWith(";")) {
                    continue;
                }
                if (line.startsWith("[")) {
                    section = parseSection(line, lineNumber);
                    continue;
                }
                if (section == null) {
                    throw new PolicyFileException(lineNumber, "entry outside of a section");
                }
                int eq = line.indexOf('=');
                if (eq <= 0) {
                    throw new PolicyFileException(lineNumber, "expected 'name = value'");
                }
                String key = line.substring(0, eq).strip();
                String value = line.substring(eq + 1).strip();
                try {
                    switch (section) {
                        case "roles" -> putUnique(roles, key, permissions(value), lineNumber);
                        case "inherits" -> putUnique(inherits, key, nonEmptyList(value), lineNumber);
                        case "sod" -> sod.add(sodConstraint(key, value));
                        case "users" -> putUnique(users, key, user(key, value), lineNumber);
                        default -> throw new IllegalStateException(section);
                    }
                } catch (PolicyFileException e) {
                    throw e;
                } catch (IllegalArgumentException e) {
                    throw new PolicyFileException(lineNumber, e.getMessage());
                }
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        return new PolicyFile(roles, inherits, sod, new ArrayList<>(users.values()));
    }

    public Map<String, String> applyTo(AccessAdministration admin, String actor) {
        Objects.requireNonNull(admin, "admin");
        Objects.requireNonNull(actor, "actor");
        roles.keySet().stream().sorted().forEach(role -> admin.createRole(actor, role));
        roles.forEach((role, permissions) -> permissions.forEach(p -> admin.grantPermission(actor, role, p)));
        inherits.forEach((senior, juniors) -> juniors.forEach(junior -> admin.addInheritance(actor, senior, junior)));
        sodConstraints.forEach(constraint -> admin.addSodConstraint(actor, constraint));
        Map<String, String> accounts = new LinkedHashMap<>();
        for (UserEntry user : users) {
            String id = admin.createAccount(actor, user.login(), user.attributes()).id();
            user.roles().forEach(role -> admin.assignRole(actor, id, role));
            accounts.put(user.login(), id);
        }
        return accounts;
    }

    public Optional<Map<String, String>> applyIfAbsent(AccessAdministration admin, AccountRepository accounts,
            String actor) {
        Objects.requireNonNull(accounts, "accounts");
        if (users.isEmpty()) {
            throw new IllegalStateException("policy without [users] cannot be checked for a previous application");
        }
        if (users.stream().anyMatch(user -> accounts.findByLogin(user.login()).isPresent())) {
            return Optional.empty();
        }
        return Optional.of(applyTo(admin, actor));
    }

    public Set<String> roleNames() {
        return Set.copyOf(roles.keySet());
    }

    public List<UserEntry> users() {
        return List.copyOf(users);
    }

    public List<SodConstraint> sodConstraints() {
        return List.copyOf(sodConstraints);
    }

    private static String parseSection(String line, int lineNumber) {
        if (!line.endsWith("]")) {
            throw new PolicyFileException(lineNumber, "section header must end with ']'");
        }
        String name = line.substring(1, line.length() - 1).strip().toLowerCase(Locale.ROOT);
        if (!SECTIONS.contains(name)) {
            throw new PolicyFileException(lineNumber, "unknown section [" + name + "]");
        }
        return name;
    }

    private static <T> void putUnique(Map<String, T> map, String key, T value, int lineNumber) {
        if (map.putIfAbsent(key, value) != null) {
            throw new PolicyFileException(lineNumber, "duplicate entry '" + key + "'");
        }
    }

    private static List<String> list(String value) {
        return Arrays.stream(value.split(",")).map(String::strip).filter(s -> !s.isEmpty()).toList();
    }

    private static List<String> nonEmptyList(String value) {
        List<String> items = list(value);
        if (items.isEmpty()) {
            throw new IllegalArgumentException("list must not be empty");
        }
        return items;
    }

    private static List<Permission> permissions(String value) {
        List<Permission> result = new ArrayList<>();
        for (String item : list(value)) {
            int colon = item.indexOf(':');
            if (colon <= 0 || colon == item.length() - 1) {
                throw new IllegalArgumentException("permission must look like 'resource:operation': " + item);
            }
            result.add(new Permission(item.substring(0, colon).strip(), item.substring(colon + 1).strip()));
        }
        return result;
    }

    private static SodConstraint sodConstraint(String name, String value) {
        int colon = value.indexOf(':');
        if (colon <= 0) {
            throw new IllegalArgumentException("SoD must look like 'KIND threshold: role1, role2'");
        }
        String[] head = value.substring(0, colon).strip().split("\\s+");
        if (head.length != 2) {
            throw new IllegalArgumentException("SoD must look like 'KIND threshold: role1, role2'");
        }
        SodKind kind = SodKind.valueOf(head[0]);
        int threshold = Integer.parseInt(head[1]);
        return new SodConstraint(name, kind, new LinkedHashSet<>(nonEmptyList(value.substring(colon + 1))),
                threshold);
    }

    private static UserEntry user(String login, String value) {
        String[] parts = value.split("\\|", -1);
        if (parts.length > 2) {
            throw new IllegalArgumentException("user must look like 'roles | attributes'");
        }
        Map<String, String> attributes = new LinkedHashMap<>();
        if (parts.length == 2) {
            for (String pair : list(parts[1])) {
                int eq = pair.indexOf('=');
                if (eq <= 0) {
                    throw new IllegalArgumentException("attribute must look like 'name=value': " + pair);
                }
                attributes.put(pair.substring(0, eq).strip(), pair.substring(eq + 1).strip());
            }
        }
        return new UserEntry(login, list(parts[0]), attributes);
    }
}
