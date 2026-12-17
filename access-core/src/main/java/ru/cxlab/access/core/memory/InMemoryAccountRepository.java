package ru.cxlab.access.core.memory;

import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import ru.cxlab.access.core.account.Account;
import ru.cxlab.access.core.account.AccountRepository;
import ru.cxlab.access.core.account.LoginFormat;

public final class InMemoryAccountRepository implements AccountRepository {

    private final Map<String, Account> accounts = new ConcurrentHashMap<>();

    @Override
    public void save(Account account) {
        Objects.requireNonNull(account, "account");
        accounts.put(account.id(), account);
    }

    @Override
    public Optional<Account> findById(String id) {
        Objects.requireNonNull(id, "id");
        return Optional.ofNullable(accounts.get(id));
    }

    @Override
    public Optional<Account> findByLogin(String login) {
        Objects.requireNonNull(login, "login");
        return accounts.values().stream()
                .filter(account -> LoginFormat.sameLogin(account.login(), login))
                .findFirst();
    }

    @Override
    public List<Account> findAll() {
        return accounts.values().stream()
                .sorted(Comparator.comparing(account -> LoginFormat.normalize(account.login())))
                .toList();
    }

    @Override
    public void delete(String id) {
        Objects.requireNonNull(id, "id");
        accounts.remove(id);
    }
}
