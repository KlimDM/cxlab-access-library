package ru.cxlab.access.core.account;

import java.util.Optional;

public interface AccountRepository {

    void save(Account account);

    Optional<Account> findById(String id);

    Optional<Account> findByLogin(String login);

    void delete(String id);
}
