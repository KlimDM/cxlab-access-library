package ru.cxlab.access.core.account;

import java.util.List;
import java.util.Optional;

public interface AccountRepository {

    void save(Account account);

    Optional<Account> findById(String id);

    Optional<Account> findByLogin(String login);

    List<Account> findAll();

    void delete(String id);
}
