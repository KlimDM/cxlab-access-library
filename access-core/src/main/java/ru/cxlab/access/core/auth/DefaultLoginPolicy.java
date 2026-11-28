package ru.cxlab.access.core.auth;

import ru.cxlab.access.core.account.LoginFormat;

public final class DefaultLoginPolicy implements LoginPolicy {

    @Override
    public boolean isAllowed(String login) {
        return LoginFormat.isAllowed(login);
    }
}
