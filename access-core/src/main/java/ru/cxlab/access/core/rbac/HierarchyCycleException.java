package ru.cxlab.access.core.rbac;

public class HierarchyCycleException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public HierarchyCycleException(String senior, String junior) {
        super("Role '" + senior + "' cannot inherit '" + junior + "': inheritance cycle");
    }
}
