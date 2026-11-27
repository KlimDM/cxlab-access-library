package ru.cxlab.access.core.policy;

public interface PolicyDecisionPoint {

    Decision decide(AccessRequest request);
}
