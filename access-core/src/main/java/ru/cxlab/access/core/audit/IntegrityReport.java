package ru.cxlab.access.core.audit;

import java.util.Objects;

public record IntegrityReport(boolean intact, int checkedEntries, long firstBrokenSequence,
        IntegrityProblem problem) {

    public IntegrityReport {
        Objects.requireNonNull(problem, "problem");
        if (intact != (problem == IntegrityProblem.NONE)) {
            throw new IllegalArgumentException("intact must match problem");
        }
    }

    public static IntegrityReport intact(int checkedEntries) {
        return new IntegrityReport(true, checkedEntries, 0, IntegrityProblem.NONE);
    }

    public static IntegrityReport broken(int checkedEntries, long firstBrokenSequence, IntegrityProblem problem) {
        return new IntegrityReport(false, checkedEntries, firstBrokenSequence, problem);
    }

    public String summary() {
        return intact ? "INTACT:" + checkedEntries : "BROKEN:" + problem + "@" + firstBrokenSequence;
    }
}
