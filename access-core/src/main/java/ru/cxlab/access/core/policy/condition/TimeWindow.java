package ru.cxlab.access.core.policy.condition;

import java.time.LocalTime;
import java.time.format.DateTimeParseException;
import java.util.Objects;
import ru.cxlab.access.core.policy.AccessRequest;

public record TimeWindow(LocalTime from, LocalTime to) implements Condition {

    public static final String TIME_ATTRIBUTE = "time";

    public TimeWindow {
        Objects.requireNonNull(from, "from");
        Objects.requireNonNull(to, "to");
        if (from.equals(to)) {
            throw new IllegalArgumentException("time window must not be empty");
        }
    }

    @Override
    public boolean evaluate(AccessRequest request) {
        String raw = AttributeSource.ENVIRONMENT.valueIn(request, TIME_ATTRIBUTE);
        if (raw == null) {
            return false;
        }
        LocalTime time;
        try {
            time = LocalTime.parse(raw);
        } catch (DateTimeParseException e) {
            return false;
        }
        if (from.isBefore(to)) {
            return !time.isBefore(from) && time.isBefore(to);
        }
        return !time.isBefore(from) || time.isBefore(to);
    }
}
