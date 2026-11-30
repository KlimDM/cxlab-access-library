package ru.cxlab.access.core.data;

import java.util.Objects;

public record FieldValue(String text, boolean failed) {

    public FieldValue {
        Objects.requireNonNull(text, "text");
    }

    public static FieldValue of(String text) {
        return new FieldValue(text, false);
    }

    public static FieldValue empty() {
        return new FieldValue("", false);
    }

    public static FieldValue unreadable() {
        return new FieldValue("", true);
    }

    public boolean isEmpty() {
        return !failed && text.isEmpty();
    }

    @Override
    public String toString() {
        return failed ? "FieldValue[unreadable]" : "FieldValue[" + text.length() + " chars]";
    }
}
