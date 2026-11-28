package ru.cxlab.access.core.exception;

public class PolicyFileException extends IllegalArgumentException {

    private static final long serialVersionUID = 1L;

    private final int line;

    public PolicyFileException(int line, String message) {
        super("policy file, line " + line + ": " + message);
        this.line = line;
    }

    public int line() {
        return line;
    }
}
