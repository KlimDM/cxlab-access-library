package ru.cxlab.access.core.audit;

import java.time.Instant;
import java.util.Arrays;
import java.util.Objects;

public record Checkpoint(long sequence, byte[] mac, Instant time) {

    public Checkpoint {
        if (sequence < 1) {
            throw new IllegalArgumentException("sequence must be positive");
        }
        mac = Objects.requireNonNull(mac, "mac").clone();
        Objects.requireNonNull(time, "time");
    }

    @Override
    public byte[] mac() {
        return mac.clone();
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof Checkpoint c && sequence == c.sequence && Arrays.equals(mac, c.mac)
                && time.equals(c.time);
    }

    @Override
    public int hashCode() {
        return 31 * (31 * Long.hashCode(sequence) + Arrays.hashCode(mac)) + time.hashCode();
    }

    @Override
    public String toString() {
        return "Checkpoint[" + sequence + ", " + time + "]";
    }
}
