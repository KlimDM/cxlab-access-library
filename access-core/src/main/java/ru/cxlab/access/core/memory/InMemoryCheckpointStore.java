package ru.cxlab.access.core.memory;

import java.util.Objects;
import java.util.Optional;
import ru.cxlab.access.core.audit.Checkpoint;
import ru.cxlab.access.core.audit.CheckpointStore;

public final class InMemoryCheckpointStore implements CheckpointStore {

    private Checkpoint latest;

    @Override
    public synchronized void save(Checkpoint checkpoint) {
        this.latest = Objects.requireNonNull(checkpoint, "checkpoint");
    }

    @Override
    public synchronized Optional<Checkpoint> latest() {
        return Optional.ofNullable(latest);
    }
}
