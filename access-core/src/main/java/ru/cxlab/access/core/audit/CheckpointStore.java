package ru.cxlab.access.core.audit;

import java.util.Optional;

public interface CheckpointStore {

    void save(Checkpoint checkpoint);

    Optional<Checkpoint> latest();
}
