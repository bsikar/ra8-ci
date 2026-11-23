-- Bind a scheduled task to at most one disposable guest reservation so
-- one-shot reservation claims and unbound pollers stay partitioned.

ALTER TABLE tasks
    ADD COLUMN reservation_id uuid UNIQUE REFERENCES runner_vms(id) ON DELETE RESTRICT;
