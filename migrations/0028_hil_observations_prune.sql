-- Scope hil_observations pruning to transaction-local cutoff settings so
-- retention never disables append-only enforcement globally.

CREATE FUNCTION enforce_hil_observations_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    cutoff_text text;
BEGIN
    IF TG_OP = 'DELETE'
       AND current_setting('ra8ci.hil_observations_prune', true) = 'on' THEN
        cutoff_text := current_setting('ra8ci.hil_observations_prune_before', true);
        IF cutoff_text IS NOT NULL AND cutoff_text <> ''
           AND OLD.observed_at < cutoff_text::timestamptz THEN
            RETURN OLD;
        END IF;
    END IF;
    RAISE EXCEPTION 'audit is append-only';
END;
$$;

DROP TRIGGER hil_observations_append_only ON hil_observations;
CREATE TRIGGER hil_observations_append_only BEFORE UPDATE OR DELETE ON hil_observations
    FOR EACH ROW EXECUTE FUNCTION enforce_hil_observations_append_only();
