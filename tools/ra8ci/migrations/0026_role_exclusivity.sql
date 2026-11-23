-- Client roles and machine roles are mutually exclusive per principal.
-- Machine roles: agent_executor, board_agent.
-- Client roles: observer, submitter, operator, board_human, terraform_state.
-- An agents row also implies machine roles only, so a principal with an agents
-- row cannot hold client roles.

CREATE FUNCTION api_role_class(role text) RETURNS text LANGUAGE sql IMMUTABLE AS $$
    SELECT CASE
        WHEN role IN ('agent_executor', 'board_agent') THEN 'machine'
        ELSE 'client'
    END;
$$;

DO $$
DECLARE
    violations integer;
BEGIN
    WITH principal_classes AS (
        SELECT principal_id, api_role_class(role) AS role_class
        FROM api_grants
        UNION
        SELECT principal_id, 'machine' AS role_class
        FROM agents
    ),
    violating_principals AS (
        SELECT principal_id
        FROM principal_classes
        GROUP BY principal_id
        HAVING count(DISTINCT role_class) > 1
    )
    SELECT count(*) INTO violations FROM violating_principals;

    IF violations > 0 THEN
        RAISE EXCEPTION 'cannot apply migration 0026: % principal(s) hold both client and machine roles', violations;
    END IF;
END;
$$;

CREATE FUNCTION check_api_grant_role_exclusivity() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('api_grants:' || NEW.principal_id));

    IF EXISTS (
        SELECT 1 FROM api_grants
        WHERE principal_id = NEW.principal_id
          AND (TG_OP = 'INSERT' OR ctid <> OLD.ctid)
          AND api_role_class(role) <> api_role_class(NEW.role)
    ) THEN
        RAISE EXCEPTION 'principal % cannot hold both client and machine roles', NEW.principal_id
            USING ERRCODE = 'check_violation';
    END IF;

    IF api_role_class(NEW.role) = 'client' AND EXISTS (
        SELECT 1 FROM agents WHERE principal_id = NEW.principal_id
    ) THEN
        RAISE EXCEPTION 'principal % is registered as an agent and cannot hold client roles', NEW.principal_id
            USING ERRCODE = 'check_violation';
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER api_grants_role_exclusivity
    BEFORE INSERT OR UPDATE ON api_grants
    FOR EACH ROW EXECUTE FUNCTION check_api_grant_role_exclusivity();

CREATE FUNCTION check_agent_principal_role_exclusivity() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('api_grants:' || NEW.principal_id));

    IF EXISTS (
        SELECT 1 FROM api_grants
        WHERE principal_id = NEW.principal_id
          AND api_role_class(role) = 'client'
    ) THEN
        RAISE EXCEPTION 'principal % holds client roles and cannot be registered as an agent', NEW.principal_id
            USING ERRCODE = 'check_violation';
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER agent_principal_role_exclusivity
    BEFORE INSERT OR UPDATE OF principal_id ON agents
    FOR EACH ROW EXECUTE FUNCTION check_agent_principal_role_exclusivity();
