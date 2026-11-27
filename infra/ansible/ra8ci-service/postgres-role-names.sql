-- SPDX-License-Identifier: MIT
-- Copyright (c) 2026 Brighton Sikarskie

-- A role rename preserves its OID, object ownership, and existing grants.
-- Each former login is kept as a peer-authenticated member of its replacement.
DO $migration$
DECLARE
    role_suffix text;
    legacy_name text;
    canonical_name text;
    legacy_oid oid;
    canonical_oid oid;
BEGIN
    FOREACH role_suffix IN ARRAY ARRAY['migrate', 'service', 'operator'] LOOP
        legacy_name := 'ra8ci_' || role_suffix;
        canonical_name := 'benchci_' || role_suffix;
        SELECT oid INTO legacy_oid FROM pg_roles WHERE rolname = legacy_name;
        SELECT oid INTO canonical_oid FROM pg_roles WHERE rolname = canonical_name;

        IF legacy_oid IS NOT NULL AND canonical_oid IS NOT NULL THEN
            IF NOT EXISTS (
                SELECT FROM pg_auth_members
                WHERE roleid = canonical_oid AND member = legacy_oid AND NOT admin_option
            ) THEN
                RAISE EXCEPTION 'Conflicting PostgreSQL roles: % and %', legacy_name, canonical_name;
            END IF;
            CONTINUE;
        END IF;

        IF canonical_oid IS NULL THEN
            IF legacy_oid IS NULL THEN
                EXECUTE format('CREATE ROLE %I LOGIN', canonical_name);
            ELSE
                EXECUTE format('ALTER ROLE %I RENAME TO %I', legacy_name, canonical_name);
            END IF;
        END IF;
        EXECUTE format('CREATE ROLE %I LOGIN INHERIT', legacy_name);
        EXECUTE format('GRANT %I TO %I', canonical_name, legacy_name);
    END LOOP;
END
$migration$;
