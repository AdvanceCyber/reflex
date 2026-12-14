-- Reflex database bootstrap (spec 3.1) [REQ-DATA-006, REQ-CISO-023].
-- Run by reflex-migrate as the image superuser `postgres` against the Reflex
-- database, before any Alembic migration. Idempotent: every deploy runs it.
-- Passwords are not set here: reflex-migrate issues
--   ALTER ROLE reflex_migrate PASSWORD '<verifier>';
--   ALTER ROLE reflex_app PASSWORD '<verifier>';
-- right after this script, each with psycopg.sql.Literal of a SCRAM-SHA-256
-- verifier (reflex.crypto.scram), so no plaintext password is ever sent.
-- The database-level statements name the current database through
-- current_database() (in production that is `reflex`, POSTGRES_DB), so the
-- same script also applies to the test databases cloned from the template.

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'reflex_owner') THEN
    CREATE ROLE reflex_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'reflex_migrate') THEN
    CREATE ROLE reflex_migrate LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'reflex_app') THEN
    CREATE ROLE reflex_app LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 40;
  END IF;
END $$;
GRANT reflex_owner TO reflex_migrate;                 -- usable only through SET ROLE (NOINHERIT)
DO $$ BEGIN
  EXECUTE pg_catalog.format('REVOKE ALL ON DATABASE %I FROM PUBLIC', pg_catalog.current_database());   -- removes CONNECT and TEMPORARY (CISO N-03)
  EXECUTE pg_catalog.format('GRANT CONNECT ON DATABASE %I TO reflex_migrate, reflex_app', pg_catalog.current_database());
END $$;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA IF NOT EXISTS reflex AUTHORIZATION reflex_owner;
REVOKE ALL ON SCHEMA reflex FROM PUBLIC;
GRANT USAGE ON SCHEMA reflex TO reflex_app;
ALTER ROLE reflex_app SET search_path = reflex;
ALTER ROLE reflex_migrate SET search_path = reflex;
