-- Idempotent least-privilege PostgreSQL roles for AutoPwn-AI services.
-- Runs automatically on fresh postgres volume initialization via /docker-entrypoint-initdb.d,
-- and can be re-run safely on upgraded deployments via `psql -U autopwn -d autopwn`.
-- `api` keeps the owning `autopwn` role so `autopwn migrate` can apply Alembic DDL.
\set ON_ERROR_STOP on
\getenv db_name POSTGRES_DB
\getenv fallback_pw POSTGRES_PASSWORD
\getenv pw_worker AUTOPWN_PG_WORKER_PASSWORD
\getenv pw_beat AUTOPWN_PG_BEAT_PASSWORD
\getenv pw_agent AUTOPWN_PG_AGENT_PASSWORD
\getenv pw_proxy AUTOPWN_PG_PROXY_PASSWORD
\getenv pw_browser AUTOPWN_PG_BROWSER_PASSWORD

\if :{?pw_worker}
\else
  \set pw_worker ''
\endif
\if :{?pw_beat}
\else
  \set pw_beat ''
\endif
\if :{?pw_agent}
\else
  \set pw_agent ''
\endif
\if :{?pw_proxy}
\else
  \set pw_proxy ''
\endif
\if :{?pw_browser}
\else
  \set pw_browser ''
\endif

SELECT coalesce(nullif(:'pw_worker', ''), :'fallback_pw') AS pw_worker \gset
SELECT coalesce(nullif(:'pw_beat', ''), :'fallback_pw') AS pw_beat \gset
SELECT coalesce(nullif(:'pw_agent', ''), :'fallback_pw') AS pw_agent \gset
SELECT coalesce(nullif(:'pw_proxy', ''), :'fallback_pw') AS pw_proxy \gset
SELECT coalesce(nullif(:'pw_browser', ''), :'fallback_pw') AS pw_browser \gset

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'autopwn_worker') THEN
    CREATE ROLE autopwn_worker LOGIN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'autopwn_beat') THEN
    CREATE ROLE autopwn_beat LOGIN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'autopwn_agent') THEN
    CREATE ROLE autopwn_agent LOGIN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'autopwn_proxy') THEN
    CREATE ROLE autopwn_proxy LOGIN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'autopwn_browser') THEN
    CREATE ROLE autopwn_browser LOGIN;
  END IF;
END
$$;

ALTER ROLE autopwn_worker  WITH LOGIN PASSWORD :'pw_worker'  NOSUPERUSER NOCREATEDB NOCREATEROLE;
ALTER ROLE autopwn_beat    WITH LOGIN PASSWORD :'pw_beat'    NOSUPERUSER NOCREATEDB NOCREATEROLE;
ALTER ROLE autopwn_agent   WITH LOGIN PASSWORD :'pw_agent'   NOSUPERUSER NOCREATEDB NOCREATEROLE;
ALTER ROLE autopwn_proxy   WITH LOGIN PASSWORD :'pw_proxy'   NOSUPERUSER NOCREATEDB NOCREATEROLE;
ALTER ROLE autopwn_browser WITH LOGIN PASSWORD :'pw_browser' NOSUPERUSER NOCREATEDB NOCREATEROLE;

GRANT CONNECT ON DATABASE :"db_name" TO autopwn_worker, autopwn_beat, autopwn_agent, autopwn_proxy, autopwn_browser;
GRANT USAGE ON SCHEMA public TO autopwn_worker, autopwn_beat, autopwn_agent, autopwn_proxy, autopwn_browser;

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO autopwn_worker, autopwn_agent, autopwn_browser;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO autopwn_beat, autopwn_proxy;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO autopwn_worker, autopwn_beat, autopwn_agent, autopwn_proxy, autopwn_browser;

ALTER DEFAULT PRIVILEGES FOR ROLE autopwn IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO autopwn_worker, autopwn_beat, autopwn_agent, autopwn_proxy, autopwn_browser;
ALTER DEFAULT PRIVILEGES FOR ROLE autopwn IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO autopwn_worker, autopwn_beat, autopwn_agent, autopwn_proxy, autopwn_browser;

DO $$
BEGIN
  IF to_regclass('public.audit_events') IS NOT NULL THEN
    REVOKE UPDATE, DELETE, TRUNCATE ON TABLE public.audit_events FROM autopwn_worker, autopwn_beat, autopwn_agent, autopwn_proxy, autopwn_browser;
  END IF;
  IF to_regclass('public.audit_head') IS NOT NULL THEN
    REVOKE DELETE, TRUNCATE ON TABLE public.audit_head FROM autopwn_worker, autopwn_beat, autopwn_agent, autopwn_proxy, autopwn_browser;
  END IF;
END
$$;
