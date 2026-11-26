-- Single global payload shared by every license. One DLL deployed once
-- (deploy-payload.ps1) serves all active licenses via /payload/fetch. The
-- CHECK (id = 1) enforces a single row; deploy upserts it. payload_builds is
-- kept for rollback / audit and is no longer read by the fetch handler.
CREATE TABLE global_payload (
    id         INT         PRIMARY KEY CHECK (id = 1),
    pe_bytes   BYTEA       NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
