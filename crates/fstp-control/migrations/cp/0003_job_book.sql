-- The record of every destructive control-plane job and the open
-- two-operator approvals (ADR-011 "Two-operator approval", ADR-012
-- "Decisions of 2026-12-21" item 8, decided by Daniel on 2026-12-21,
-- option c). fstp_control::jobstore writes these tables in one
-- transaction per batch of approval book changes, so a restart keeps
-- both. fstp_control::CATALOGUE lists the classes.

-- cp.job: one row per admitted job. erase-cell and declare-restore name
-- a cell, an agent job names a cluster. No production code wrote a row
-- before this migration, so the new NOT NULL columns need no default.
ALTER TABLE cp.job ALTER COLUMN cluster_id DROP NOT NULL;
ALTER TABLE cp.job ALTER COLUMN approved_by SET NOT NULL;
ALTER TABLE cp.job ADD COLUMN digest bytea NOT NULL;
ALTER TABLE cp.job ADD COLUMN cell_id bytea;
ALTER TABLE cp.job ADD COLUMN second_by bytea NOT NULL;
ALTER TABLE cp.job ADD CONSTRAINT job_digest_len CHECK (octet_length(digest) = 32);
ALTER TABLE cp.job ADD CONSTRAINT job_kind CHECK (kind BETWEEN 1 AND 3);
ALTER TABLE cp.job ADD CONSTRAINT job_state CHECK (state = 1);
ALTER TABLE cp.job ADD CONSTRAINT job_target CHECK (
  (kind = 2 AND cluster_id IS NOT NULL AND cell_id IS NULL)
  OR (kind <> 2 AND cluster_id IS NULL AND cell_id IS NOT NULL));
ALTER TABLE cp.job ADD CONSTRAINT job_ids_len CHECK (
  octet_length(approved_by) = 16 AND octet_length(second_by) = 16
  AND approved_by <> second_by
  AND (cluster_id IS NULL OR octet_length(cluster_id) = 16)
  AND (cell_id IS NULL OR octet_length(cell_id) = 16));

-- cp.job_event: the approval log, append-only for every role through
-- cp.refuse_mutation of migration 1. digest is the job digest,
-- or the batch digest of a batch approval (event 2).
CREATE TABLE cp.job_event (
  seq        bigint   GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  event      smallint NOT NULL CHECK (event BETWEEN 1 AND 6),
  digest     bytea    NOT NULL CHECK (octet_length(digest) = 32),
  staff      bytea    CHECK (staff IS NULL OR octet_length(staff) = 16),
  second_by  bytea    CHECK (second_by IS NULL OR octet_length(second_by) = 16),
  request    bytea    CHECK (request IS NULL OR octet_length(request) = 16),
  step       smallint CHECK (step IS NULL OR step BETWEEN 1 AND 6),
  cluster_id bytea    CHECK (cluster_id IS NULL OR octet_length(cluster_id) = 16),
  db         smallint CHECK (db IS NULL OR db BETWEEN 1 AND 2),
  count      integer  CHECK (count IS NULL OR count BETWEEN 0 AND 65535),
  at         bigint   NOT NULL
);

CREATE TRIGGER job_event_append_only
  BEFORE UPDATE OR DELETE ON cp.job_event
  FOR EACH ROW EXECUTE FUNCTION cp.refuse_mutation();
CREATE TRIGGER job_event_no_truncate
  BEFORE TRUNCATE ON cp.job_event
  FOR EACH STATEMENT EXECUTE FUNCTION cp.refuse_mutation();

-- cp.job_approval: an approval that still admits a job. The evidence
-- columns are all set or all null. The three assertion columns take the
-- interim class PasskeyAssertion (ADR-011 record of 2026-12-21), bounded
-- as the agent frame bounds them (fstp_control::pgagent).
CREATE TABLE cp.job_approval (
  id                 uuid     PRIMARY KEY,
  staff              bytea    NOT NULL CHECK (octet_length(staff) = 16),
  at                 bigint   NOT NULL,
  batch              boolean  NOT NULL,
  issued_at          bigint,
  nonce              bytea    CHECK (nonce IS NULL OR octet_length(nonce) = 32),
  cred_id            bytea    CHECK (cred_id IS NULL OR octet_length(cred_id) BETWEEN 1 AND 1023),
  authenticator_data bytea    CHECK (authenticator_data IS NULL
                                     OR octet_length(authenticator_data) BETWEEN 37 AND 1024),
  client_data        bytea    CHECK (client_data IS NULL
                                     OR octet_length(client_data) BETWEEN 1 AND 2048),
  signature          bytea    CHECK (signature IS NULL
                                     OR octet_length(signature) BETWEEN 1 AND 1024),
  CONSTRAINT job_approval_evidence_whole CHECK (
    (issued_at IS NULL) = (nonce IS NULL)
    AND (nonce IS NULL) = (cred_id IS NULL)
    AND (cred_id IS NULL) = (authenticator_data IS NULL)
    AND (authenticator_data IS NULL) = (client_data IS NULL)
    AND (client_data IS NULL) = (signature IS NULL)
    AND (NOT batch OR nonce IS NOT NULL))
);

-- cp.job_approval_digest: the digests of an approval, in batch order.
-- open is false once the job ran on this approval.
CREATE TABLE cp.job_approval_digest (
  approval_id uuid     NOT NULL REFERENCES cp.job_approval (id) ON DELETE CASCADE,
  position    smallint NOT NULL CHECK (position BETWEEN 0 AND 15),
  digest      bytea    NOT NULL CHECK (octet_length(digest) = 32),
  open        boolean  NOT NULL,
  PRIMARY KEY (approval_id, position)
);
