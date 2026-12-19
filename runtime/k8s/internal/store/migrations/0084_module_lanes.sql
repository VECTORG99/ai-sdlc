-- A missing admission estimate or a NULL reservation is repository-wide.
-- Reservations are keyed by the dispatched generation, never by a mutable
-- admission decision. Neither component can reopen or widen a grant.
ALTER TABLE admissions ADD COLUMN lane_module text
    CHECK (lane_module IS NULL OR (decision='accepted' AND lane_module ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$'));

CREATE TABLE intake_lane_reservations (
    repository text NOT NULL,
    issue_number integer NOT NULL,
    generation bigint NOT NULL,
    module text CHECK (module ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$'),
    fenced boolean NOT NULL DEFAULT false,
    drift boolean NOT NULL DEFAULT false CHECK (NOT drift OR module IS NOT NULL),
    PRIMARY KEY (repository, issue_number, generation),
    FOREIGN KEY (repository, issue_number, generation) REFERENCES intake_revisions
);
CREATE INDEX intake_lane_open ON intake_lane_reservations(repository, issue_number) WHERE NOT fenced;
ALTER TABLE intake_lane_reservations ENABLE ROW LEVEL SECURITY;
ALTER TABLE intake_lane_reservations FORCE ROW LEVEL SECURITY;
CREATE POLICY lane_reader ON intake_lane_reservations FOR SELECT
    USING (current_user IN ('aisdlc_intake','aisdlc_worker','aisdlc_verifier','aisdlc_orchestrator','aisdlc_release_manager'));
CREATE POLICY lane_insert ON intake_lane_reservations FOR INSERT WITH CHECK (current_user='aisdlc_intake');
CREATE POLICY lane_fence ON intake_lane_reservations FOR UPDATE
    USING (current_user='aisdlc_intake') WITH CHECK (current_user='aisdlc_intake' AND fenced);
CREATE POLICY lane_drift ON intake_lane_reservations FOR UPDATE
    USING (current_user='aisdlc_worker') WITH CHECK (current_user='aisdlc_worker' AND drift);
