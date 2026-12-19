package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"

	"github.com/os-santiago/ai-sdlc/runtime/k8s/internal/candidate"
)

// Keep parallel dispatch unreachable until publication through merge is
// serialized and fresh-base verification is available.
const RepositoryLaneLimit = 1

// DispatchLane is evaluated while holding the repository advisory lock.
// Only an accepted admission for this exact queued generation can narrow
// the reservation. A changed issue, policy or config has no queued head.
func DispatchLane(ctx context.Context, tx *sql.Tx, q LaneQuery, queued int64) (int, string, error) {
	return dispatchLane(ctx, tx, q, queued, RepositoryLaneLimit)
}

func dispatchLane(ctx context.Context, tx *sql.Tx, q LaneQuery, queued int64, limit int) (int, string, error) {
	if tx == nil || !q.valid() || limit < 1 || limit > 2 || AssertComponent(ctx, tx, "intake") != nil {
		return 0, "", ErrLaneCheck
	}
	var module string
	// A rolling grant loss may remove only the optional hint. Preserve
	// repository-wide scheduling when the core check is still available.
	var canRead bool
	if limit > 1 && queued > 0 && tx.QueryRowContext(ctx, `SELECT has_column_privilege('public.admissions','lane_module','SELECT')`).Scan(&canRead) != nil {
		return 0, "", ErrLaneCheck
	}
	if canRead {
		err := tx.QueryRowContext(ctx, `SELECT COALESCE(a.lane_module,'') FROM intake_heads h
 JOIN intake_revisions r USING(repository,issue_number,generation)
 JOIN admissions a ON a.repository=r.repository AND a.issue_number=r.issue_number AND a.issue_revision=r.revision||':'||r.generation
 WHERE h.repository=$1 AND h.issue_number=$2 AND h.generation=$3 AND a.decision='accepted' AND a.correlation_id=r.event_id
 AND convert_from(r.payload,'UTF8')::jsonb->>'admissionOnly'='true'
 AND convert_from(r.payload,'UTF8')::jsonb->>'authorityRevision'=$4
 AND NOT EXISTS (SELECT FROM intake_lane_reservations l JOIN intake_revisions old USING(repository,issue_number,generation)
 WHERE l.repository=r.repository AND l.issue_number=r.issue_number AND old.revision=r.revision AND l.drift)`, q.Repository, q.Issue, queued, q.AuthorityRevision).Scan(&module)
		if err != nil && err != sql.ErrNoRows {
			return 0, "", ErrLaneCheck
		}
	}
	// Take a fresh snapshot after the lock. The same busy facts protect
	// capacity and fence idle reservations, including paused owners. A
	// quarantine, delivery or recent merge always consumes the whole repo.
	var blocker int
	err := tx.QueryRowContext(ctx, laneBusyQuery+`,
 active AS MATERIALIZED (
 SELECT b.issue, bool_or(b.exclusive) AS exclusive, min(l.module) AS module,
 bool_and(l.module IS NOT NULL AND NOT l.fenced AND NOT l.drift AND b.event_id IS NOT DISTINCT FROM r.event_id) AS scoped
 FROM busy b LEFT JOIN intake_heads h ON h.repository=$1 AND h.issue_number=b.issue
 LEFT JOIN intake_revisions r USING(repository,issue_number,generation)
 LEFT JOIN intake_lane_reservations l USING(repository,issue_number,generation)
 GROUP BY b.issue
 ), retired AS (
 UPDATE intake_lane_reservations l SET fenced=true WHERE l.repository=$1 AND NOT l.fenced
 AND NOT EXISTS(SELECT FROM active a WHERE a.issue=l.issue_number)
 ), oldest AS (
 SELECT issue_number FROM intake_lane_holds WHERE repository=$1 AND released_at IS NULL AND reason='repository-busy'
 ORDER BY held_since,issue_number LIMIT 1
 )
 SELECT CASE
 WHEN $10>1 AND EXISTS(SELECT FROM active WHERE issue=$2 AND exclusive) THEN -1
 WHEN $10=1 AND EXISTS(SELECT FROM active WHERE issue=$2) THEN 0
 WHEN $10>1 AND EXISTS(SELECT FROM oldest WHERE issue_number<>$2) THEN (SELECT issue_number FROM oldest)
 ELSE COALESCE((SELECT min(issue) FROM active WHERE issue<>$2 AND
 (exclusive OR NOT scoped OR module=$11 OR $11='' OR (SELECT count(*) FROM active WHERE issue<>$2)>=$10)),0) END`,
		q.Repository, q.Issue, q.AuthorityRevision, laneSeconds(LaneSettle), laneSeconds(LaneMaxIdle), laneSeconds(LanePlanningHorizon), laneSeconds(LaneDeliveryMax), laneSeconds(LaneHistory), laneSeconds(LaneMergeWait), limit, module).Scan(&blocker)
	if err != nil || blocker < 0 {
		return 0, "", ErrLaneCheck
	}
	return blocker, module, nil
}

// ReserveLane runs after the immutable intake revision insert and before
// the outbox append in the same transaction. Supersession fences even a
// holder that resumes after its replacement commits.
func ReserveLane(ctx context.Context, tx *sql.Tx, repo string, issue int, generation int64, module string) error {
	if _, err := tx.ExecContext(ctx, `WITH retired AS (
 UPDATE intake_lane_reservations SET fenced=true WHERE repository=$1 AND issue_number=$2 AND NOT fenced)
 INSERT INTO intake_lane_reservations(repository,issue_number,generation,module) VALUES($1,$2,$3,NULLIF($4,''))`, repo, issue, generation, module); err != nil {
		return ErrLaneCheck
	}
	return nil
}

func LaneDrift(ctx context.Context, tx *sql.Tx, repo string, issue int, generation int64) (bool, error) {
	var drift bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM intake_lane_reservations WHERE repository=$1 AND issue_number=$2 AND generation=$3 AND drift)`, repo, issue, generation).Scan(&drift)
	return drift, err
}

// Every generation, including repairs, captures its entire immutable delta
// here. A drift marker must commit even though no candidate is recorded.
func containLane(ctx context.Context, tx *sql.Tx, id string, changes []candidate.Change) (bool, error) {
	var repo string
	var issue int
	var generation int64
	var module sql.NullString
	var stopped bool
	err := tx.QueryRowContext(ctx, `SELECT l.repository,l.issue_number,l.generation,l.module,l.fenced OR l.drift
 FROM execution_requests e JOIN intake_lane_reservations l ON l.repository=e.repository
 AND l.issue_number=(convert_from(e.payload,'UTF8')::jsonb->>'issueNumber')::int
 AND l.generation=(convert_from(e.payload,'UTF8')::jsonb->>'generation')::bigint
 WHERE e.id=$1 FOR UPDATE OF l`, id).Scan(&repo, &issue, &generation, &module, &stopped)
	if err == sql.ErrNoRows {
		return false, nil // Pre-migration dispatches are exclusive.
	}
	if err != nil || stopped {
		return false, ErrExecution
	}
	if module.Valid {
		for _, c := range changes {
			if !strings.HasPrefix(c.Path, module.String+"/src/") {
				_, err = tx.ExecContext(ctx, `UPDATE intake_lane_reservations SET drift=true WHERE repository=$1 AND issue_number=$2 AND generation=$3`, repo, issue, generation)
				return true, err
			}
		}
	}
	return false, nil
}

// authorizeLaneEffect closes the gap between reading evidence and recording
// a new external intent. Use the dispatch lock, then a separate statement
// for a fresh READ COMMITTED snapshot. Completion and cleanup stay possible.
func authorizeLaneEffect(ctx context.Context, tx *sql.Tx, row *sql.Row) error {
	var payload []byte
	var key struct {
		Repository string `json:"repository"`
		Issue      int    `json:"issueNumber"`
		Generation int64  `json:"generation"`
	}
	if row.Scan(&payload) != nil || json.Unmarshal(payload, &key) != nil || key.Issue < 1 || key.Generation < 1 || LockRepositoryLane(ctx, tx, key.Repository) != nil {
		return ErrExecution
	}
	var stopped bool
	if tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM intake_lane_reservations
 WHERE repository=$1 AND issue_number=$2 AND generation=$3 AND (fenced OR drift))`, key.Repository, key.Issue, key.Generation).Scan(&stopped) != nil || stopped {
		return ErrExecution
	}
	return nil
}
