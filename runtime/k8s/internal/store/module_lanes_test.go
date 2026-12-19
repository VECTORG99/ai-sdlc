package store

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"time"
)

func TestModuleLaneReservations(t *testing.T) {
	f := newReadinessFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	repo := f.repository
	exec := func(stmt string, args ...any) {
		t.Helper()
		if _, err := f.admin.Pool.ExecContext(ctx, stmt, args...); err != nil {
			t.Fatal(err)
		}
	}
	for i, m := range []string{"heroes", "villains", "heroes", "fights", ""} {
		n := i + 1
		f.observeIntake(n, rev('a'), 1)
		var event string
		if err := f.admin.Pool.QueryRowContext(ctx, `SELECT event_id FROM intake_revisions WHERE repository=$1 AND issue_number=$2 AND generation=1`, repo, n).Scan(&event); err != nil {
			t.Fatal(err)
		}
		if err := UpsertAdmission(ctx, f.recorder.Pool, AdmissionRecord{Repository: repo, IssueNumber: n, IssueRevision: rev('a') + ":1", Decision: "accepted", Risk: "low", PolicyVersion: "1.0.0", CorrelationID: event, LaneModule: m}); err != nil {
			t.Fatal(err)
		}
		exec(`UPDATE intake_revisions SET payload=$3 WHERE repository=$1 AND issue_number=$2`, repo, n, []byte(fmt.Sprintf(`{"eligible":true,"admissionOnly":true,"authorityRevision":"%s"}`, rev('b'))))
	}
	type result struct {
		block  int
		module string
		err    error
	}
	attempt := func(n, limit int, commit bool) result {
		var r result
		r.err = f.intake.WithTx(ctx, func(tx *sql.Tx) error {
			if err := LockRepositoryLane(ctx, tx, repo); err != nil {
				return err
			}
			var err error
			r.block, r.module, err = dispatchLane(ctx, tx, LaneQuery{repo, n, rev('b')}, 1, limit)
			if err != nil || r.block != 0 || !commit {
				return err
			}
			if _, err = tx.ExecContext(ctx, `INSERT INTO intake_revisions(repository,issue_number,revision,generation,config_digest,event_id,payload) VALUES($1,$2,$3,2,'c',$4,$5)`, repo, n, rev('a'), NewID(), []byte(fmt.Sprintf(`{"eligible":true,"authorityRevision":"%s"}`, rev('b')))); err != nil {
				return err
			}
			if err = ReserveLane(ctx, tx, repo, n, 2, r.module); err != nil {
				return err
			}
			_, err = tx.ExecContext(ctx, `UPDATE intake_heads SET generation=2 WHERE repository=$1 AND issue_number=$2`, repo, n)
			return err
		})
		return r
	}
	check := func(n, limit, block int, module string, commit bool) {
		t.Helper()
		if r := attempt(n, limit, commit); r.err != nil || r.block != block || r.module != module {
			t.Fatalf("issue %d: %+v", n, r)
		}
	}
	// A busy revision with no reservation predates the upgrade.
	exec(`UPDATE intake_revisions SET payload=$2 WHERE repository=$1 AND issue_number=5`, repo, []byte(fmt.Sprintf(`{"eligible":true,"authorityRevision":"%s"}`, rev('b'))))
	check(2, 2, 5, "villains", false)
	exec(`UPDATE intake_revisions SET payload=$2 WHERE repository=$1 AND issue_number=5`, repo, []byte(fmt.Sprintf(`{"eligible":true,"admissionOnly":true,"authorityRevision":"%s"}`, rev('b'))))
	check(1, 1, 0, "", false)
	check(1, 2, 0, "heroes", true)
	check(2, 1, 1, "", false)
	exec(`REVOKE SELECT(lane_module) ON admissions FROM aisdlc_intake`)
	check(2, 2, 1, "", false)
	exec(`GRANT SELECT(lane_module) ON admissions TO aisdlc_intake`)
	check(3, 2, 1, "heroes", false)
	check(5, 2, 1, "", false)
	// Changing admission cannot change a running reservation.
	exec(`UPDATE admissions SET lane_module='other' WHERE repository=$1 AND issue_number=1`, repo)
	check(3, 2, 1, "heroes", false)
	if _, err := f.intake.Pool.ExecContext(ctx, `UPDATE intake_lane_reservations SET module=NULL WHERE repository=$1`, repo); err == nil {
		t.Fatal("mutable reservation")
	}
	exec(`INSERT INTO intake_lane_holds(repository,issue_number,blocking_issue) VALUES($1,5,1)`, repo)
	check(2, 2, 5, "villains", false)
	exec(`UPDATE intake_lane_holds SET released_at=clock_timestamp() WHERE repository=$1`, repo)
	// Two disjoint contenders for the last slot. Count actual commits.
	done := make(chan result, 2)
	for _, n := range []int{2, 4} {
		go func() { done <- attempt(n, 2, true) }()
	}
	won := 0
	for range 2 {
		select {
		case r := <-done:
			if r.err != nil {
				t.Fatal(r.err)
			}
			if r.block == 0 {
				won++
			}
		case <-time.After(5 * time.Second):
			t.Fatal("reservation wait")
		}
	}
	if won != 1 {
		t.Fatal("winners", won)
	}
	count := func(want int) {
		t.Helper()
		var n int
		if err := f.admin.Pool.QueryRowContext(ctx, `SELECT count(*) FROM intake_lane_reservations WHERE repository=$1 AND NOT fenced`, repo).Scan(&n); err != nil || n != want {
			t.Fatal("open reservations", n, err)
		}
	}
	count(2)
	exec(`UPDATE intake_revisions SET observed_at=now()-interval '1 day' WHERE repository=$1 AND generation=2`, repo)
	check(3, 2, 0, "heroes", true)
	count(1)
	// Rewinding time must never restore the expired owners' authority.
	exec(`UPDATE intake_revisions SET observed_at=now()+interval '1 hour' WHERE repository=$1`, repo)
	if _, err := f.intake.Pool.ExecContext(ctx, `UPDATE intake_lane_reservations SET fenced=false WHERE repository=$1 AND fenced`, repo); err == nil {
		t.Fatal("reopened fence")
	}
	count(1)
}
