package update

import (
	"context"
	"testing"
	"time"

	"github.com/aditya9277/amipatched/internal/model"
	"github.com/aditya9277/amipatched/internal/store"
)

// An undo plan split into a low-risk and a high-risk batch must be able to run
// both batches, while repeating a batch or undoing again with a new plan is refused.
func TestRefuseDoubleUndoAllowsLaterBatches(t *testing.T) {
	st, err := store.OpenMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	batch1 := &model.Change{ID: "ch_b1", PlanID: "pl_undo", UndoOf: "ch_orig", Status: model.ChangeUndone,
		StartedAt: time.Now(), Steps: []model.StepResult{{StepID: "patch", OK: true}}}
	if err := st.PutChange(ctx, batch1); err != nil {
		t.Fatal(err)
	}
	if err := refuseDoubleUndo(ctx, st, "ch_orig", "pl_undo", []string{"major"}); err != nil {
		t.Fatalf("second batch of the same undo plan was refused: %v", err)
	}
	if err := refuseDoubleUndo(ctx, st, "ch_orig", "pl_undo", []string{"patch"}); err == nil {
		t.Fatal("re-running an already undone batch must be refused")
	}
	if err := refuseDoubleUndo(ctx, st, "ch_orig", "pl_other", []string{"major"}); err == nil {
		t.Fatal("a new undo plan for an undone change must be refused")
	}
	if err := refuseDoubleUndo(ctx, st, "ch_orig", "", nil); err == nil {
		t.Fatal("planning a second undo must be refused")
	}
}
