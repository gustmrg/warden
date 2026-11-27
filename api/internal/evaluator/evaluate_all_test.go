package evaluator

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestEvaluateEachContinuesAfterProjectFailure(t *testing.T) {
	ids := []uuid.UUID{uuid.New(), uuid.New(), uuid.New()}
	failing := ids[1]

	var attempted []uuid.UUID
	results, err := evaluateEach(context.Background(), ids, func(_ context.Context, id uuid.UUID) (EvaluationResult, error) {
		attempted = append(attempted, id)
		if id == failing {
			return EvaluationResult{}, errors.New("osv: 503")
		}
		return EvaluationResult{ProjectID: id}, nil
	})

	if len(attempted) != len(ids) {
		t.Fatalf("expected every project to be attempted, got %d of %d", len(attempted), len(ids))
	}
	if len(results) != 2 || results[0].ProjectID != ids[0] || results[1].ProjectID != ids[2] {
		t.Fatalf("expected results for the healthy projects, got %+v", results)
	}
	if err == nil || !strings.Contains(err.Error(), failing.String()) {
		t.Fatalf("expected error naming the failing project, got %v", err)
	}
}

func TestEvaluateEachStopsWhenContextIsCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	_, err := evaluateEach(ctx, []uuid.UUID{uuid.New(), uuid.New()}, func(context.Context, uuid.UUID) (EvaluationResult, error) {
		calls++
		cancel()
		return EvaluationResult{}, nil
	})

	if calls != 1 || !errors.Is(err, context.Canceled) {
		t.Fatalf("expected to stop after cancellation, got calls=%d err=%v", calls, err)
	}
}
