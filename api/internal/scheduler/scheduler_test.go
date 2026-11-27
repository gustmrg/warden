package scheduler

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/google/uuid"

	"warden/api/internal/evaluator"
	"warden/api/internal/ingest"
	"warden/api/internal/pull"
)

type fakeCollector struct {
	results []pull.CollectResult
	err     error
}

func (f *fakeCollector) CollectPullProjects(context.Context) ([]pull.CollectResult, error) {
	return f.results, f.err
}

type fakeEvaluator struct {
	calls chan map[uuid.UUID]struct{}
}

func (f *fakeEvaluator) EvaluateAllProjects(_ context.Context, skip map[uuid.UUID]struct{}) ([]evaluator.EvaluationResult, error) {
	f.calls <- skip
	return nil, nil
}

func newTestScheduler(c *fakeCollector, e *fakeEvaluator, interval time.Duration) *Scheduler {
	return New(c, e, func() {}, interval, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func TestRunCycleEvaluatesWhenPullCollectionFails(t *testing.T) {
	collectedID := uuid.New()
	collector := &fakeCollector{
		results: []pull.CollectResult{{OK: true, ProjectID: collectedID, Result: ingest.StoreResult{}}},
		err:     errors.New("list pull projects: connection reset"),
	}
	eval := &fakeEvaluator{calls: make(chan map[uuid.UUID]struct{}, 1)}

	newTestScheduler(collector, eval, time.Hour).RunCycle(context.Background())

	select {
	case skip := <-eval.calls:
		if _, ok := skip[collectedID]; !ok {
			t.Fatalf("expected project re-evaluated by partial collection to be skipped, got %v", skip)
		}
	default:
		t.Fatal("expected re-evaluation to run after pull collection failed")
	}
}

func TestRunStartsWithImmediateCycle(t *testing.T) {
	eval := &fakeEvaluator{calls: make(chan map[uuid.UUID]struct{}, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		newTestScheduler(&fakeCollector{}, eval, 24*time.Hour).Run(ctx)
		close(done)
	}()

	<-eval.calls
	cancel()
	<-done
}
