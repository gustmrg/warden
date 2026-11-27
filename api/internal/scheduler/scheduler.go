package scheduler

import (
	"context"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"warden/api/internal/evaluator"
	"warden/api/internal/pull"
)

type pullCollector interface {
	CollectPullProjects(ctx context.Context) ([]pull.CollectResult, error)
}

type projectEvaluator interface {
	EvaluateAllProjects(ctx context.Context, skip map[uuid.UUID]struct{}) ([]evaluator.EvaluationResult, error)
}

// Scheduler periodically collects pull projects and re-evaluates every saved inventory,
// so push projects whose dependencies never change still pick up newly published advisories.
type Scheduler struct {
	collector pullCollector
	evaluator projectEvaluator
	notify    func()
	interval  time.Duration
	logger    *slog.Logger
}

func New(collector pullCollector, eval projectEvaluator, notify func(), interval time.Duration, logger *slog.Logger) *Scheduler {
	return &Scheduler{collector: collector, evaluator: eval, notify: notify, interval: interval, logger: logger}
}

// Run executes one cycle immediately, then one per interval until ctx is canceled.
func (s *Scheduler) Run(ctx context.Context) {
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	for {
		s.RunCycle(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Scheduler) RunCycle(ctx context.Context) {
	s.logger.Info("Running scheduled pull collection and vulnerability re-evaluation")

	collected, err := s.collector.CollectPullProjects(ctx)
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		s.logger.Error("Scheduled pull collection failed; re-evaluating saved inventories anyway", "error", err)
	}

	evaluated := make(map[uuid.UUID]struct{})
	for _, c := range collected {
		if !c.OK {
			s.logger.Warn("Pull collection failed", "projectId", c.ProjectID, "error", c.Error)
			continue
		}
		if !c.Result.Deduplicated {
			evaluated[c.ProjectID] = struct{}{}
		}
	}

	results, err := s.evaluator.EvaluateAllProjects(ctx, evaluated)
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		s.logger.Error("Scheduled re-evaluation failed", "evaluatedProjects", len(results), "error", err)
	}
	if err == nil || len(results) > 0 {
		s.notify()
	}
}
