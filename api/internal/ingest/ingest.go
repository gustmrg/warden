package ingest

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"warden/api/internal/alerts"
	"warden/api/internal/evaluator"
	"warden/api/internal/sbom"
	"warden/api/internal/store"
	"warden/api/internal/store/sqlc"
)

type StoreResult struct {
	Deduplicated    bool                        `json:"deduplicated"`
	SnapshotID      uuid.UUID                   `json:"snapshotId"`
	ProjectID       *uuid.UUID                  `json:"projectId,omitempty"`
	ComponentsCount *int                        `json:"componentsCount,omitempty"`
	Evaluation      *evaluator.EvaluationResult `json:"evaluation,omitempty"`
}

type Service struct {
	store     *store.Store
	evaluator *evaluator.Service
	alerts    *alerts.Service
}

func NewService(st *store.Store, eval *evaluator.Service, alertSvc *alerts.Service) *Service {
	return &Service{store: st, evaluator: eval, alerts: alertSvc}
}

func (s *Service) StoreInventory(
	ctx context.Context,
	projectID uuid.UUID,
	organizationID uuid.UUID,
	components []sbom.Component,
	commitSHA string,
	format sbom.Format,
) (StoreResult, error) {
	contentHash := sbom.HashComponents(components)

	prevSnap, err := s.store.Queries.GetLatestSnapshotByProject(ctx, projectID)
	hasPrevious := true
	if errors.Is(err, pgx.ErrNoRows) {
		hasPrevious = false
	} else if err != nil {
		return StoreResult{}, err
	}

	if hasPrevious && prevSnap.ContentHash == contentHash {
		pid := projectID
		return StoreResult{
			Deduplicated: true,
			SnapshotID:   prevSnap.ID,
			ProjectID:    &pid,
		}, nil
	}

	if len(commitSHA) > 64 {
		commitSHA = commitSHA[:64]
	}

	createdSnap, err := s.store.Queries.CreateSnapshot(ctx, sqlc.CreateSnapshotParams{
		OrganizationID: organizationID,
		ProjectID:      projectID,
		CommitSha:      commitSHA,
		ContentHash:    contentHash,
		Source:         string(format),
	})
	if err != nil {
		return StoreResult{}, err
	}

	if len(components) > 0 {
		// Deduplica PURLs para evitar conflito duplo no mesmo ON CONFLICT DO UPDATE.
		type uniquePkg struct {
			purl      string
			ecosystem string
			name      string
			version   string
		}
		seenPURL := make(map[string]struct{}, len(components))
		uniquePkgs := make([]uniquePkg, 0, len(components))
		for _, c := range components {
			if _, ok := seenPURL[c.PURL]; ok {
				continue
			}
			seenPURL[c.PURL] = struct{}{}
			uniquePkgs = append(uniquePkgs, uniquePkg{
				purl:      c.PURL,
				ecosystem: c.Ecosystem,
				name:      c.Name,
				version:   c.Version,
			})
		}

		purls := make([]string, len(uniquePkgs))
		ecosystems := make([]string, len(uniquePkgs))
		names := make([]string, len(uniquePkgs))
		versions := make([]string, len(uniquePkgs))
		for i, u := range uniquePkgs {
			purls[i] = u.purl
			ecosystems[i] = u.ecosystem
			names[i] = u.name
			versions[i] = u.version
		}

		savedPkgs, err := s.store.Queries.UpsertPackageVersionsBatch(ctx, sqlc.UpsertPackageVersionsBatchParams{
			Purls:      purls,
			Ecosystems: ecosystems,
			Names:      names,
			Versions:   versions,
		})
		if err != nil {
			return StoreResult{}, err
		}

		idByPURL := make(map[string]uuid.UUID, len(savedPkgs))
		for _, p := range savedPkgs {
			idByPURL[p.Purl] = p.ID
		}

		pkgIDs := make([]uuid.UUID, 0, len(components))
		isDirects := make([]bool, 0, len(components))
		isDevs := make([]bool, 0, len(components))
		manifests := make([]string, 0, len(components))
		intros := make([]string, 0, len(components))

		for _, c := range components {
			pkgID, ok := idByPURL[c.PURL]
			if !ok {
				continue
			}
			pkgIDs = append(pkgIDs, pkgID)
			isDirects = append(isDirects, c.IsDirect)
			isDevs = append(isDevs, c.IsDev)
			manifests = append(manifests, c.ManifestPath)
			if c.IntroducedBy != nil {
				intros = append(intros, *c.IntroducedBy)
			} else {
				intros = append(intros, "")
			}
		}

		if len(pkgIDs) > 0 {
			if err := s.store.Queries.InsertSnapshotComponentsBatch(ctx, sqlc.InsertSnapshotComponentsBatchParams{
				SnapshotID:        createdSnap.ID,
				PackageVersionIds: pkgIDs,
				IsDirects:         isDirects,
				IsDevs:            isDevs,
				ManifestPaths:     manifests,
				IntroducedBys:     intros,
			}); err != nil {
				return StoreResult{}, err
			}
		}
	}

	eval, err := s.evaluator.EvaluateProject(ctx, projectID, evaluator.EvaluateOptions{
		IsOnboarding: !hasPrevious,
	})
	if err != nil {
		return StoreResult{}, err
	}

	count := len(components)
	return StoreResult{
		Deduplicated:    false,
		SnapshotID:      createdSnap.ID,
		ComponentsCount: &count,
		Evaluation:      &eval,
	}, nil
}
