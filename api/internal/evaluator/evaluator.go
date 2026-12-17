package evaluator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"golang.org/x/sync/errgroup"

	"warden/api/internal/alerts"
	"warden/api/internal/sbom"
	"warden/api/internal/sources"
	"warden/api/internal/store"
	"warden/api/internal/store/sqlc"
)

const osvConcurrency = 6

type EvaluationResult struct {
	ProjectID              uuid.UUID `json:"projectId"`
	ProjectName            string    `json:"projectName"`
	EvaluatedPackages      int       `json:"evaluatedPackages"`
	IgnoredPrivatePackages int       `json:"ignoredPrivatePackages"`
	AdvisoriesSynced       int       `json:"advisoriesSynced"`
	FindingsOpened         int       `json:"findingsOpened"`
	FindingsResolved       int       `json:"findingsResolved"`
	FindingsReopened       int       `json:"findingsReopened"`
	FindingsWithdrawn      int       `json:"findingsWithdrawn"`
}

type EvaluateOptions struct {
	IsOnboarding bool
	KEVSet       map[string]struct{}
}

type Service struct {
	store  *store.Store
	osv    *sources.OSVClient
	kev    *sources.KEVClient
	epss   *sources.EPSSClient
	nvd    *sources.NVDClient
	alerts *alerts.Service
}

func NewService(
	st *store.Store,
	osv *sources.OSVClient,
	kev *sources.KEVClient,
	epss *sources.EPSSClient,
	nvd *sources.NVDClient,
	alertSvc *alerts.Service,
) *Service {
	return &Service{
		store:  st,
		osv:    osv,
		kev:    kev,
		epss:   epss,
		nvd:    nvd,
		alerts: alertSvc,
	}
}

func (s *Service) upsertSourceSync(ctx context.Context, source string, cursor *string) error {
	return s.store.Queries.UpsertSourceSync(ctx, sqlc.UpsertSourceSyncParams{
		Source:       source,
		LastSyncedAt: time.Now().UTC(),
		Cursor:       cursor,
	})
}

func parseTimePtr(raw string) *time.Time {
	if raw == "" {
		return nil
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return &t
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return &t
	}
	return nil
}

func parseTimeOrNow(raw string) time.Time {
	if t := parseTimePtr(raw); t != nil {
		return *t
	}
	return time.Now().UTC()
}

func float64ToFloat32Ptr(v *float64) *float32 {
	if v == nil {
		return nil
	}
	f := float32(*v)
	return &f
}

func float32ToFloat64Ptr(v *float32) *float64 {
	if v == nil {
		return nil
	}
	f := float64(*v)
	return &f
}

func (s *Service) EvaluateProject(ctx context.Context, projectID uuid.UUID, opts EvaluateOptions) (EvaluationResult, error) {
	proj, err := s.store.Queries.GetProjectByID(ctx, projectID)
	if err != nil {
		return EvaluationResult{}, fmt.Errorf("project not found (%s): %w", projectID, err)
	}

	var orgPolicy *SLAPolicy
	if org, err := s.store.Queries.GetOrganizationByID(ctx, proj.OrganizationID); err == nil && len(org.DefaultSlaDaysJson) > 0 {
		var p SLAPolicy
		if json.Unmarshal(org.DefaultSlaDaysJson, &p) == nil {
			orgPolicy = &p
		}
	}

	latestSnap, err := s.store.Queries.GetLatestSnapshotByProject(ctx, projectID)
	if errors.Is(err, pgx.ErrNoRows) {
		return EvaluationResult{ProjectID: projectID, ProjectName: proj.Name}, nil
	}
	if err != nil {
		return EvaluationResult{}, err
	}

	components, err := s.store.Queries.ListSnapshotComponentsWithPackage(ctx, latestSnap.ID)
	if err != nil {
		return EvaluationResult{}, err
	}

	// 1. Deduplicate by packageVersionId, keeping the conservative state (isDev=false if it appears in prod)
	type pkgEntry struct {
		id        uuid.UUID
		purl      string
		ecosystem string
		name      string
		version   string
		isDev     bool
	}
	pkgMap := make(map[uuid.UUID]*pkgEntry, len(components))
	for _, row := range components {
		if existing, ok := pkgMap[row.PackageVersionID]; ok {
			existing.isDev = existing.isDev && row.IsDev
		} else {
			pkgMap[row.PackageVersionID] = &pkgEntry{
				id:        row.PackageVersionID,
				purl:      row.Purl,
				ecosystem: row.Ecosystem,
				name:      row.Name,
				version:   row.Version,
				isDev:     row.IsDev,
			}
		}
	}

	// 2. Filter out private packages before querying external APIs
	queryable := make([]sources.OSVQueryPackage, 0, len(pkgMap))
	ignoredPrivate := 0
	for _, entry := range pkgMap {
		if sbom.MatchesPrivatePattern(entry.name, proj.PrivatePackagePatterns) {
			ignoredPrivate++
			continue
		}
		queryable = append(queryable, sources.OSVQueryPackage{
			PackageVersionID: entry.id.String(),
			PURL:             entry.purl,
			Ecosystem:        entry.ecosystem,
			Name:             entry.name,
			Version:          entry.version,
		})
	}

	// 3. Query OSV in batch
	osvMatches, err := s.osv.QueryBatch(ctx, queryable)
	if err != nil {
		return EvaluationResult{}, err
	}
	if err := s.upsertSourceSync(ctx, "osv", nil); err != nil {
		return EvaluationResult{}, err
	}

	vulnIDSet := make(map[string]struct{})
	for _, list := range osvMatches {
		for _, m := range list {
			vulnIDSet[m.ID] = struct{}{}
		}
	}
	vulnIDs := make([]string, 0, len(vulnIDSet))
	for id := range vulnIDSet {
		vulnIDs = append(vulnIDs, id)
	}

	// 4. Fetch OSV details concurrently (bounded errgroup)
	type osvFetched struct {
		detail sources.OSVVulnDetail
		raw    json.RawMessage
	}
	vulnDetailsByID := make(map[string]osvFetched, len(vulnIDs))
	if len(vulnIDs) > 0 {
		var mu sync.Mutex
		g, gctx := errgroup.WithContext(ctx)
		g.SetLimit(osvConcurrency)
		for _, id := range vulnIDs {
			id := id
			g.Go(func() error {
				detail, raw, err := s.osv.FetchVuln(gctx, id)
				if err != nil {
					return err
				}
				mu.Lock()
				vulnDetailsByID[detail.ID] = osvFetched{detail: detail, raw: raw}
				mu.Unlock()
				return nil
			})
		}
		if err := g.Wait(); err != nil {
			return EvaluationResult{}, err
		}
	}

	// 5. CISA KEV + EPSS enrichment
	kevSet := opts.KEVSet
	if kevSet == nil && len(vulnIDs) > 0 {
		fetchedKev, version, err := s.kev.Fetch(ctx)
		if err != nil {
			return EvaluationResult{}, err
		}
		kevSet = fetchedKev
		if err := s.upsertSourceSync(ctx, "cisa_kev", version); err != nil {
			return EvaluationResult{}, err
		}
	}

	allCVESet := make(map[string]struct{})
	canonicalByOSVID := make(map[string]sources.CanonicalResolution, len(vulnDetailsByID))
	for osvID, item := range vulnDetailsByID {
		resolved := sources.ResolveCanonicalID(item.detail.ID, item.detail.Aliases)
		canonicalByOSVID[osvID] = resolved
		for _, cve := range resolved.CVEs {
			allCVESet[cve] = struct{}{}
		}
	}

	allCVEs := make([]string, 0, len(allCVESet))
	for cve := range allCVESet {
		allCVEs = append(allCVEs, cve)
	}
	epssMap := make(map[string]float64)
	if len(allCVEs) > 0 {
		epssMap, err = s.epss.FetchScores(ctx, allCVEs)
		if err != nil {
			return EvaluationResult{}, err
		}
		if err := s.upsertSourceSync(ctx, "epss", nil); err != nil {
			return EvaluationResult{}, err
		}
	}

	// 6. Group by canonicalId and resolve severity (OSV -> GHSA/CVE aliases -> database -> NVD)
	groupedByCanonical := make(map[string][]osvFetched)
	for osvID, item := range vulnDetailsByID {
		cid := canonicalByOSVID[osvID].CanonicalID
		groupedByCanonical[cid] = append(groupedByCanonical[cid], item)
	}

	severityAliasIDs := make(map[string]struct{})
	for _, items := range groupedByCanonical {
		rated := false
		fetchedIDs := make(map[string]struct{}, len(items))
		for _, it := range items {
			fetchedIDs[it.detail.ID] = struct{}{}
			if sources.ExtractSeverityAndCVSS(it.detail).Severity != sources.SeverityUnknown {
				rated = true
			}
		}
		if rated {
			continue
		}
		for _, it := range items {
			for _, alias := range it.detail.Aliases {
				if _, already := fetchedIDs[alias]; already {
					continue
				}
				if strings.HasPrefix(alias, "GHSA-") || strings.HasPrefix(alias, "CVE-") {
					severityAliasIDs[alias] = struct{}{}
				}
			}
		}
	}

	severityAliasDetails := make(map[string]sources.OSVVulnDetail)
	if len(severityAliasIDs) > 0 {
		var mu sync.Mutex
		g, gctx := errgroup.WithContext(ctx)
		g.SetLimit(osvConcurrency)
		for aliasID := range severityAliasIDs {
			aliasID := aliasID
			g.Go(func() error {
				detail, _, err := s.osv.FetchVuln(gctx, aliasID)
				if err == nil {
					mu.Lock()
					severityAliasDetails[aliasID] = detail
					mu.Unlock()
				}
				return nil
			})
		}
		_ = g.Wait()
	}

	severityByCanonical := make(map[string]sources.SeverityInfo)
	for cid, items := range groupedByCanonical {
		sorted := make([]osvFetched, len(items))
		copy(sorted, items)
		sort.Slice(sorted, func(i, j int) bool {
			return parseTimeOrNow(sorted[i].detail.Modified).After(parseTimeOrNow(sorted[j].detail.Modified))
		})
		candidates := make([]sources.OSVVulnDetail, 0, len(sorted))
		for _, it := range sorted {
			candidates = append(candidates, it.detail)
		}
		for _, it := range sorted {
			if d, ok := severityAliasDetails[it.detail.ID]; ok {
				candidates = append(candidates, d)
			}
			for _, alias := range it.detail.Aliases {
				if d, ok := severityAliasDetails[alias]; ok {
					candidates = append(candidates, d)
				}
			}
		}
		for _, cand := range candidates {
			info := sources.ExtractSeverityAndCVSS(cand)
			if info.Severity != sources.SeverityUnknown {
				severityByCanonical[cid] = info
				break
			}
		}
	}

	unrated := make([]string, 0)
	for cid := range groupedByCanonical {
		if _, ok := severityByCanonical[cid]; !ok {
			unrated = append(unrated, cid)
		}
	}
	if len(unrated) > 0 {
		stored, err := s.store.Queries.ListRatedAdvisoriesByCanonicalIDs(ctx, unrated)
		if err != nil {
			return EvaluationResult{}, err
		}
		for _, row := range stored {
			severityByCanonical[row.CanonicalID] = sources.SeverityInfo{
				CVSSVector: row.CvssVector,
				CVSSScore:  float32ToFloat64Ptr(row.CvssScore),
				Severity:   sources.Severity(row.Severity),
			}
		}

		nvdUsed := false
		for _, cid := range unrated {
			if _, ok := severityByCanonical[cid]; ok {
				continue
			}
			cveSet := make(map[string]struct{})
			for _, it := range groupedByCanonical[cid] {
				if strings.HasPrefix(it.detail.ID, "CVE-") {
					cveSet[it.detail.ID] = struct{}{}
				}
				for _, a := range it.detail.Aliases {
					if strings.HasPrefix(a, "CVE-") {
						cveSet[a] = struct{}{}
					}
				}
			}
			for cve := range cveSet {
				nvdInfo := s.nvd.FetchCVSS(ctx, cve)
				nvdUsed = true
				if nvdInfo != nil {
					severityByCanonical[cid] = *nvdInfo
					break
				}
			}
		}
		if nvdUsed {
			_ = s.upsertSourceSync(ctx, "nvd", nil)
		}
	}

	// Upsert into `advisory`
	advisoryByCanonical := make(map[string]sqlc.UpsertAdvisoryRow, len(groupedByCanonical))
	licenseCC := "CC-BY-4.0"
	for cid, items := range groupedByCanonical {
		sort.Slice(items, func(i, j int) bool {
			return parseTimeOrNow(items[i].detail.Modified).After(parseTimeOrNow(items[j].detail.Modified))
		})
		primary := items[0]

		aliasSet := make(map[string]struct{})
		for _, it := range items {
			aliasSet[it.detail.ID] = struct{}{}
			for _, a := range it.detail.Aliases {
				if a != "" {
					aliasSet[a] = struct{}{}
				}
			}
		}
		mergedAliases := make([]string, 0, len(aliasSet))
		var cves []string
		for a := range aliasSet {
			mergedAliases = append(mergedAliases, a)
			if strings.HasPrefix(a, "CVE-") {
				cves = append(cves, a)
			}
		}
		sort.Strings(mergedAliases)

		inKEV := false
		var bestEPSS *float64
		for _, cve := range cves {
			upper := strings.ToUpper(cve)
			if _, ok := kevSet[upper]; ok {
				inKEV = true
			}
			if score, ok := epssMap[upper]; ok {
				if bestEPSS == nil || score > *bestEPSS {
					v := score
					bestEPSS = &v
				}
			}
		}

		sevInfo, ok := severityByCanonical[cid]
		if !ok {
			sevInfo = sources.ExtractSeverityAndCVSS(primary.detail)
		}

		title := primary.detail.Summary
		if title == "" {
			title = primary.detail.ID
		}
		summary := primary.detail.Details
		if summary == "" {
			summary = primary.detail.Summary
		}
		srcURL := sources.ExtractSourceURL(primary.detail)

		saved, err := s.store.Queries.UpsertAdvisory(ctx, sqlc.UpsertAdvisoryParams{
			CanonicalID: cid,
			Aliases:     mergedAliases,
			Title:       title,
			Summary:     summary,
			Severity:    sqlc.Severity(sevInfo.Severity),
			CvssVector:  sevInfo.CVSSVector,
			CvssScore:   float64ToFloat32Ptr(sevInfo.CVSSScore),
			Epss:        float64ToFloat32Ptr(bestEPSS),
			InKev:       inKEV,
			PublishedAt: parseTimePtr(primary.detail.Published),
			ModifiedAt:  parseTimeOrNow(primary.detail.Modified),
			WithdrawnAt: parseTimePtr(primary.detail.Withdrawn),
			Source:      "osv",
			SourceUrl:   &srcURL,
			License:     &licenseCC,
			Raw:         primary.raw,
		})
		if err != nil {
			return EvaluationResult{}, err
		}
		advisoryByCanonical[cid] = saved
	}

	// 7. Batch upsert into `package_advisory` and build the map of active findings
	type activeMatch struct {
		packageKey       string
		packageVersionID uuid.UUID
		pkg              *pkgEntry
		adv              sqlc.UpsertAdvisoryRow
		fixedVersion     *string
	}
	activeMatches := make(map[string]activeMatch)

	type pkgAdvKey struct {
		pkgID uuid.UUID
		advID uuid.UUID
	}
	pkgAdvDedup := make(map[pkgAdvKey]*string)

	for pkgIDStr, matches := range osvMatches {
		pkgID, err := uuid.Parse(pkgIDStr)
		if err != nil {
			continue
		}
		entry, ok := pkgMap[pkgID]
		if !ok {
			continue
		}
		for _, m := range matches {
			fetched, okD := vulnDetailsByID[m.ID]
			resolved, okR := canonicalByOSVID[m.ID]
			if !okD || !okR {
				continue
			}
			adv, okA := advisoryByCanonical[resolved.CanonicalID]
			if !okA {
				continue
			}
			fixedVersion := sources.ExtractFixedVersion(fetched.detail, entry.ecosystem, entry.name, entry.version)
			pkgAdvDedup[pkgAdvKey{pkgID: pkgID, advID: adv.ID}] = fixedVersion

			packageKey := entry.ecosystem + ":" + entry.name
			findingKey := packageKey + "::" + adv.CanonicalID
			if _, exists := activeMatches[findingKey]; !exists {
				activeMatches[findingKey] = activeMatch{
					packageKey:       packageKey,
					packageVersionID: pkgID,
					pkg:              entry,
					adv:              adv,
					fixedVersion:     fixedVersion,
				}
			}
		}
	}

	if len(pkgAdvDedup) > 0 {
		pkgIDs := make([]uuid.UUID, 0, len(pkgAdvDedup))
		advIDs := make([]uuid.UUID, 0, len(pkgAdvDedup))
		fixeds := make([]string, 0, len(pkgAdvDedup))
		for k, fix := range pkgAdvDedup {
			pkgIDs = append(pkgIDs, k.pkgID)
			advIDs = append(advIDs, k.advID)
			if fix != nil {
				fixeds = append(fixeds, *fix)
			} else {
				fixeds = append(fixeds, "")
			}
		}
		if err := s.store.Queries.UpsertPackageAdvisoriesBatch(ctx, sqlc.UpsertPackageAdvisoriesBatchParams{
			PackageVersionIds: pkgIDs,
			AdvisoryIds:       advIDs,
			FixedVersions:     fixeds,
		}); err != nil {
			return EvaluationResult{}, err
		}
	}

	// 8. Transactional reconciliation with a project lock
	var result EvaluationResult
	err = s.store.WithTx(ctx, func(q *sqlc.Queries) error {
		if _, err := q.LockProjectForUpdate(ctx, projectID); err != nil {
			return err
		}

		existingFindings, err := q.ListFindingsByProject(ctx, projectID)
		if err != nil {
			return err
		}
		existingByKey := make(map[string]sqlc.Finding, len(existingFindings))
		for _, f := range existingFindings {
			existingByKey[f.PackageKey+"::"+f.CanonicalAdvisoryID] = f
		}

		now := time.Now().UTC()
		var opened, resolvedCount, reopened, withdrawn int
		newFindings := make([]alerts.AlertFinding, 0)
		var openCounts alerts.SeverityCounts

		statusPtr := func(st sqlc.FindingStatus) *sqlc.FindingStatus { return &st }
		strPtr := func(s string) *string { return &s }

		for key, match := range activeMatches {
			existing, hasExisting := existingByKey[key]
			isWithdrawn := match.adv.WithdrawnAt != nil

			if !hasExisting {
				if isWithdrawn {
					continue
				}
				dueAt := ComputeDueAt(now, match.adv.InKev, sources.Severity(match.adv.Severity), match.pkg.isDev, orgPolicy)
				findingID, err := q.CreateFinding(ctx, sqlc.CreateFindingParams{
					OrganizationID:      proj.OrganizationID,
					ProjectID:           projectID,
					PackageKey:          match.packageKey,
					PackageVersionID:    match.packageVersionID,
					CanonicalAdvisoryID: match.adv.CanonicalID,
					AdvisoryID:          match.adv.ID,
					FirstSeenAt:         now,
					DueAt:               dueAt,
					KevSeen:             match.adv.InKev,
					EpssBaseline:        match.adv.Epss,
					FixedVersionSeen:    normalizeFixedVersion(match.fixedVersion),
				})
				if err != nil {
					return err
				}
				if err := q.CreateFindingEvent(ctx, sqlc.CreateFindingEventParams{
					OrganizationID: proj.OrganizationID,
					FindingID:      findingID,
					EventType:      "opened",
					ToStatus:       statusPtr(sqlc.FindingStatusOpen),
					Note:           strPtr(fmt.Sprintf("Detected in %s@%s", match.pkg.name, match.pkg.version)),
				}); err != nil {
					return err
				}
				opened++
				newFindings = append(newFindings, alerts.AlertFinding{
					FindingID:    findingID.String(),
					CanonicalID:  match.adv.CanonicalID,
					PackageName:  match.pkg.name,
					Version:      match.pkg.version,
					FixedVersion: match.fixedVersion,
					Severity:     sources.Severity(match.adv.Severity),
					InKEV:        match.adv.InKev,
					IsDev:        match.pkg.isDev,
				})
			} else {
				if isWithdrawn && existing.Status != sqlc.FindingStatusWithdrawn {
					if err := q.UpdateFindingStatusAndPackage(ctx, sqlc.UpdateFindingStatusAndPackageParams{
						ID:               existing.ID,
						Status:           sqlc.FindingStatusWithdrawn,
						PackageVersionID: match.packageVersionID,
					}); err != nil {
						return err
					}
					if err := q.CreateFindingEvent(ctx, sqlc.CreateFindingEventParams{
						OrganizationID: proj.OrganizationID,
						FindingID:      existing.ID,
						EventType:      "withdrawn",
						FromStatus:     statusPtr(existing.Status),
						ToStatus:       statusPtr(sqlc.FindingStatusWithdrawn),
						Note:           strPtr("Advisory withdrawn by the source (OSV)."),
					}); err != nil {
						return err
					}
					withdrawn++
					continue
				}

				status := existing.Status
				// A finding that just came back gets a fresh baseline: its reopened event already
				// tells the story, and stale baselines would replay old changes on top of it.
				resetBaseline := false
				switch {
				case existing.Status == sqlc.FindingStatusResolved:
					if err := q.UpdateFindingReopened(ctx, sqlc.UpdateFindingReopenedParams{
						ID:               existing.ID,
						PackageVersionID: match.packageVersionID,
					}); err != nil {
						return err
					}
					if err := q.CreateFindingEvent(ctx, sqlc.CreateFindingEventParams{
						OrganizationID: proj.OrganizationID,
						FindingID:      existing.ID,
						EventType:      "reopened",
						FromStatus:     statusPtr(sqlc.FindingStatusResolved),
						ToStatus:       statusPtr(sqlc.FindingStatusOpen),
						Note:           strPtr(fmt.Sprintf("Reappeared in %s@%s", match.pkg.name, match.pkg.version)),
					}); err != nil {
						return err
					}
					reopened++
					status, resetBaseline = sqlc.FindingStatusOpen, true

				case existing.Status == sqlc.FindingStatusAccepted &&
					existing.AcceptedExpiresAt != nil &&
					existing.AcceptedExpiresAt.Before(now):
					if err := q.UpdateFindingStatusAndPackage(ctx, sqlc.UpdateFindingStatusAndPackageParams{
						ID:               existing.ID,
						Status:           sqlc.FindingStatusOpen,
						PackageVersionID: match.packageVersionID,
					}); err != nil {
						return err
					}
					if err := q.CreateFindingEvent(ctx, sqlc.CreateFindingEventParams{
						OrganizationID: proj.OrganizationID,
						FindingID:      existing.ID,
						EventType:      "acceptance_expired",
						FromStatus:     statusPtr(sqlc.FindingStatusAccepted),
						ToStatus:       statusPtr(sqlc.FindingStatusOpen),
						Note:           strPtr("Accepted risk expired."),
					}); err != nil {
						return err
					}
					reopened++
					status, resetBaseline = sqlc.FindingStatusOpen, true

				case existing.PackageVersionID != match.packageVersionID:
					if err := q.UpdateFindingPackageVersion(ctx, sqlc.UpdateFindingPackageVersionParams{
						ID:               existing.ID,
						PackageVersionID: match.packageVersionID,
					}); err != nil {
						return err
					}
				}

				current := enrichmentBaseline{InKEV: match.adv.InKev, EPSS: match.adv.Epss, FixedVersion: match.fixedVersion}
				if err := recordEnrichmentChanges(ctx, q, existing, status, resetBaseline, current); err != nil {
					return err
				}
			}

			if !isWithdrawn {
				if match.adv.InKev {
					openCounts.KEV++
				}
				switch match.adv.Severity {
				case sqlc.SeverityCritical:
					openCounts.Critical++
				case sqlc.SeverityHigh:
					openCounts.High++
				case sqlc.SeverityMedium:
					openCounts.Medium++
				case sqlc.SeverityLow:
					openCounts.Low++
				}
			}
		}

		// 8b. Findings missing from the current snapshot -> resolved
		for key, existing := range existingByKey {
			if _, stillActive := activeMatches[key]; stillActive {
				continue
			}
			if existing.Status == sqlc.FindingStatusResolved || existing.Status == sqlc.FindingStatusWithdrawn {
				continue
			}
			t := now
			if err := q.UpdateFindingResolved(ctx, sqlc.UpdateFindingResolvedParams{
				ID:         existing.ID,
				ResolvedAt: &t,
			}); err != nil {
				return err
			}
			if err := q.CreateFindingEvent(ctx, sqlc.CreateFindingEventParams{
				OrganizationID: proj.OrganizationID,
				FindingID:      existing.ID,
				EventType:      "resolved",
				FromStatus:     statusPtr(existing.Status),
				ToStatus:       statusPtr(sqlc.FindingStatusResolved),
				Note:           strPtr("Dependency updated or removed in the new inventory."),
			}); err != nil {
				return err
			}
			resolvedCount++
		}

		evalNow := now
		if err := q.TouchProjectEvaluated(ctx, sqlc.TouchProjectEvaluatedParams{
			ID:              projectID,
			LastEvaluatedAt: &evalNow,
		}); err != nil {
			return err
		}

		if err := s.alerts.EnqueueProjectAlerts(ctx, q, alerts.ProjectAlertInput{
			ProjectID:      projectID,
			OrganizationID: proj.OrganizationID,
			ProjectName:    proj.Name,
			IsOnboarding:   opts.IsOnboarding,
			Counts:         openCounts,
			NewFindings:    newFindings,
		}); err != nil {
			return err
		}

		result = EvaluationResult{
			ProjectID:              projectID,
			ProjectName:            proj.Name,
			EvaluatedPackages:      len(queryable),
			IgnoredPrivatePackages: ignoredPrivate,
			AdvisoriesSynced:       len(advisoryByCanonical),
			FindingsOpened:         opened,
			FindingsResolved:       resolvedCount,
			FindingsReopened:       reopened,
			FindingsWithdrawn:      withdrawn,
		}
		return nil
	})

	return result, err
}

func (s *Service) EvaluateAllProjects(ctx context.Context, skip map[uuid.UUID]struct{}) ([]EvaluationResult, error) {
	allIDs, err := s.store.Queries.ListProjectIDs(ctx)
	if err != nil {
		return nil, err
	}
	targets := make([]uuid.UUID, 0, len(allIDs))
	for _, id := range allIDs {
		if _, skipped := skip[id]; !skipped {
			targets = append(targets, id)
		}
	}
	if len(targets) == 0 {
		return []EvaluationResult{}, nil
	}

	kevSet, version, err := s.kev.Fetch(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.upsertSourceSync(ctx, "cisa_kev", version); err != nil {
		return nil, err
	}

	return evaluateEach(ctx, targets, func(ctx context.Context, id uuid.UUID) (EvaluationResult, error) {
		return s.EvaluateProject(ctx, id, EvaluateOptions{KEVSet: kevSet})
	})
}

// evaluateEach keeps going after a project fails so one broken project cannot leave the rest
// unevaluated. It returns the successful results together with the joined per-project errors.
func evaluateEach(
	ctx context.Context,
	ids []uuid.UUID,
	evaluate func(context.Context, uuid.UUID) (EvaluationResult, error),
) ([]EvaluationResult, error) {
	results := make([]EvaluationResult, 0, len(ids))
	var errs []error
	for _, id := range ids {
		if ctx.Err() != nil {
			return results, errors.Join(append(errs, ctx.Err())...)
		}
		res, err := evaluate(ctx, id)
		if err != nil {
			errs = append(errs, fmt.Errorf("project %s: %w", id, err))
			continue
		}
		results = append(results, res)
	}
	return results, errors.Join(errs...)
}
