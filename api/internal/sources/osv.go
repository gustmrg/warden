package sources

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

const (
	osvBaseURL    = "https://api.osv.dev/v1"
	osvBatchLimit = 1000
)

type OSVQueryPackage struct {
	PackageVersionID string
	PURL             string
	Ecosystem        string
	Name             string
	Version          string
}

type OSVBatchMatch struct {
	ID       string `json:"id"`
	Modified string `json:"modified"`
}

type OSVVulnDetail struct {
	ID        string   `json:"id"`
	Summary   string   `json:"summary,omitempty"`
	Details   string   `json:"details,omitempty"`
	Aliases   []string `json:"aliases,omitempty"`
	Modified  string   `json:"modified"`
	Published string   `json:"published,omitempty"`
	Withdrawn string   `json:"withdrawn,omitempty"`
	Severity  []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity,omitempty"`
	References []struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	} `json:"references,omitempty"`
	DatabaseSpecific *struct {
		Severity string `json:"severity,omitempty"`
	} `json:"database_specific,omitempty"`
	Affected []struct {
		Package *struct {
			Ecosystem string `json:"ecosystem,omitempty"`
			Name      string `json:"name,omitempty"`
			PURL      string `json:"purl,omitempty"`
		} `json:"package,omitempty"`
		Ranges []struct {
			Type   string `json:"type"`
			Events []struct {
				Introduced   *string `json:"introduced,omitempty"`
				Fixed        string  `json:"fixed,omitempty"`
				LastAffected string  `json:"last_affected,omitempty"`
			} `json:"events,omitempty"`
		} `json:"ranges,omitempty"`
	} `json:"affected,omitempty"`
}

type SeverityInfo struct {
	CVSSVector *string
	CVSSScore  *float64
	Severity   Severity
}

type OSVClient struct {
	HTTPClient *http.Client
	BaseURL    string
}

func NewOSVClient(httpClient *http.Client) *OSVClient {
	return &OSVClient{HTTPClient: httpClient, BaseURL: osvBaseURL}
}

func (c *OSVClient) QueryBatch(ctx context.Context, packages []OSVQueryPackage) (map[string][]OSVBatchMatch, error) {
	result := make(map[string][]OSVBatchMatch)
	if len(packages) == 0 {
		return result, nil
	}

	type queryPkg struct {
		PURL string `json:"purl"`
	}
	type queryEntry struct {
		Package queryPkg `json:"package"`
	}
	type batchReq struct {
		Queries []queryEntry `json:"queries"`
	}
	type batchResp struct {
		Results []struct {
			Vulns []OSVBatchMatch `json:"vulns"`
		} `json:"results"`
	}

	for i := 0; i < len(packages); i += osvBatchLimit {
		end := min(i+osvBatchLimit, len(packages))
		chunk := packages[i:end]

		queries := make([]queryEntry, len(chunk))
		for j, p := range chunk {
			queries[j] = queryEntry{Package: queryPkg{PURL: p.PURL}}
		}
		body, err := json.Marshal(batchReq{Queries: queries})
		if err != nil {
			return nil, err
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/querybatch", bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")

		resp, err := c.HTTPClient.Do(req)
		if err != nil {
			return nil, err
		}
		respBody, readErr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if readErr != nil {
			return nil, readErr
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, fmt.Errorf("OSV querybatch failed (%d): %s", resp.StatusCode, string(respBody))
		}

		var data batchResp
		if err := json.Unmarshal(respBody, &data); err != nil {
			return nil, err
		}
		for j := 0; j < len(chunk) && j < len(data.Results); j++ {
			if len(data.Results[j].Vulns) > 0 {
				result[chunk[j].PackageVersionID] = data.Results[j].Vulns
			}
		}
	}

	return result, nil
}

func (c *OSVClient) FetchVuln(ctx context.Context, id string) (OSVVulnDetail, json.RawMessage, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/vulns/"+url.PathEscape(id), nil)
	if err != nil {
		return OSVVulnDetail{}, nil, err
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return OSVVulnDetail{}, nil, err
	}
	raw, readErr := io.ReadAll(resp.Body)
	resp.Body.Close()
	if readErr != nil {
		return OSVVulnDetail{}, nil, readErr
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return OSVVulnDetail{}, nil, fmt.Errorf("OSV GET /vulns/%s failed (%d)", id, resp.StatusCode)
	}
	var detail OSVVulnDetail
	if err := json.Unmarshal(raw, &detail); err != nil {
		return OSVVulnDetail{}, nil, err
	}
	return detail, raw, nil
}

type CanonicalResolution struct {
	CanonicalID string
	AllAliases  []string
	CVEs        []string
}

func ResolveCanonicalID(id string, aliases []string) CanonicalResolution {
	set := make(map[string]struct{}, len(aliases)+1)
	set[id] = struct{}{}
	for _, a := range aliases {
		if a != "" {
			set[a] = struct{}{}
		}
	}
	unique := make([]string, 0, len(set))
	for a := range set {
		unique = append(unique, a)
	}
	sort.Strings(unique)

	var cves, ghsas []string
	for _, a := range unique {
		if strings.HasPrefix(a, "CVE-") {
			cves = append(cves, a)
		} else if strings.HasPrefix(a, "GHSA-") {
			ghsas = append(ghsas, a)
		}
	}

	canonical := id
	if len(cves) > 0 {
		canonical = cves[0]
	} else if len(ghsas) > 0 {
		canonical = ghsas[0]
	}
	return CanonicalResolution{
		CanonicalID: canonical,
		AllAliases:  unique,
		CVEs:        cves,
	}
}

func ExtractSeverityAndCVSS(vuln OSVVulnDetail) SeverityInfo {
	var vector string
	for _, s := range vuln.Severity {
		if s.Type == "CVSS_V3" {
			vector = s.Score
			break
		}
	}
	if vector == "" && len(vuln.Severity) > 0 {
		vector = vuln.Severity[0].Score
	}

	var vecPtr *string
	if vector != "" {
		v := vector
		vecPtr = &v
	}

	score := CalculateCVSSv3Score(vector)
	sev := SeverityFromScore(score)
	if sev == SeverityUnknown && vuln.DatabaseSpecific != nil && vuln.DatabaseSpecific.Severity != "" {
		sev = NormalizeSeverityLabel(vuln.DatabaseSpecific.Severity)
	}
	return SeverityInfo{CVSSVector: vecPtr, CVSSScore: score, Severity: sev}
}

type parsedVersion struct {
	nums []int
	pre  *string
}

func parseNumericVersion(v string) (parsedVersion, bool) {
	cleaned := strings.TrimSpace(v)
	cleaned = strings.TrimPrefix(strings.TrimPrefix(cleaned, "v"), "V")
	core, pre, hasPre := strings.Cut(cleaned, "-")
	if core == "" {
		return parsedVersion{}, false
	}
	parts := strings.Split(core, ".")
	nums := make([]int, len(parts))
	for i, p := range parts {
		if p == "" {
			return parsedVersion{}, false
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return parsedVersion{}, false
		}
		nums[i] = n
	}
	var prePtr *string
	if hasPre {
		p := pre
		prePtr = &p
	}
	return parsedVersion{nums: nums, pre: prePtr}, true
}

func CompareVersions(a, b string) (int, bool) {
	pa, okA := parseNumericVersion(a)
	pb, okB := parseNumericVersion(b)
	if !okA || !okB {
		return 0, false
	}
	n := max(len(pa.nums), len(pb.nums))
	for i := 0; i < n; i++ {
		na, nb := 0, 0
		if i < len(pa.nums) {
			na = pa.nums[i]
		}
		if i < len(pb.nums) {
			nb = pb.nums[i]
		}
		if na != nb {
			if na < nb {
				return -1, true
			}
			return 1, true
		}
	}
	switch {
	case pa.pre == nil && pb.pre == nil:
		return 0, true
	case pa.pre == nil:
		return 1, true
	case pb.pre == nil:
		return -1, true
	default:
		return strings.Compare(*pa.pre, *pb.pre), true
	}
}

func ExtractFixedVersion(vuln OSVVulnDetail, ecosystem, packageName, installedVersion string) *string {
	targetEco := strings.ToLower(ecosystem)
	targetName := strings.ToLower(packageName)

	type versionRange struct {
		introduced *string
		fixed      string
	}
	var ranges []versionRange

	for _, aff := range vuln.Affected {
		if aff.Package != nil {
			if aff.Package.Ecosystem != "" && strings.ToLower(aff.Package.Ecosystem) != targetEco {
				continue
			}
			if aff.Package.Name != "" && strings.ToLower(aff.Package.Name) != targetName {
				continue
			}
		}
		for _, r := range aff.Ranges {
			var currentIntroduced *string
			for _, ev := range r.Events {
				if ev.Introduced != nil {
					v := *ev.Introduced
					currentIntroduced = &v
				} else if ev.Fixed != "" {
					ranges = append(ranges, versionRange{introduced: currentIntroduced, fixed: ev.Fixed})
				}
			}
		}
	}

	if len(ranges) == 0 {
		return nil
	}

	if installedVersion != "" {
		var matching []versionRange
		for _, r := range ranges {
			cmpFixed, ok := CompareVersions(installedVersion, r.fixed)
			if !ok || cmpFixed >= 0 {
				continue
			}
			if r.introduced == nil || *r.introduced == "" || *r.introduced == "0" {
				matching = append(matching, r)
				continue
			}
			if cmpIntro, ok := CompareVersions(installedVersion, *r.introduced); ok && cmpIntro >= 0 {
				matching = append(matching, r)
			}
		}
		if len(matching) > 0 {
			sort.Slice(matching, func(i, j int) bool {
				cmp, ok := CompareVersions(matching[i].fixed, matching[j].fixed)
				return ok && cmp < 0
			})
			v := matching[0].fixed
			return &v
		}

		var higher []versionRange
		for _, r := range ranges {
			if cmp, ok := CompareVersions(r.fixed, installedVersion); ok && cmp > 0 {
				higher = append(higher, r)
			}
		}
		if len(higher) > 0 {
			sort.Slice(higher, func(i, j int) bool {
				cmp, ok := CompareVersions(higher[i].fixed, higher[j].fixed)
				return ok && cmp < 0
			})
			v := higher[0].fixed
			return &v
		}
	}

	v := ranges[0].fixed
	return &v
}

func ExtractSourceURL(vuln OSVVulnDetail) string {
	for _, ref := range vuln.References {
		if ref.Type == "ADVISORY" && ref.URL != "" {
			return ref.URL
		}
	}
	return "https://osv.dev/vulnerability/" + vuln.ID
}
