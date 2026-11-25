package sources

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"time"

	"golang.org/x/time/rate"
)

const nvdBaseURL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

type NVDClient struct {
	HTTPClient *http.Client
	BaseURL    string
	APIKey     string
	limiter    *rate.Limiter
}

func NewNVDClient(httpClient *http.Client, apiKey string) *NVDClient {
	interval := 6500 * time.Millisecond
	if apiKey != "" {
		interval = 700 * time.Millisecond
	}
	return &NVDClient{
		HTTPClient: httpClient,
		BaseURL:    nvdBaseURL,
		APIKey:     apiKey,
		limiter:    rate.NewLimiter(rate.Every(interval), 1),
	}
}

type nvdMetric struct {
	Type     string `json:"type"`
	CVSSData *struct {
		VectorString string   `json:"vectorString"`
		BaseScore    *float64 `json:"baseScore"`
		BaseSeverity string   `json:"baseSeverity"`
	} `json:"cvssData"`
}

func (c *NVDClient) FetchCVSS(ctx context.Context, cve string) *SeverityInfo {
	if err := c.limiter.Wait(ctx); err != nil {
		return nil
	}

	reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, c.BaseURL+"?cveId="+url.QueryEscape(cve), nil)
	if err != nil {
		return nil
	}
	if c.APIKey != "" {
		req.Header.Set("apiKey", c.APIKey)
	}

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil
	}

	var body struct {
		Vulnerabilities []struct {
			CVE *struct {
				Metrics *struct {
					V31 []nvdMetric `json:"cvssMetricV31"`
					V30 []nvdMetric `json:"cvssMetricV30"`
					V40 []nvdMetric `json:"cvssMetricV40"`
				} `json:"metrics"`
			} `json:"cve"`
		} `json:"vulnerabilities"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil
	}
	if len(body.Vulnerabilities) == 0 || body.Vulnerabilities[0].CVE == nil || body.Vulnerabilities[0].CVE.Metrics == nil {
		return nil
	}

	m := body.Vulnerabilities[0].CVE.Metrics
	for _, list := range [][]nvdMetric{m.V31, m.V30, m.V40} {
		if len(list) == 0 {
			continue
		}
		chosen := list[0]
		for _, item := range list {
			if item.Type == "Primary" {
				chosen = item
				break
			}
		}
		if chosen.CVSSData == nil || chosen.CVSSData.BaseScore == nil {
			continue
		}
		score := *chosen.CVSSData.BaseScore
		label := NormalizeSeverityLabel(chosen.CVSSData.BaseSeverity)
		if label == SeverityUnknown {
			label = SeverityFromScore(&score)
		}
		var vec *string
		if chosen.CVSSData.VectorString != "" {
			v := chosen.CVSSData.VectorString
			vec = &v
		}
		return &SeverityInfo{
			CVSSVector: vec,
			CVSSScore:  &score,
			Severity:   label,
		}
	}
	return nil
}
