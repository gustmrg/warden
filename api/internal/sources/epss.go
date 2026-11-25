package sources

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const (
	epssBaseURL   = "https://api.first.org/data/v1/epss"
	epssChunkSize = 100
)

type EPSSClient struct {
	HTTPClient *http.Client
	BaseURL    string
}

func NewEPSSClient(httpClient *http.Client) *EPSSClient {
	return &EPSSClient{HTTPClient: httpClient, BaseURL: epssBaseURL}
}

func (c *EPSSClient) FetchScores(ctx context.Context, cves []string) (map[string]float64, error) {
	scores := make(map[string]float64)
	seen := make(map[string]struct{}, len(cves))
	unique := make([]string, 0, len(cves))
	for _, cve := range cves {
		upper := strings.ToUpper(cve)
		if _, ok := seen[upper]; !ok && upper != "" {
			seen[upper] = struct{}{}
			unique = append(unique, upper)
		}
	}
	if len(unique) == 0 {
		return scores, nil
	}

	for i := 0; i < len(unique); i += epssChunkSize {
		end := min(i+epssChunkSize, len(unique))
		chunk := unique[i:end]
		endpoint := c.BaseURL + "?cve=" + url.QueryEscape(strings.Join(chunk, ","))

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, err
		}
		resp, err := c.HTTPClient.Do(req)
		if err != nil {
			return nil, err
		}

		var body struct {
			Data []struct {
				CVE  string `json:"cve"`
				EPSS string `json:"epss"`
			} `json:"data"`
		}
		status := resp.StatusCode
		decErr := json.NewDecoder(resp.Body).Decode(&body)
		resp.Body.Close()

		if status < 200 || status >= 300 {
			return nil, fmt.Errorf("EPSS API falhou (%d)", status)
		}
		if decErr != nil {
			return nil, decErr
		}
		for _, row := range body.Data {
			if row.CVE == "" || row.EPSS == "" {
				continue
			}
			if val, err := strconv.ParseFloat(row.EPSS, 64); err == nil {
				scores[strings.ToUpper(row.CVE)] = val
			}
		}
	}

	return scores, nil
}
