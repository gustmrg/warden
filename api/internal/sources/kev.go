package sources

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

const kevFeedURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

type KEVClient struct {
	HTTPClient *http.Client
	FeedURL    string
}

func NewKEVClient(httpClient *http.Client) *KEVClient {
	return &KEVClient{HTTPClient: httpClient, FeedURL: kevFeedURL}
}

func (c *KEVClient) Fetch(ctx context.Context) (map[string]struct{}, *string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.FeedURL, nil)
	if err != nil {
		return nil, nil, err
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, nil, fmt.Errorf("CISA KEV failed (%d)", resp.StatusCode)
	}

	var catalog struct {
		CatalogVersion  string `json:"catalogVersion"`
		Vulnerabilities []struct {
			CVEID string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&catalog); err != nil {
		return nil, nil, err
	}

	cves := make(map[string]struct{}, len(catalog.Vulnerabilities))
	for _, item := range catalog.Vulnerabilities {
		if item.CVEID != "" {
			cves[strings.ToUpper(item.CVEID)] = struct{}{}
		}
	}
	var version *string
	if catalog.CatalogVersion != "" {
		v := catalog.CatalogVersion
		version = &v
	}
	return cves, version, nil
}
