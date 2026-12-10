package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"warden/api/internal/remediation"
	"warden/api/internal/store/sqlc"
)

type ProgressPayload struct {
	Status        sqlc.RemediationStatus `json:"status"`
	BaseBranch    string                 `json:"baseBranch,omitempty"`
	BranchName    string                 `json:"branchName,omitempty"`
	WorkspacePath *string                `json:"workspacePath,omitempty"`
	CommitSHA     *string                `json:"commitSha,omitempty"`
	PRURL         *string                `json:"prUrl,omitempty"`
	PRNumber      *int32                 `json:"prNumber,omitempty"`
	Summary       *string                `json:"summary,omitempty"`
	ErrorMessage  *string                `json:"errorMessage,omitempty"`
	LogTail       *string                `json:"logTail,omitempty"`
	AgentModel    *string                `json:"agentModel,omitempty"`
	Usage         *remediation.RunUsage  `json:"usage,omitempty"`
	Report        *remediation.RunReport `json:"report,omitempty"`
}

type APIClient interface {
	ClaimNext(ctx context.Context) (*remediation.ClaimedJob, error)
	UpdateProgress(ctx context.Context, runID uuid.UUID, payload ProgressPayload) error
	AppendLog(ctx context.Context, runID uuid.UUID, seq int32, content string) error
	GetStatus(ctx context.Context, runID uuid.UUID) (sqlc.RemediationStatus, error)
	RefreshGitHubToken(ctx context.Context, runID uuid.UUID) (string, error)
}

type HTTPClient struct {
	BaseURL    string
	Token      string
	HTTPClient *http.Client
}

func NewHTTPClient(baseURL, token string, httpClient *http.Client) *HTTPClient {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	return &HTTPClient{
		BaseURL:    strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		Token:      strings.TrimSpace(token),
		HTTPClient: httpClient,
	}
}

func (c *HTTPClient) doJSON(ctx context.Context, method, path string, body any) (*http.Response, error) {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return c.HTTPClient.Do(req)
}

func readAPIError(resp *http.Response) error {
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8*1024))
	var parsed struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(raw, &parsed) == nil && parsed.Error != "" {
		return fmt.Errorf("warden API (%d): %s", resp.StatusCode, parsed.Error)
	}
	return fmt.Errorf("warden API (%d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
}

func (c *HTTPClient) ClaimNext(ctx context.Context) (*remediation.ClaimedJob, error) {
	resp, err := c.doJSON(ctx, http.MethodPost, "/api/v1/worker/remediations/claim", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNoContent {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, readAPIError(resp)
	}

	var parsed struct {
		Job *remediation.ClaimedJob `json:"job"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, fmt.Errorf("decode claimed job: %w", err)
	}
	return parsed.Job, nil
}

func (c *HTTPClient) UpdateProgress(ctx context.Context, runID uuid.UUID, payload ProgressPayload) error {
	resp, err := c.doJSON(ctx, http.MethodPatch, "/api/v1/worker/remediations/"+runID.String(), payload)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return readAPIError(resp)
	}
	return nil
}

func (c *HTTPClient) AppendLog(ctx context.Context, runID uuid.UUID, seq int32, content string) error {
	resp, err := c.doJSON(ctx, http.MethodPost, "/api/v1/worker/remediations/"+runID.String()+"/logs", map[string]any{
		"seq":     seq,
		"content": content,
	})
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return readAPIError(resp)
	}
	return nil
}

func (c *HTTPClient) GetStatus(ctx context.Context, runID uuid.UUID) (sqlc.RemediationStatus, error) {
	resp, err := c.doJSON(ctx, http.MethodGet, "/api/v1/worker/remediations/"+runID.String()+"/status", nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", readAPIError(resp)
	}

	var parsed struct {
		Status sqlc.RemediationStatus `json:"status"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return "", fmt.Errorf("decode run status: %w", err)
	}
	return parsed.Status, nil
}

func (c *HTTPClient) RefreshGitHubToken(ctx context.Context, runID uuid.UUID) (string, error) {
	resp, err := c.doJSON(ctx, http.MethodPost, "/api/v1/worker/remediations/"+runID.String()+"/github-token", nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", readAPIError(resp)
	}

	var parsed struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return "", fmt.Errorf("decode GitHub token: %w", err)
	}
	if parsed.Token == "" {
		return "", fmt.Errorf("warden API returned an empty GitHub token")
	}
	return parsed.Token, nil
}
