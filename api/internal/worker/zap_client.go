package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/google/uuid"

	"warden/api/internal/secscan"
	"warden/api/internal/store/sqlc"
)

type ScanProgressPayload struct {
	Status       sqlc.SecurityScanStatus `json:"status"`
	Summary      *string                 `json:"summary,omitempty"`
	ErrorMessage *string                 `json:"errorMessage,omitempty"`
	LogTail      *string                 `json:"logTail,omitempty"`
}

// ScanAPIClient abstracts the Warden worker security scan queue endpoints.
type ScanAPIClient interface {
	ClaimNextScan(ctx context.Context) (*secscan.ClaimedScanJob, error)
	UpdateScanProgress(ctx context.Context, runID uuid.UUID, payload ScanProgressPayload) error
	GetScanStatus(ctx context.Context, runID uuid.UUID) (sqlc.SecurityScanStatus, error)
	SubmitScanReport(ctx context.Context, runID uuid.UUID, sarifPayload []byte) error
}

func (c *HTTPClient) ClaimNextScan(ctx context.Context) (*secscan.ClaimedScanJob, error) {
	resp, err := c.doJSON(ctx, http.MethodPost, "/api/v1/worker/scans/claim", nil)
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
		Job *secscan.ClaimedScanJob `json:"job"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, fmt.Errorf("decode claimed scan job: %w", err)
	}
	return parsed.Job, nil
}

func (c *HTTPClient) UpdateScanProgress(ctx context.Context, runID uuid.UUID, payload ScanProgressPayload) error {
	resp, err := c.doJSON(ctx, http.MethodPatch, "/api/v1/worker/scans/"+runID.String(), payload)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return readAPIError(resp)
	}
	return nil
}

func (c *HTTPClient) GetScanStatus(ctx context.Context, runID uuid.UUID) (sqlc.SecurityScanStatus, error) {
	resp, err := c.doJSON(ctx, http.MethodGet, "/api/v1/worker/scans/"+runID.String()+"/status", nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", readAPIError(resp)
	}
	var parsed struct {
		Status sqlc.SecurityScanStatus `json:"status"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return "", fmt.Errorf("decode scan status: %w", err)
	}
	return parsed.Status, nil
}

func (c *HTTPClient) SubmitScanReport(ctx context.Context, runID uuid.UUID, sarifPayload []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/api/v1/worker/scans/"+runID.String()+"/report", bytes.NewReader(sarifPayload))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return readAPIError(resp)
	}
	return nil
}
