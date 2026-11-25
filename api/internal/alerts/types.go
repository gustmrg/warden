package alerts

import (
	"context"

	"warden/api/internal/sources"
)

type AlertFinding struct {
	FindingID    string           `json:"findingId"`
	CanonicalID  string           `json:"canonicalId"`
	PackageName  string           `json:"packageName"`
	Version      string           `json:"version"`
	FixedVersion *string          `json:"fixedVersion"`
	Severity     sources.Severity `json:"severity"`
	InKEV        bool             `json:"inKev"`
	IsDev        bool             `json:"isDev"`
	URL          *string          `json:"url"`
}

type AlertProject struct {
	Name string  `json:"name"`
	URL  *string `json:"url"`
}

type SeverityCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	KEV      int `json:"kev"`
}

type AlertMessage struct {
	Kind        string          `json:"kind"` // "onboarding" | "new_findings" | "test"
	Project     *AlertProject   `json:"project,omitempty"`
	Counts      *SeverityCounts `json:"counts,omitempty"`
	Findings    []AlertFinding  `json:"findings,omitempty"`
	ChannelName string          `json:"channelName,omitempty"`
}

type ParsedTarget struct {
	URL  string
	Hint string
}

type Provider interface {
	ParseTarget(raw string) (*ParsedTarget, bool)
	VerifyTarget(ctx context.Context, targetURL string) error
	Send(ctx context.Context, targetURL string, message AlertMessage) error
}

type DeliveryError struct {
	Message           string
	Retryable         bool
	RetryAfterSeconds float64
}

func (e *DeliveryError) Error() string { return e.Message }
