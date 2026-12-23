package issuetracker

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var (
	// ErrUnauthorized is returned when the provider rejects credentials (HTTP 401).
	ErrUnauthorized = errors.New("authentication failed: credential is invalid or expired")
	// ErrForbidden is returned when the credential lacks permission for the requested resource or search (HTTP 403).
	ErrForbidden = errors.New("access denied: credential lacks required read permissions")
	// ErrNotFound is returned when a referenced issue key or URL does not exist (HTTP 404).
	ErrNotFound = errors.New("issue not found")
	// ErrInvalidReference is returned when a lookup input is neither a valid issue key nor a supported issue URL.
	ErrInvalidReference = errors.New("invalid issue reference: provide an issue key (e.g. ASZ-123) or URL")
	// ErrReferenceMismatch is returned when an issue URL belongs to a different site or workspace than the connection.
	ErrReferenceMismatch = errors.New("issue URL belongs to a different site or workspace than this connection")
	// ErrRateLimited is returned when the provider throttles requests (HTTP 429).
	ErrRateLimited = errors.New("provider rate limit reached")
)

// StatusError reports a provider HTTP status that has no dedicated sentinel, so callers can
// tell a provider that answered with an error from one that could not be reached.
type StatusError struct {
	Provider   string
	StatusCode int
}

func (e StatusError) Error() string {
	return fmt.Sprintf("%s returned HTTP %d", e.Provider, e.StatusCode)
}

// StatusCategory normalizes workflow states across Jira Cloud and Linear.
type StatusCategory string

const (
	StatusBacklog    StatusCategory = "backlog"
	StatusTodo       StatusCategory = "todo"
	StatusInProgress StatusCategory = "in_progress"
	StatusDone       StatusCategory = "done"
	StatusCanceled   StatusCategory = "canceled"
	StatusUnknown    StatusCategory = "unknown"
)

// Identity summarizes the authenticated account confirmed by TestConnection.
type Identity struct {
	ID          string `json:"id"`
	DisplayName string `json:"displayName,omitempty"`
	Email       string `json:"email,omitempty"`
}

// Container represents a Jira project or Linear team/project that scopes issue searches.
type Container struct {
	ID        string `json:"id"`
	Key       string `json:"key"`
	Name      string `json:"name"`
	Kind      string `json:"kind"` // "project" | "team"
	ParentKey string `json:"parentKey,omitempty"`
}

// RemoteLink represents an external link or attachment associated with an issue.
type RemoteLink struct {
	Title string `json:"title,omitempty"`
	URL   string `json:"url"`
}

// ExternalIssue is the normalized read-only representation of a Jira or Linear ticket.
// RemoteLinks is nil when the links were not fetched and empty when they were fetched and there are none.
type ExternalIssue struct {
	ExternalID      string         `json:"externalId"`
	Key             string         `json:"key"`
	URL             string         `json:"url"`
	Title           string         `json:"title"`
	StatusName      string         `json:"statusName"`
	StatusCategory  StatusCategory `json:"statusCategory"`
	AssigneeName    string         `json:"assigneeName,omitempty"`
	AssigneeEmail   string         `json:"assigneeEmail,omitempty"`
	ContainerKey    string         `json:"containerKey,omitempty"`
	ContainerName   string         `json:"containerName,omitempty"`
	ParentKey       string         `json:"parentKey,omitempty"`
	RemoteLinks     []RemoteLink   `json:"remoteLinks"`
	RemoteUpdatedAt *time.Time     `json:"remoteUpdatedAt,omitempty"`
}

// SearchQuery filters read-only issue searches across one or more allowed containers.
type SearchQuery struct {
	Text        string
	Containers  []string
	ExtraFilter string
	Limit       int
}

// ReadProvider defines strictly read-only operations against an issue tracker (M1).
// Write methods belong to a separate interface introduced in M2 so M1 cannot mutate external trackers.
type ReadProvider interface {
	Provider() string
	TestConnection(ctx context.Context) (Identity, error)
	ListContainers(ctx context.Context) ([]Container, error)
	SearchIssues(ctx context.Context, query SearchQuery) ([]ExternalIssue, error)
	GetIssueByRef(ctx context.Context, keyOrURL string) (ExternalIssue, error)
}

var (
	bareIssueKeyRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,24}-[0-9]+$`)
	jiraBrowseRe   = regexp.MustCompile(`/browse/([A-Za-z][A-Za-z0-9_]{0,24}-[0-9]+)(?:[/?#]|$)`)
	linearIssueRe  = regexp.MustCompile(`/issue/([A-Za-z][A-Za-z0-9_]{0,24}-[0-9]+)(?:[/?#]|$)`)
)

// ExtractIssueKey extracts a normalized uppercase issue key (e.g. "ASZ-123" or "SWE-421")
// from either a bare key or a Jira/Linear web URL.
func ExtractIssueKey(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false
	}
	if bareIssueKeyRe.MatchString(trimmed) {
		return strings.ToUpper(trimmed), true
	}
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", false
	}
	if m := jiraBrowseRe.FindStringSubmatch(u.Path); len(m) == 2 {
		return strings.ToUpper(m[1]), true
	}
	if m := linearIssueRe.FindStringSubmatch(u.Path); len(m) == 2 {
		return strings.ToUpper(m[1]), true
	}
	if selected := strings.TrimSpace(u.Query().Get("selectedIssue")); bareIssueKeyRe.MatchString(selected) {
		return strings.ToUpper(selected), true
	}
	return "", false
}
