package worker

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"warden/api/internal/sarif"
	"warden/api/internal/secscan"
	"warden/api/internal/store/sqlc"
)

func TestConvertZAPJSONToSARIF(t *testing.T) {
	zapReport := `{
		"@version": "2.15.0",
		"site": [{
			"@name": "https://staging.example.com",
			"alerts": [{
				"pluginid": "10038",
				"name": "Content Security Policy (CSP) Header Not Set",
				"riskcode": "2",
				"desc": "<p>CSP is not configured.</p>",
				"solution": "<p>Set a strict Content-Security-Policy header.</p>",
				"cweid": "693",
				"instances": [{
					"uri": "https://staging.example.com/login",
					"method": "GET",
					"evidence": "HTTP/1.1 200 OK"
				}]
			}]
		}]
	}`

	sarifBytes, err := ConvertZAPJSONToSARIF([]byte(zapReport))
	if err != nil {
		t.Fatalf("ConvertZAPJSONToSARIF error = %v", err)
	}

	runs, err := sarif.Parse(sarifBytes, sqlc.SecurityFindingCategoryDast)
	if err != nil {
		t.Fatalf("sarif.Parse error = %v", err)
	}
	if len(runs) != 1 || len(runs[0].Findings) != 1 {
		t.Fatalf("expected 1 run and 1 finding, got %+v", runs)
	}
	f := runs[0].Findings[0]
	if f.RuleID != "10038" || f.Severity != sqlc.SeverityMedium {
		t.Fatalf("unexpected rule/severity: %+v", f)
	}
	if f.CWEID == nil || *f.CWEID != "CWE-693" {
		t.Fatalf("expected CWE-693, got %v", f.CWEID)
	}
	if f.Location != "https://staging.example.com/login" {
		t.Fatalf("unexpected location: %q", f.Location)
	}
}

func TestDockerZAPExecutor_BuildDockerArgs(t *testing.T) {
	exec := &DockerZAPExecutor{}
	openapi := "https://staging.example.com/openapi.json"

	baselineArgs, err := exec.BuildDockerArgs(&secscan.ClaimedScanJob{
		Source:    sqlc.SecurityScanSourceZapBaseline,
		TargetURL: "https://staging.example.com",
	}, "/tmp/work")
	if err != nil {
		t.Fatalf("baseline BuildDockerArgs error = %v", err)
	}
	if !slices.Contains(baselineArgs, "zap-baseline.py") || !slices.Contains(baselineArgs, DefaultZAPImage) {
		t.Fatalf("unexpected baseline args: %v", baselineArgs)
	}
	if !slices.Contains(baselineArgs, "no-new-privileges:true") {
		t.Fatalf("expected container hardening flags in args: %v", baselineArgs)
	}

	apiArgs, err := exec.BuildDockerArgs(&secscan.ClaimedScanJob{
		Source:     sqlc.SecurityScanSourceZapApi,
		TargetURL:  "https://staging.example.com",
		OpenAPIURL: &openapi,
		AuthHeader: &secscan.TargetAuthHeader{HeaderName: "Authorization", HeaderValue: "Bearer test"},
	}, "/tmp/work")
	if err != nil {
		t.Fatalf("api BuildDockerArgs error = %v", err)
	}
	if !slices.Contains(apiArgs, "zap-api-scan.py") || !slices.Contains(apiArgs, openapi) {
		t.Fatalf("unexpected api args: %v", apiArgs)
	}
	foundAuth := false
	for _, a := range apiArgs {
		if strings.Contains(a, "replacer.full_list(0).matchstr=Authorization") {
			foundAuth = true
		}
	}
	if !foundAuth {
		t.Fatalf("expected replacer auth config in args: %v", apiArgs)
	}
}

type fakeScanClient struct {
	mu        sync.Mutex
	nextJob   *secscan.ClaimedScanJob
	status    sqlc.SecurityScanStatus
	updates   []ScanProgressPayload
	submitted []byte
}

func (f *fakeScanClient) ClaimNextScan(context.Context) (*secscan.ClaimedScanJob, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	j := f.nextJob
	f.nextJob = nil
	return j, nil
}

func (f *fakeScanClient) UpdateScanProgress(_ context.Context, _ uuid.UUID, p ScanProgressPayload) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updates = append(f.updates, p)
	return nil
}

func (f *fakeScanClient) GetScanStatus(context.Context, uuid.UUID) (sqlc.SecurityScanStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.status, nil
}

func (f *fakeScanClient) SubmitScanReport(_ context.Context, _ uuid.UUID, payload []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.submitted = payload
	return nil
}

type fakeZAPExecutor struct {
	res ZAPExecResult
	err error
}

func (f *fakeZAPExecutor) Run(context.Context, *secscan.ClaimedScanJob) (ZAPExecResult, error) {
	return f.res, f.err
}

func TestScanRunner_ProcessJob_SubmitsSARIF(t *testing.T) {
	client := &fakeScanClient{
		nextJob: &secscan.ClaimedScanJob{
			RunID:          uuid.New(),
			Source:         sqlc.SecurityScanSourceZapBaseline,
			TargetURL:      "https://staging.example.com",
			TimeoutSeconds: 60,
		},
		status: sqlc.SecurityScanStatusRunning,
	}
	runner := &ScanRunner{
		Client: client,
		Executor: &fakeZAPExecutor{
			res: ZAPExecResult{
				ReportJSON: []byte(`{"@version":"2.15.0","site":[{"@name":"https://staging.example.com","alerts":[]}]}`),
				LogTail:    "PASS: baseline complete",
			},
		},
		CancelPollInterval: 20 * time.Millisecond,
	}

	if !runner.PollOnce(context.Background()) {
		t.Fatalf("expected PollOnce to process claimed job")
	}
	if len(client.submitted) == 0 {
		t.Fatalf("expected SARIF report to be submitted")
	}
	runs, err := sarif.Parse(client.submitted, sqlc.SecurityFindingCategoryDast)
	if err != nil || len(runs) != 1 {
		t.Fatalf("submitted SARIF invalid: runs=%d err=%v", len(runs), err)
	}
}
