package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"warden/api/internal/secscan"
	"warden/api/internal/store/sqlc"
)

const (
	DefaultZAPImage    = "ghcr.io/zaproxy/zaproxy:stable"
	zapReportFilename  = "warden-zap-report.json"
	maxZAPLogTailBytes = 64 * 1024
)

var htmlTagRegex = regexp.MustCompile(`<[^>]+>`)

// ZAPExecResult holds the raw OWASP ZAP JSON report and captured container log tail.
type ZAPExecResult struct {
	ReportJSON []byte
	LogTail    string
}

// ZAPExecutor abstracts executing OWASP ZAP (implemented by DockerZAPExecutor and stubbed in unit tests).
type ZAPExecutor interface {
	Run(ctx context.Context, job *secscan.ClaimedScanJob) (ZAPExecResult, error)
}

// DockerZAPExecutor executes OWASP ZAP inside a resource-limited ephemeral Docker container.
type DockerZAPExecutor struct {
	Image       string
	CPULimit    string
	MemoryLimit string
	PIDsLimit   string
}

func (e *DockerZAPExecutor) image() string {
	if strings.TrimSpace(e.Image) != "" {
		return strings.TrimSpace(e.Image)
	}
	return DefaultZAPImage
}

// BuildDockerArgs builds the non-shell `docker run` argument slice for an OWASP ZAP job.
func (e *DockerZAPExecutor) BuildDockerArgs(job *secscan.ClaimedScanJob, workDir string) ([]string, error) {
	if job == nil {
		return nil, errors.New("nil scan job")
	}
	cpus := strings.TrimSpace(e.CPULimit)
	if cpus == "" {
		cpus = "1"
	}
	mem := strings.TrimSpace(e.MemoryLimit)
	if mem == "" {
		mem = "1g"
	}
	pids := strings.TrimSpace(e.PIDsLimit)
	if pids == "" {
		pids = "256"
	}

	args := []string{
		"run", "--rm",
		"--cpus", cpus,
		"--memory", mem,
		"--pids-limit", pids,
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges:true",
		"-v", workDir + ":/zap/wrk:rw",
		e.image(),
	}

	switch job.Source {
	case sqlc.SecurityScanSourceZapBaseline:
		args = append(args, "zap-baseline.py", "-t", job.TargetURL, "-J", zapReportFilename, "-I")
	case sqlc.SecurityScanSourceZapApi:
		if job.OpenAPIURL == nil || strings.TrimSpace(*job.OpenAPIURL) == "" {
			return nil, errors.New("zap_api job missing openapiUrl")
		}
		args = append(args, "zap-api-scan.py", "-t", strings.TrimSpace(*job.OpenAPIURL), "-f", "openapi", "-J", zapReportFilename, "-I")
	default:
		return nil, fmt.Errorf("unsupported ZAP scan source %q", job.Source)
	}

	if job.AuthHeader != nil && strings.TrimSpace(job.AuthHeader.HeaderName) != "" && strings.TrimSpace(job.AuthHeader.HeaderValue) != "" {
		name := strings.TrimSpace(job.AuthHeader.HeaderName)
		val := strings.TrimSpace(job.AuthHeader.HeaderValue)
		args = append(args,
			"-z",
			fmt.Sprintf(
				"-config replacer.full_list(0).description=warden-auth "+
					"-config replacer.full_list(0).enabled=true "+
					"-config replacer.full_list(0).matchtype=REQ_HEADER "+
					"-config replacer.full_list(0).matchstr=%s "+
					"-config replacer.full_list(0).regex=false "+
					"-config replacer.full_list(0).replacement=%s",
				name, val,
			),
		)
	}

	return args, nil
}

func (e *DockerZAPExecutor) Run(ctx context.Context, job *secscan.ClaimedScanJob) (ZAPExecResult, error) {
	if _, err := exec.LookPath("docker"); err != nil {
		return ZAPExecResult{}, errors.New("docker binary not found on PATH; Docker is required to run OWASP ZAP scans")
	}

	tmpDir, err := os.MkdirTemp("", "warden-zap-*")
	if err != nil {
		return ZAPExecResult{}, fmt.Errorf("create ZAP temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	args, err := e.BuildDockerArgs(job, tmpDir)
	if err != nil {
		return ZAPExecResult{}, err
	}

	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Env = SanitizedAgentEnv()
	var outBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf

	runErr := cmd.Run()
	logTail := tailString(outBuf.String(), maxZAPLogTailBytes)

	reportPath := filepath.Join(tmpDir, zapReportFilename)
	reportBytes, readErr := os.ReadFile(reportPath)
	if readErr != nil {
		if runErr != nil {
			return ZAPExecResult{LogTail: logTail}, fmt.Errorf("OWASP ZAP failed: %w", runErr)
		}
		return ZAPExecResult{LogTail: logTail}, fmt.Errorf("read ZAP JSON report: %w", readErr)
	}

	// OWASP ZAP baseline/api scripts exit with code 2 when warnings/alerts are found; treat any
	// produced JSON report as a completed scan unless ctx was cancelled or timed out.
	if ctx.Err() != nil {
		return ZAPExecResult{LogTail: logTail}, ctx.Err()
	}
	return ZAPExecResult{
		ReportJSON: reportBytes,
		LogTail:    logTail,
	}, nil
}

// ScanRunner claims and executes queued OWASP ZAP jobs for `warden worker`.
type ScanRunner struct {
	Client             ScanAPIClient
	Executor           ZAPExecutor
	CancelPollInterval time.Duration
	Logger             *slog.Logger
}

func (r *ScanRunner) logger() *slog.Logger {
	if r.Logger != nil {
		return r.Logger
	}
	return slog.Default()
}

func (r *ScanRunner) cancelPollInterval() time.Duration {
	if r.CancelPollInterval > 0 {
		return r.CancelPollInterval
	}
	return defaultCancelPollFreq
}

// PollOnce claims at most one queued OWASP ZAP scan job and processes it.
// Returns true when a job was claimed and processed.
func (r *ScanRunner) PollOnce(ctx context.Context) bool {
	if r == nil || r.Client == nil || r.Executor == nil {
		return false
	}
	job, err := r.Client.ClaimNextScan(ctx)
	if err != nil {
		if ctx.Err() == nil {
			r.logger().Error("failed to claim security scan job", "error", err)
		}
		return false
	}
	if job == nil {
		return false
	}
	r.ProcessJob(ctx, job)
	return true
}

// ProcessJob runs one claimed OWASP ZAP scan, polls for user cancellation, converts the report
// to SARIF 2.1.0, and submits it to Warden's API.
func (r *ScanRunner) ProcessJob(ctx context.Context, job *secscan.ClaimedScanJob) {
	log := r.logger().With("scanId", job.RunID, "source", job.Source, "target", job.TargetURL)

	timeout := time.Duration(job.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 15 * time.Minute
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var cancelled atomic.Bool
	pollDone := make(chan struct{})
	go func() {
		defer close(pollDone)
		ticker := time.NewTicker(r.cancelPollInterval())
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				st, err := r.Client.GetScanStatus(ctx, job.RunID)
				if err == nil && st == sqlc.SecurityScanStatusCancelled {
					cancelled.Store(true)
					cancel()
					return
				}
			}
		}
	}()

	startSummary := fmt.Sprintf("Running %s against %s", job.Source, job.TargetURL)
	_ = r.Client.UpdateScanProgress(ctx, job.RunID, ScanProgressPayload{
		Status:  sqlc.SecurityScanStatusRunning,
		Summary: &startSummary,
	})

	execRes, err := r.Executor.Run(runCtx, job)
	cancel()
	<-pollDone

	if cancelled.Load() {
		summary := "Scan cancelled by user"
		_ = r.Client.UpdateScanProgress(context.Background(), job.RunID, ScanProgressPayload{
			Status:  sqlc.SecurityScanStatusCancelled,
			Summary: &summary,
			LogTail: nonEmptyPtr(execRes.LogTail),
		})
		return
	}
	if err != nil {
		errMsg := err.Error()
		summary := fmt.Sprintf("%s scan failed", job.Source)
		_ = r.Client.UpdateScanProgress(context.Background(), job.RunID, ScanProgressPayload{
			Status:       sqlc.SecurityScanStatusFailed,
			Summary:      &summary,
			ErrorMessage: &errMsg,
			LogTail:      nonEmptyPtr(execRes.LogTail),
		})
		log.Warn("OWASP ZAP scan failed", "error", err)
		return
	}

	sarifPayload, err := ConvertZAPJSONToSARIF(execRes.ReportJSON)
	if err != nil {
		errMsg := fmt.Sprintf("failed to convert ZAP report to SARIF: %v", err)
		summary := "Failed to parse OWASP ZAP report"
		_ = r.Client.UpdateScanProgress(context.Background(), job.RunID, ScanProgressPayload{
			Status:       sqlc.SecurityScanStatusFailed,
			Summary:      &summary,
			ErrorMessage: &errMsg,
			LogTail:      nonEmptyPtr(execRes.LogTail),
		})
		return
	}

	if execRes.LogTail != "" {
		_ = r.Client.UpdateScanProgress(context.Background(), job.RunID, ScanProgressPayload{
			Status:  sqlc.SecurityScanStatusRunning,
			LogTail: nonEmptyPtr(execRes.LogTail),
		})
	}

	if err := r.Client.SubmitScanReport(context.Background(), job.RunID, sarifPayload); err != nil {
		errMsg := fmt.Sprintf("failed to submit SARIF report: %v", err)
		_ = r.Client.UpdateScanProgress(context.Background(), job.RunID, ScanProgressPayload{
			Status:       sqlc.SecurityScanStatusFailed,
			ErrorMessage: &errMsg,
			LogTail:      nonEmptyPtr(execRes.LogTail),
		})
		log.Error("failed to submit OWASP ZAP SARIF report", "error", err)
		return
	}
	log.Info("OWASP ZAP scan completed")
}

// ConvertZAPJSONToSARIF converts an OWASP ZAP JSON report (`-J`) into a SARIF 2.1.0 document
// so it feeds directly into Warden's standard SARIF ingestion and reconciliation pipeline.
func ConvertZAPJSONToSARIF(zapJSON []byte) ([]byte, error) {
	var raw struct {
		Version string `json:"@version"`
		Sites   []struct {
			Name   string `json:"@name"`
			Alerts []struct {
				PluginID  string `json:"pluginid"`
				Name      string `json:"name"`
				RiskCode  string `json:"riskcode"`
				Desc      string `json:"desc"`
				Solution  string `json:"solution"`
				CWEID     string `json:"cweid"`
				Instances []struct {
					URI      string `json:"uri"`
					Method   string `json:"method"`
					Evidence string `json:"evidence"`
				} `json:"instances"`
			} `json:"alerts"`
		} `json:"site"`
	}
	if err := json.Unmarshal(zapJSON, &raw); err != nil {
		return nil, fmt.Errorf("invalid OWASP ZAP JSON: %w", err)
	}

	ruleMap := make(map[string]map[string]any)
	results := make([]map[string]any, 0)

	for _, site := range raw.Sites {
		for _, alert := range site.Alerts {
			ruleID := strings.TrimSpace(alert.PluginID)
			if ruleID == "" {
				ruleID = "zap-alert"
			}
			sevLabel, level, score := zapRiskMapping(alert.RiskCode)
			tags := []string{"dast"}
			if cwe := strings.TrimSpace(alert.CWEID); cwe != "" && cwe != "-1" && cwe != "0" {
				tags = append(tags, "CWE-"+cwe)
			}

			if _, exists := ruleMap[ruleID]; !exists {
				ruleMap[ruleID] = map[string]any{
					"id":               ruleID,
					"name":             strings.TrimSpace(alert.Name),
					"shortDescription": map[string]string{"text": strings.TrimSpace(alert.Name)},
					"fullDescription":  map[string]string{"text": stripHTML(alert.Desc)},
					"help":             map[string]string{"text": stripHTML(alert.Solution)},
					"defaultConfiguration": map[string]string{
						"level": level,
					},
					"properties": map[string]any{
						"tags":              tags,
						"severity":          sevLabel,
						"security-severity": score,
					},
				}
			}

			instances := alert.Instances
			if len(instances) == 0 {
				instances = append(instances, struct {
					URI      string `json:"uri"`
					Method   string `json:"method"`
					Evidence string `json:"evidence"`
				}{URI: site.Name, Method: "GET"})
			}

			for _, inst := range instances {
				uri := strings.TrimSpace(inst.URI)
				if uri == "" {
					uri = site.Name
				}
				loc := map[string]any{
					"physicalLocation": map[string]any{
						"artifactLocation": map[string]string{"uri": uri},
					},
				}
				if ev := strings.TrimSpace(inst.Evidence); ev != "" {
					loc["physicalLocation"].(map[string]any)["region"] = map[string]any{
						"snippet": map[string]string{"text": ev},
					}
				}
				res := map[string]any{
					"ruleId":    ruleID,
					"level":     level,
					"message":   map[string]string{"text": stripHTML(alert.Desc)},
					"locations": []any{loc},
					"properties": map[string]any{
						"tags":              tags,
						"severity":          sevLabel,
						"security-severity": score,
					},
				}
				if m := strings.TrimSpace(inst.Method); m != "" {
					res["webRequest"] = map[string]string{
						"method": m,
						"target": uri,
					}
				}
				results = append(results, res)
			}
		}
	}

	rules := make([]map[string]any, 0, len(ruleMap))
	for _, rule := range ruleMap {
		rules = append(rules, rule)
	}

	doc := map[string]any{
		"version": "2.1.0",
		"runs": []any{
			map[string]any{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":    secscan.ZAPToolName,
						"version": strings.TrimSpace(raw.Version),
						"rules":   rules,
					},
				},
				"results": results,
			},
		},
	}
	return json.Marshal(doc)
}

func zapRiskMapping(riskCode string) (severity string, level string, cvss string) {
	switch strings.TrimSpace(riskCode) {
	case "3":
		return "high", "error", "7.5"
	case "2":
		return "medium", "warning", "5.3"
	case "1":
		return "low", "note", "2.5"
	default:
		return "low", "note", "1.0"
	}
}

func stripHTML(s string) string {
	cleaned := htmlTagRegex.ReplaceAllString(s, " ")
	return strings.Join(strings.Fields(cleaned), " ")
}

func tailString(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[len(s)-max:]
}

func nonEmptyPtr(s string) *string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return &s
}
