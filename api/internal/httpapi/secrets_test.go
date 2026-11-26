package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"warden/api/internal/secretscan"
	"warden/api/internal/store"
	"warden/api/internal/store/sqlc"
)

// testSecretFindings runs inside TestHTTPAPIWithPostgres, reusing its server,
// admin session (doAuthed), reader session and first project ingest token.
func testSecretFindings(
	t *testing.T,
	baseURL string,
	st *store.Store,
	doAuthed func(*http.Request) (*http.Response, error),
	readerSession string,
	projectToken string,
) {
	t.Helper()
	ctx := context.Background()

	type caller int
	const (
		asAdmin caller = iota
		asReader
	)
	call := func(who caller, method, path, body string, wantStatus int, out any) {
		t.Helper()
		var reader io.Reader
		if body != "" {
			reader = strings.NewReader(body)
		}
		req, _ := http.NewRequest(method, baseURL+path, reader)
		req.Header.Set("Content-Type", "application/json")
		var resp *http.Response
		var err error
		if who == asAdmin {
			resp, err = doAuthed(req)
		} else {
			req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: readerSession})
			resp, err = http.DefaultClient.Do(req)
		}
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != wantStatus {
			t.Fatalf("%s %s: expected %d, got %d: %s", method, path, wantStatus, resp.StatusCode, raw)
		}
		if out != nil {
			if err := json.Unmarshal(raw, out); err != nil {
				t.Fatalf("%s %s: decode: %v", method, path, err)
			}
		}
	}
	type ingestResult struct {
		Received, Created, Updated, Ignored int
	}
	ingest := func(token, body string, wantStatus int) ingestResult {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/ingest/secrets", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != wantStatus {
			t.Fatalf("ingest secrets: expected %d, got %d: %s", wantStatus, resp.StatusCode, raw)
		}
		var out ingestResult
		_ = json.Unmarshal(raw, &out)
		return out
	}

	fpLive := strings.Repeat("ab", 32)
	fpFixture := strings.Repeat("cd", 32)
	report := func(keyVersion int, findings ...string) string {
		return fmt.Sprintf(`{"scanner":"trufflehog","keyVersion":%d,"branch":"feat/x","commit":"a41f9c2","findings":[%s]}`,
			keyVersion, strings.Join(findings, ","))
	}
	finding := func(fp, file string, verified string) string {
		return fmt.Sprintf(`{"fingerprint":%q,"ruleId":"AWS","file":%q,"line":8,"commit":"a41f9c2","verified":%s}`, fp, file, verified)
	}

	// The organization has no fingerprint key yet
	ingest(projectToken, report(1, finding(fpLive, "deploy.sh", "true")), http.StatusConflict)

	// Only admins generate the key; Warden returns it once and keeps the version
	call(asReader, http.MethodPost, "/api/v1/secret-key", "", http.StatusForbidden, nil)
	var key struct {
		Key     string `json:"key"`
		Version int32  `json:"version"`
	}
	call(asAdmin, http.MethodPost, "/api/v1/secret-key", "", http.StatusCreated, &key)
	if v, _, err := secretscan.ParseKey(key.Key); err != nil || v != 1 || key.Version != 1 {
		t.Fatalf("unexpected key %+v: %v", key, err)
	}
	var keyInfo map[string]any
	call(asReader, http.MethodGet, "/api/v1/secret-key", "", http.StatusOK, &keyInfo)
	if _, leaked := keyInfo["key"]; leaked || keyInfo["version"] != float64(1) {
		t.Fatalf("unexpected key info: %+v", keyInfo)
	}

	// Raw scanner output (which carries secret values) and stale keys are refused
	ingest(projectToken, `[{"RuleID":"aws","Secret":"AKIAIOSFODNN7EXAMPLE"}]`, http.StatusBadRequest)
	ingest(projectToken, `{"scanner":"trufflehog","keyVersion":1,"findings":[],"Raw":"AKIAIOSFODNN7EXAMPLE"}`, http.StatusBadRequest)
	ingest(projectToken, report(1, `{"fingerprint":"AKIAIOSFODNN7EXAMPLE","ruleId":"AWS","file":"a","commit":"b"}`), http.StatusUnprocessableEntity)
	ingest(projectToken, report(2, finding(fpLive, "deploy.sh", "true")), http.StatusConflict)
	ingest("wdn_invalid", report(1), http.StatusUnauthorized)

	// Route alerts for the organization and ignore test fixtures in the first project
	var projects struct {
		Projects []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"projects"`
	}
	call(asAdmin, http.MethodGet, "/api/v1/projects", "", http.StatusOK, &projects)
	projectID := projects.Projects[0].ID
	tenant, err := st.EnsureDefaultTenant(ctx)
	if err != nil {
		t.Fatal(err)
	}
	channel, err := st.Queries.CreateAlertChannel(ctx, sqlc.CreateAlertChannelParams{
		OrganizationID:      tenant.Organization.ID,
		Type:                sqlc.ChannelTypeDiscord,
		Name:                "secops",
		WebhookUrlEncrypted: "unused",
		TargetHint:          "unused",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Queries.CreateAlertRule(ctx, sqlc.CreateAlertRuleParams{
		OrganizationID: tenant.Organization.ID,
		ChannelID:      channel.ID,
		MinSeverity:    sqlc.SeverityCritical,
	}); err != nil {
		t.Fatal(err)
	}
	call(asReader, http.MethodPost, "/api/v1/projects/"+projectID+"/secret-exceptions", `{"kind":"path","value":"**/testdata/**"}`, http.StatusForbidden, nil)
	call(asAdmin, http.MethodPost, "/api/v1/projects/"+projectID+"/secret-exceptions", `{"kind":"fingerprint","value":"nope"}`, http.StatusBadRequest, nil)
	call(asAdmin, http.MethodPost, "/api/v1/projects/"+projectID+"/secret-exceptions", `{"kind":"path","value":"**/testdata/**"}`, http.StatusCreated, nil)

	// secretAlerts returns, per queued secret alert, the files it lists.
	secretAlerts := func() [][]string {
		t.Helper()
		rows, err := st.Pool.Query(ctx, `
			SELECT ARRAY(SELECT s->>'file' FROM jsonb_array_elements(message->'secrets') s)
			FROM alert_delivery
			WHERE message->>'kind' = 'new_secrets'
			ORDER BY next_attempt_at`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out [][]string
		for rows.Next() {
			var files []string
			if err := rows.Scan(&files); err != nil {
				t.Fatal(err)
			}
			out = append(out, files)
		}
		return out
	}

	// One live secret committed twice plus an ignored fixture: one finding, one alert
	body := report(1,
		finding(fpFixture, "pkg/testdata/keys.env", "null"),
		finding(fpLive, "deploy.sh", "true"),
		finding(fpLive, "scripts/deploy-old.sh", "null"),
	)
	if got := ingest(projectToken, body, http.StatusOK); got != (ingestResult{Received: 3, Created: 1, Updated: 1, Ignored: 1}) {
		t.Fatalf("unexpected first ingest: %+v", got)
	}
	if got := ingest(projectToken, body, http.StatusOK); got != (ingestResult{Received: 3, Created: 0, Updated: 2, Ignored: 1}) {
		t.Fatalf("unexpected repeated ingest: %+v", got)
	}
	if alerts := secretAlerts(); len(alerts) != 1 || len(alerts[0]) != 1 || alerts[0][0] != "deploy.sh" {
		t.Fatalf("expected one secret alert for deploy.sh, got %v", alerts)
	}

	// The same credential leaks in a second project of the organization
	var second struct {
		Project struct {
			ID string `json:"id"`
		} `json:"project"`
		IngestToken struct {
			Token string `json:"token"`
		} `json:"ingestToken"`
	}
	call(asAdmin, http.MethodPost, "/api/v1/projects", `{"name":"billing-worker","repoRef":"org/billing-worker"}`, http.StatusCreated, &second)
	if got := ingest(second.IngestToken.Token, report(1, finding(fpLive, "config/prod.env", "true")), http.StatusOK); got.Created != 1 {
		t.Fatalf("unexpected second project ingest: %+v", got)
	}

	type secretList struct {
		Total   int `json:"total"`
		Secrets []struct {
			ID        string  `json:"id"`
			ProjectID string  `json:"projectId"`
			File      string  `json:"file"`
			Status    string  `json:"status"`
			Verified  *bool   `json:"verified"`
			Branch    *string `json:"branch"`
		} `json:"secrets"`
	}
	var list secretList
	call(asReader, http.MethodGet, "/api/v1/secret-findings", "", http.StatusOK, &list)
	if list.Total != 2 {
		t.Fatalf("expected 2 open secrets, got %+v", list)
	}
	call(asAdmin, http.MethodGet, "/api/v1/secret-findings?projectId="+projectID, "", http.StatusOK, &list)
	if list.Total != 1 || list.Secrets[0].File != "deploy.sh" || list.Secrets[0].Verified == nil || !*list.Secrets[0].Verified ||
		list.Secrets[0].Branch == nil || *list.Secrets[0].Branch != "feat/x" {
		t.Fatalf("unexpected project secrets: %+v", list)
	}
	call(asAdmin, http.MethodGet, "/api/v1/secret-findings?status=resolved", "", http.StatusBadRequest, nil)
	secretID := list.Secrets[0].ID

	var detail struct {
		Events []struct {
			EventType string `json:"eventType"`
		} `json:"events"`
		Related []struct {
			ProjectID string `json:"projectId"`
		} `json:"related"`
	}
	call(asReader, http.MethodGet, "/api/v1/secret-findings/"+secretID, "", http.StatusOK, &detail)
	if len(detail.Events) != 1 || detail.Events[0].EventType != "detected" || len(detail.Related) != 1 || detail.Related[0].ProjectID != second.Project.ID {
		t.Fatalf("unexpected detail: %+v", detail)
	}

	// Rotating the credential closes it in every project the user maintains
	call(asReader, http.MethodPatch, "/api/v1/secret-findings/"+secretID, `{"status":"rotated","note":"Chave revogada no IAM"}`, http.StatusForbidden, nil)
	call(asAdmin, http.MethodPatch, "/api/v1/secret-findings/"+secretID, `{"status":"rotated","note":"ok"}`, http.StatusBadRequest, nil)
	call(asAdmin, http.MethodPatch, "/api/v1/secret-findings/"+secretID, `{"status":"rotated","note":"Chave revogada no IAM","addException":true}`, http.StatusBadRequest, nil)
	var patched struct {
		AlsoRotated int `json:"alsoRotated"`
	}
	call(asAdmin, http.MethodPatch, "/api/v1/secret-findings/"+secretID, `{"status":"rotated","note":"Chave revogada no IAM"}`, http.StatusOK, &patched)
	if patched.AlsoRotated != 1 {
		t.Fatalf("expected the second project to rotate too, got %+v", patched)
	}
	call(asAdmin, http.MethodPatch, "/api/v1/secret-findings/"+secretID, `{"status":"rotated","note":"Chave revogada no IAM"}`, http.StatusConflict, nil)
	call(asAdmin, http.MethodGet, "/api/v1/secret-findings", "", http.StatusOK, &list)
	if list.Total != 0 {
		t.Fatalf("expected no open secrets after rotation, got %+v", list)
	}

	// Seeing a rotated value again in history does not reopen it or alert again
	if got := ingest(projectToken, body, http.StatusOK); got.Created != 0 {
		t.Fatalf("rotated secret was recreated: %+v", got)
	}
	call(asAdmin, http.MethodGet, "/api/v1/secret-findings?status=all", "", http.StatusOK, &list)
	for _, s := range list.Secrets {
		if s.Status != "rotated" {
			t.Fatalf("expected every secret rotated, got %+v", list)
		}
	}
	if alerts := secretAlerts(); len(alerts) != 2 {
		t.Fatalf("expected alerts only for the two first detections, got %d", len(alerts))
	}

	// Reopen, then dismiss as a false positive and ignore the fingerprint from now on
	call(asAdmin, http.MethodPatch, "/api/v1/secret-findings/"+secretID, `{"status":"open"}`, http.StatusOK, nil)
	call(asAdmin, http.MethodPatch, "/api/v1/secret-findings/"+secretID, `{"status":"false_positive","note":"Chave de exemplo da AWS","addException":true}`, http.StatusOK, nil)
	var exceptions struct {
		Exceptions []struct {
			ID    string `json:"id"`
			Kind  string `json:"kind"`
			Value string `json:"value"`
		} `json:"exceptions"`
	}
	call(asReader, http.MethodGet, "/api/v1/projects/"+projectID+"/secret-exceptions", "", http.StatusOK, &exceptions)
	if len(exceptions.Exceptions) != 2 || exceptions.Exceptions[1].Kind != "fingerprint" || exceptions.Exceptions[1].Value != fpLive {
		t.Fatalf("unexpected exceptions: %+v", exceptions)
	}
	if got := ingest(projectToken, body, http.StatusOK); got.Ignored != 3 {
		t.Fatalf("expected every finding ignored, got %+v", got)
	}
	call(asAdmin, http.MethodGet, "/api/v1/secret-findings/"+secretID, "", http.StatusOK, &detail)
	if len(detail.Events) != 4 {
		t.Fatalf("expected detected + rotated + reopened + false positive events, got %+v", detail.Events)
	}
	call(asAdmin, http.MethodDelete, "/api/v1/projects/"+projectID+"/secret-exceptions/"+exceptions.Exceptions[1].ID, "", http.StatusOK, nil)
	call(asAdmin, http.MethodDelete, "/api/v1/projects/"+projectID+"/secret-exceptions/"+exceptions.Exceptions[1].ID, "", http.StatusNotFound, nil)

	// Rotating the organization key invalidates CI jobs still using the old one
	call(asAdmin, http.MethodPost, "/api/v1/secret-key", "", http.StatusCreated, &key)
	if key.Version != 2 {
		t.Fatalf("expected key v2, got %+v", key)
	}
	ingest(projectToken, report(1, finding(fpLive, "deploy.sh", "true")), http.StatusConflict)
}
