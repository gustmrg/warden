package httpapi

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"warden/api/internal/auth"
	"warden/api/internal/crypto"
	"warden/api/internal/store"
	"warden/api/internal/store/sqlc"
)

func TestMultiOrgIsolationWithPostgres(t *testing.T) {
	adminURL := os.Getenv("TEST_POSTGRES_URL")
	if adminURL == "" {
		t.Skip("set TEST_POSTGRES_URL to a PostgreSQL instance allowing CREATE DATABASE")
	}
	ctx := context.Background()
	adminConn, err := pgx.Connect(ctx, adminURL)
	if err != nil {
		t.Fatalf("connect admin postgres: %v", err)
	}
	defer adminConn.Close(ctx)

	dbName := "warden_multiorg_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := adminConn.Exec(ctx, "CREATE DATABASE "+dbName); err != nil {
		t.Fatalf("create db: %v", err)
	}
	t.Cleanup(func() {
		_, _ = adminConn.Exec(context.Background(), fmt.Sprintf("DROP DATABASE IF EXISTS %s WITH (FORCE)", dbName))
	})
	u, err := url.Parse(adminURL)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + dbName
	st, err := store.Open(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if err := store.Migrate(ctx, st.Pool); err != nil {
		t.Fatal(err)
	}

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	secrets := crypto.NewSecretBox(key)
	authSvc := auth.NewService(st, auth.Options{SessionTTL: time.Hour})
	ts := httptest.NewServer(NewServer(st, secrets, authSvc, nil, nil, nil, nil, nil, nil, "", "", nil).Handler())
	t.Cleanup(ts.Close)

	orgA, err := st.Queries.CreateOrganization(ctx, "Org Alpha")
	if err != nil {
		t.Fatal(err)
	}
	orgB, err := st.Queries.CreateOrganization(ctx, "Org Beta")
	if err != nil {
		t.Fatal(err)
	}

	createAdminToken := func(orgID uuid.UUID, email string) string {
		t.Helper()
		user, err := st.Queries.CreateUser(ctx, sqlc.CreateUserParams{
			OrganizationID: orgID,
			Lower:          email,
			Name:           email,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Queries.UpsertRoleAssignment(ctx, sqlc.UpsertRoleAssignmentParams{
			OrganizationID: orgID,
			UserID:         user.ID,
			Role:           sqlc.UserRoleAdmin,
			ScopeType:      sqlc.RoleScopeTypeOrganization,
			ScopeID:        orgID,
		}); err != nil {
			t.Fatal(err)
		}
		rawToken, prefix, hash, err := crypto.GenerateUserAPIToken()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Queries.CreateUserAPIToken(ctx, sqlc.CreateUserAPITokenParams{
			UserID:      user.ID,
			Name:        "test",
			TokenPrefix: prefix,
			TokenHash:   hash,
			Scopes:      []string{auth.ScopeRead, auth.ScopeWrite},
		}); err != nil {
			t.Fatal(err)
		}
		return rawToken
	}

	tokenA := createAdminToken(orgA.ID, "admin@alpha.test")
	tokenB := createAdminToken(orgB.ID, "admin@beta.test")

	do := func(token, method, path, body string, out any) (int, string) {
		t.Helper()
		req, err := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if out != nil && resp.StatusCode < 300 {
			if err := json.Unmarshal(raw, out); err != nil {
				t.Fatalf("%s %s decode %q: %v", method, path, raw, err)
			}
		}
		return resp.StatusCode, string(raw)
	}

	// 1. Two organizations creating projects with the exact same name stay isolated.
	var createdA, createdB struct {
		Project struct {
			ID   uuid.UUID `json:"id"`
			Name string    `json:"name"`
		} `json:"project"`
	}
	if code, body := do(tokenA, "POST", "/api/v1/projects", `{"name":"billing-api"}`, &createdA); code != http.StatusCreated {
		t.Fatalf("orgA create project = %d (%s)", code, body)
	}
	if code, body := do(tokenB, "POST", "/api/v1/projects", `{"name":"billing-api"}`, &createdB); code != http.StatusCreated {
		t.Fatalf("orgB create project = %d (%s)", code, body)
	}
	if createdA.Project.ID == createdB.Project.ID {
		t.Fatal("expected distinct project IDs across organizations")
	}

	var listA, listB struct {
		Projects []struct {
			ID uuid.UUID `json:"id"`
		} `json:"projects"`
	}
	if code, body := do(tokenA, "GET", "/api/v1/projects", "", &listA); code != http.StatusOK {
		t.Fatalf("orgA list projects = %d (%s)", code, body)
	}
	if code, body := do(tokenB, "GET", "/api/v1/projects", "", &listB); code != http.StatusOK {
		t.Fatalf("orgB list projects = %d (%s)", code, body)
	}
	if len(listA.Projects) != 1 || listA.Projects[0].ID != createdA.Project.ID {
		t.Fatalf("orgA projects leaked or missing: %+v", listA.Projects)
	}
	if len(listB.Projects) != 1 || listB.Projects[0].ID != createdB.Project.ID {
		t.Fatalf("orgB projects leaked or missing: %+v", listB.Projects)
	}

	// 2. Git credentials are isolated by organization (no cross-org list/update/delete, GitHub preserved).
	var credA struct {
		Credential struct {
			ID uuid.UUID `json:"id"`
		} `json:"credential"`
	}
	if code, body := do(tokenA, "POST", "/api/v1/git-credentials", `{"name":"prod-github","provider":"github","token":"ghp_1234567890abcdef"}`, &credA); code != http.StatusCreated {
		t.Fatalf("orgA create git cred = %d (%s)", code, body)
	}
	var credListB struct {
		Credentials []struct {
			ID uuid.UUID `json:"id"`
		} `json:"credentials"`
	}
	if code, body := do(tokenB, "GET", "/api/v1/git-credentials", "", &credListB); code != http.StatusOK {
		t.Fatalf("orgB list git creds = %d (%s)", code, body)
	}
	if len(credListB.Credentials) != 0 {
		t.Fatalf("orgB saw orgA git credentials: %+v", credListB.Credentials)
	}
	if code, _ := do(tokenB, "PATCH", "/api/v1/git-credentials/"+credA.Credential.ID.String(), `{"name":"hijacked"}`, nil); code != http.StatusNotFound {
		t.Fatalf("orgB patch orgA git cred = %d, want 404", code)
	}
	if code, _ := do(tokenB, "DELETE", "/api/v1/git-credentials/"+credA.Credential.ID.String(), "", nil); code != http.StatusNotFound {
		t.Fatalf("orgB delete orgA git cred = %d, want 404", code)
	}

	// 3. integration_connection store queries isolate organizations and handle rotate/revoke safely.
	encA, err := secrets.Encrypt(`{"apiKey":"lin_api_secret_alpha"}`)
	if err != nil {
		t.Fatal(err)
	}
	encB, err := secrets.Encrypt(`{"apiKey":"lin_api_secret_beta"}`)
	if err != nil {
		t.Fatal(err)
	}

	connA, err := st.Queries.CreateIntegrationConnection(ctx, sqlc.CreateIntegrationConnectionParams{
		OrganizationID:       orgA.ID,
		Provider:             sqlc.IntegrationProviderLinear,
		AuthKind:             sqlc.IntegrationAuthKindApiKey,
		Name:                 "Linear Workspace",
		BaseUrl:              "https://api.linear.app",
		CredentialsEncrypted: encA,
		TokenHint:            "lin_••••lpha",
		ConfigJson:           []byte(`{}`),
		WriteEnabled:         false,
		Status:               sqlc.IntegrationStatusActive,
	})
	if err != nil {
		t.Fatalf("create connA: %v", err)
	}
	connB, err := st.Queries.CreateIntegrationConnection(ctx, sqlc.CreateIntegrationConnectionParams{
		OrganizationID:       orgB.ID,
		Provider:             sqlc.IntegrationProviderLinear,
		AuthKind:             sqlc.IntegrationAuthKindApiKey,
		Name:                 "Linear Workspace",
		BaseUrl:              "https://api.linear.app",
		CredentialsEncrypted: encB,
		TokenHint:            "lin_••••beta",
		ConfigJson:           []byte(`{}`),
		WriteEnabled:         false,
		Status:               sqlc.IntegrationStatusActive,
	})
	if err != nil {
		t.Fatalf("create connB with same name in another org should succeed: %v", err)
	}
	if connA.WriteEnabled || connB.WriteEnabled {
		t.Fatal("expected write_enabled to default to false")
	}

	if _, err := st.Queries.GetIntegrationConnectionByIDAndOrg(ctx, sqlc.GetIntegrationConnectionByIDAndOrgParams{
		ID:             connA.ID,
		OrganizationID: orgB.ID,
	}); err != pgx.ErrNoRows {
		t.Fatalf("expected pgx.ErrNoRows for cross-org integration lookup, got %v", err)
	}

	revoked, err := st.Queries.RevokeIntegrationConnection(ctx, sqlc.RevokeIntegrationConnectionParams{
		ID:             connA.ID,
		OrganizationID: orgA.ID,
	})
	if err != nil {
		t.Fatalf("revoke connA: %v", err)
	}
	if revoked.Status != sqlc.IntegrationStatusRevoked || revoked.RevokedAt == nil || revoked.WriteEnabled {
		t.Fatalf("unexpected revoked state: %+v", revoked)
	}
	storedAfterRevoke, err := st.Queries.GetIntegrationConnectionByIDAndOrg(ctx, sqlc.GetIntegrationConnectionByIDAndOrgParams{
		ID:             connA.ID,
		OrganizationID: orgA.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if storedAfterRevoke.CredentialsEncrypted != "" {
		t.Fatal("expected revoked connection to clear credentials_encrypted")
	}

	// 4. Results of a test or sync that started before a revoke or rotate must not touch the row.
	getConn := func(id uuid.UUID) sqlc.IntegrationConnection {
		t.Helper()
		conn, err := st.Queries.GetIntegrationConnectionByIDAndOrg(ctx, sqlc.GetIntegrationConnectionByIDAndOrgParams{
			ID:             id,
			OrganizationID: orgB.ID,
		})
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}
	now := time.Now()
	recordTest := func(encrypted string) error {
		_, err := st.Queries.RecordIntegrationConnectionTestResult(ctx, sqlc.RecordIntegrationConnectionTestResultParams{
			ID:                   connB.ID,
			OrganizationID:       orgB.ID,
			Status:               sqlc.IntegrationStatusActive,
			LastTestedAt:         &now,
			CredentialsEncrypted: encrypted,
		})
		return err
	}
	recordSync := func(encrypted string) error {
		_, err := st.Queries.RecordIntegrationConnectionSyncResult(ctx, sqlc.RecordIntegrationConnectionSyncResultParams{
			ID:                   connB.ID,
			OrganizationID:       orgB.ID,
			Status:               sqlc.IntegrationStatusActive,
			LastSyncedAt:         &now,
			CredentialsEncrypted: encrypted,
		})
		return err
	}
	assertIgnored := func(step, encrypted string) {
		t.Helper()
		before := getConn(connB.ID)
		if err := recordTest(encrypted); !errors.Is(err, pgx.ErrNoRows) {
			t.Errorf("test result after %s: err = %v, want pgx.ErrNoRows", step, err)
		}
		if err := recordSync(encrypted); !errors.Is(err, pgx.ErrNoRows) {
			t.Errorf("sync result after %s: err = %v, want pgx.ErrNoRows", step, err)
		}
		if after := getConn(connB.ID); !reflect.DeepEqual(before, after) {
			t.Errorf("stale result after %s changed the row:\nbefore %+v\nafter  %+v", step, before, after)
		}
	}

	if err := recordTest(encB); err != nil {
		t.Fatalf("record current test result: %v", err)
	}
	if err := recordSync(encB); err != nil {
		t.Fatalf("record current sync result: %v", err)
	}

	// Same plaintext on purpose: only the nonce tells the two ciphertexts apart.
	encRotated, err := secrets.Encrypt(`{"apiKey":"lin_api_secret_beta"}`)
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := st.Queries.RotateIntegrationConnectionCredentials(ctx, sqlc.RotateIntegrationConnectionCredentialsParams{
		ID:                           connB.ID,
		OrganizationID:               orgB.ID,
		AuthKind:                     sqlc.IntegrationAuthKindApiKey,
		CredentialsEncrypted:         encRotated,
		PreviousCredentialsEncrypted: encB,
		TokenHint:                    "lin_••••beta",
	})
	if err != nil {
		t.Fatalf("rotate connB: %v", err)
	}
	if rotated.LastTestedAt != nil {
		t.Errorf("last_tested_at after rotate = %v, want nil", rotated.LastTestedAt)
	}
	assertIgnored("rotate", encB)

	if _, err := st.Queries.RevokeIntegrationConnection(ctx, sqlc.RevokeIntegrationConnectionParams{
		ID:             connB.ID,
		OrganizationID: orgB.ID,
	}); err != nil {
		t.Fatalf("revoke connB: %v", err)
	}
	assertIgnored("revoke", encRotated)
	// Revoking blanks the ciphertext, so an empty value must not count as a match.
	assertIgnored("revoke with empty credentials", "")
}
