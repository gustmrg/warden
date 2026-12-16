package secscan

import (
	"errors"
	"testing"
	"time"

	"warden/api/internal/store/sqlc"
)

func TestValidateZAPScanPolicy(t *testing.T) {
	now := time.Now().UTC()
	openapi := "https://staging.example.com/openapi.json"

	t.Run("unverified target rejected", func(t *testing.T) {
		_, err := ValidateZAPScanPolicy(sqlc.ProjectTarget{
			Environment: sqlc.TargetEnvironmentStaging,
		}, sqlc.TargetScanProfileZapBaseline)
		if !errors.Is(err, ErrTargetUnverified) {
			t.Fatalf("got %v, want ErrTargetUnverified", err)
		}
	})

	t.Run("verified baseline allowed on production or staging", func(t *testing.T) {
		src, err := ValidateZAPScanPolicy(sqlc.ProjectTarget{
			Environment: sqlc.TargetEnvironmentProduction,
			VerifiedAt:  &now,
		}, sqlc.TargetScanProfileZapBaseline)
		if err != nil || src != sqlc.SecurityScanSourceZapBaseline {
			t.Fatalf("got src=%q err=%v, want zap_baseline", src, err)
		}
	})

	t.Run("zap_api blocked on production", func(t *testing.T) {
		_, err := ValidateZAPScanPolicy(sqlc.ProjectTarget{
			Environment: sqlc.TargetEnvironmentProduction,
			VerifiedAt:  &now,
			OpenapiUrl:  &openapi,
		}, sqlc.TargetScanProfileZapApi)
		if !errors.Is(err, ErrProductionDisallowed) {
			t.Fatalf("got %v, want ErrProductionDisallowed", err)
		}
	})

	t.Run("zap_api requires openapi url", func(t *testing.T) {
		_, err := ValidateZAPScanPolicy(sqlc.ProjectTarget{
			Environment: sqlc.TargetEnvironmentStaging,
			VerifiedAt:  &now,
		}, sqlc.TargetScanProfileZapApi)
		if !errors.Is(err, ErrMissingOpenAPIURL) {
			t.Fatalf("got %v, want ErrMissingOpenAPIURL", err)
		}
	})

	t.Run("zap_api allowed on verified staging with openapi", func(t *testing.T) {
		src, err := ValidateZAPScanPolicy(sqlc.ProjectTarget{
			Environment: sqlc.TargetEnvironmentStaging,
			VerifiedAt:  &now,
			OpenapiUrl:  &openapi,
		}, sqlc.TargetScanProfileZapApi)
		if err != nil || src != sqlc.SecurityScanSourceZapApi {
			t.Fatalf("got src=%q err=%v, want zap_api", src, err)
		}
	})
}
