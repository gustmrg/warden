package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"warden/api/internal/store/sqlc"
)

type Store struct {
	Pool    *pgxpool.Pool
	Queries *sqlc.Queries
}

func Open(ctx context.Context, databaseURL string) (*Store, error) {
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return nil, fmt.Errorf("connect to Postgres: %w", err)
	}
	return &Store{
		Pool:    pool,
		Queries: sqlc.New(pool),
	}, nil
}

func (s *Store) Close() {
	s.Pool.Close()
}

func (s *Store) Ping(ctx context.Context) error {
	var one int
	return s.Pool.QueryRow(ctx, "SELECT 1").Scan(&one)
}

func (s *Store) WithTx(ctx context.Context, fn func(q *sqlc.Queries) error) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	if err := fn(s.Queries.WithTx(tx)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

type DefaultTenant struct {
	Organization sqlc.Organization
	Group        sqlc.ClientGroup
}

// EnsureDefaultTenant makes sure a default organization and group exist.
func (s *Store) EnsureDefaultTenant(ctx context.Context) (DefaultTenant, error) {
	org, err := s.Queries.GetFirstOrganization(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		org, err = s.Queries.CreateOrganization(ctx, "Default organization")
	}
	if err != nil {
		return DefaultTenant{}, fmt.Errorf("ensure default organization: %w", err)
	}

	group, err := s.Queries.GetFirstClientGroup(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		group, err = s.Queries.CreateClientGroup(ctx, sqlc.CreateClientGroupParams{
			OrganizationID: org.ID,
			Name:           "Personal",
		})
	}
	if err != nil {
		return DefaultTenant{}, fmt.Errorf("ensure default group: %w", err)
	}

	return DefaultTenant{Organization: org, Group: group}, nil
}
