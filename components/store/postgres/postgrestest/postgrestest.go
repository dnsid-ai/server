// Copyright 2026 Known Systems AI, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package postgrestest gives a test an empty Postgres database on the
// server DNSID_TEST_POSTGRES names, or else in a container it starts, and
// fails the test when it can do neither.
package postgrestest

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"sync"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib" // registers the "pgx" driver
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// Env names a connection URL for a server on which the tests may create
// and drop databases. Without it the tests start a container from Image.
const (
	Env   = "DNSID_TEST_POSTGRES"
	Image = "postgres:18-alpine"
)

var (
	once      sync.Once
	server    *url.URL
	container testcontainers.Container
	errServer error
)

// Main runs the package's tests, then stops the container if one was
// started. Call it from TestMain: os.Exit(postgrestest.Main(m)).
func Main(m *testing.M) int {
	code := m.Run()
	if container != nil {
		_ = testcontainers.TerminateContainer(container)
	}
	return code
}

// NewDatabase creates an empty database, drops it when t ends, and
// returns its connection URL.
func NewDatabase(t testing.TB) string {
	t.Helper()
	once.Do(func() { server, errServer = find() })
	if errServer != nil {
		t.Fatalf("postgres tests need %s or Docker: %v", Env, errServer)
	}
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	name := "dnsid_test_" + hex.EncodeToString(b)

	admin, err := sql.Open("pgx", server.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = admin.Close() }()
	if _, err := admin.ExecContext(t.Context(), `CREATE DATABASE `+name); err != nil {
		t.Fatalf("creating a test database: %v", err)
	}
	t.Cleanup(func() {
		admin, err := sql.Open("pgx", server.String())
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = admin.Close() }()
		if _, err := admin.ExecContext(context.Background(), `DROP DATABASE `+name+` WITH (FORCE)`); err != nil {
			t.Errorf("dropping test database %s: %v", name, err)
		}
	})
	u := *server
	u.Path = "/" + name
	return u.String()
}

// find returns the server Env names, or starts one in a container.
func find() (*url.URL, error) {
	if s := os.Getenv(Env); s != "" {
		u, err := url.Parse(s)
		if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
			return nil, fmt.Errorf("%s must be a postgres:// URL", Env)
		}
		return u, nil
	}
	ctx := context.Background()
	c, err := testcontainers.Run(ctx, Image,
		testcontainers.WithEnv(map[string]string{"POSTGRES_PASSWORD": "test"}),
		testcontainers.WithExposedPorts("5432/tcp"),
		// The image starts the server twice, the first time to run its
		// init scripts, so the second ready line means it is up.
		testcontainers.WithWaitStrategy(wait.ForLog("database system is ready to accept connections").WithOccurrence(2)),
	)
	if c != nil {
		container = c
	}
	if err != nil {
		return nil, err
	}
	host, err := c.Host(ctx)
	if err != nil {
		return nil, err
	}
	port, err := c.MappedPort(ctx, "5432/tcp")
	if err != nil {
		return nil, err
	}
	return url.Parse(fmt.Sprintf("postgres://postgres:test@%s:%s/postgres?sslmode=disable", host, port.Port()))
}
