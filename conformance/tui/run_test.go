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

package tui

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/cucumber/godog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/conformance"
)

// keys writes each key as its own read, since keys read together make
// one key message.
func keys(t *testing.T, presses ...string) io.Reader {
	t.Helper()
	r, w := io.Pipe()
	go func() {
		for _, k := range presses {
			_, _ = io.WriteString(w, k)
			time.Sleep(200 * time.Millisecond)
		}
	}()
	t.Cleanup(func() { _ = w.Close() })
	return r
}

// TestRunFinishesTheRunAndPrintsTheReport drives Run with c, which runs
// to the end without pausing, and q, which leaves, and checks godog's
// report and exit code come out as the plain runner's would.
func TestRunFinishesTheRunAndPrintsTheReport(t *testing.T) {
	target := &conformance.Target{BaseURL: healthy(t).URL}
	var out, errb bytes.Buffer
	status := Run(Options{
		Godog: godog.Options{
			Format:         conformance.FormatPretty,
			NoColors:       true,
			Strict:         true,
			FS:             conformance.Features,
			Paths:          []string{conformance.SuiteCore.Path()},
			Tags:           "@health,@version",
			DefaultContext: conformance.WithTarget(context.Background(), target),
		},
		Target: target,
		Steps:  conformance.Steps,
		Stdout: &out,
		Stderr: &errb,
		Input:  keys(t, "c", "q"),
		Output: io.Discard,
	})
	assert.Equal(t, 0, status)
	assert.Contains(t, out.String(), "2 passed, 0 failed, 0 skipped")
	assert.Empty(t, errb.String())
	assert.NotNil(t, target.HTTPClient, "the target's client records")
}

func TestRunRefusesOptionsGodogCannotUse(t *testing.T) {
	target := &conformance.Target{BaseURL: "http://127.0.0.1:1"}
	var out, errb bytes.Buffer
	status := Run(Options{
		Godog:  godog.Options{FS: conformance.Features, Paths: []string{"features/nope"}},
		Target: target,
		Steps:  conformance.Steps,
		Stdout: &out,
		Stderr: &errb,
		Input:  strings.NewReader(""),
		Output: io.Discard,
	})
	require.Equal(t, exitUsage, status)
	assert.Contains(t, errb.String(), "dnsid-conformance:")
}
