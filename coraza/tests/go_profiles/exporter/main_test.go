// Copyright 2026 Coraza Rust Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSourceCommitUsesVersionSpecificOrigin(t *testing.T) {
	cache := t.TempDir()
	t.Setenv("GOMODCACHE", cache)
	dir := filepath.Join(cache, "cache", "download", corazaModule, "@v")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ version, hash string }{
		{"v3.1.0", strings.Repeat("a", 40)}, {"v3.2.0", strings.Repeat("b", 40)}, {"v3.3.0", ""},
	} {
		body := fmt.Sprintf("{\"Version\":%q,\"Origin\":{\"Hash\":%q}}", tc.version, tc.hash)
		if err := os.WriteFile(filepath.Join(dir, tc.version+".info"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		got, err := sourceCommit(tc.version)
		if got != tc.hash || (err != nil) != (tc.hash == "") {
			t.Fatalf("%s got %q, %v", tc.version, got, err)
		}
	}
}
