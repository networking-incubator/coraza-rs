// Copyright 2026 Coraza Rust Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestInterruptedStartup(t *testing.T) {
	if mode := os.Getenv("CORAZA_TEST_INTERRUPT"); mode != "" {
		if err := run(false, mode == "keep"); err == nil {
			t.Fatal("interrupted startup succeeded")
		}
		return
	}
	for _, mode := range []string{"cleanup", "keep"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			// No Docker daemon or fixed host port is needed. Begin a long wait only after
			// recording the up invocation so the parent can interrupt the child reliably.
			stub := `#!/bin/sh
if [ "$2" = up ]; then
    sleep 5 &
    echo "$*" >> calls
    wait
else
    echo "$*" >> calls
fi
`
			if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(stub), 0o755); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			binary, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(ctx, binary, "-test.run=^TestInterruptedStartup$")
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "CORAZA_TEST_INTERRUPT="+mode, "PATH="+dir+":"+os.Getenv("PATH"), wasmEnv+"="+binary)
			// The fake plugin inherits stdout. Wait reports ErrWaitDelay if it
			// survives cancellation and keeps the pipe open.
			cmd.Stdout = &bytes.Buffer{}
			cmd.WaitDelay = time.Second
			cmd.Stderr = os.Stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			calls := filepath.Join(dir, "calls")
			for ctx.Err() == nil {
				data, _ := os.ReadFile(calls)
				if strings.Contains(string(data), "compose up") {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
				t.Error(err)
			}
			if err := cmd.Wait(); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(calls)
			if err != nil {
				t.Fatal(err)
			}
			want := 1
			if mode == "keep" {
				want = 0
			}
			if strings.Count(string(data), "compose down --remove-orphans") != want {
				t.Fatalf("unexpected calls %s", data)
			}
		})
	}
}
