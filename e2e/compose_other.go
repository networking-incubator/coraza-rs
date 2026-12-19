// Copyright 2026 Coraza Rust Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package main

import "os/exec"

// Keep the default CommandContext cancellation on platforms without Unix process groups.
func setComposeCancellation(_ *exec.Cmd) {}
