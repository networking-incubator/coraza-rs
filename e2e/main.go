// Copyright 2026 Coraza Rust Contributors
// SPDX-License-Identifier: Apache-2.0

// Command e2e renders an Envoy config carrying the coraza e2e directives, starts it
// with an httpbin upstream through docker compose and runs the coraza e2e suite.
package main

import (
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"text/template"

	"github.com/corazawaf/coraza/v3/http/e2e"
)

//go:embed envoy.yaml.tmpl
var envoyTmpl string

// Must match the default in compose.yaml; docker compose reads the variable itself.
const (
	wasmEnv     = "ENVOY_CORAZA_WASM"
	defaultWasm = "../target/wasm32-wasip1/release/envoy_coraza.wasm"
)

func main() {
	renderOnly := flag.Bool("render-only", false, "write .gen/envoy.yaml and exit")
	keep := flag.Bool("keep", false, "leave the compose stack running afterwards")
	flag.Parse()

	if err := run(*renderOnly, *keep); err != nil {
		fmt.Printf("[Fail] %s\n", err)
		os.Exit(1)
	}
}

func run(renderOnly, keep bool) (err error) {
	if err := render(".gen/envoy.yaml"); err != nil {
		return fmt.Errorf("render envoy config: %w", err)
	}
	if renderOnly {
		return nil
	}
	wasm := os.Getenv(wasmEnv)
	if wasm == "" {
		wasm = defaultWasm
	}
	if _, err := os.Stat(wasm); err != nil {
		return fmt.Errorf("%w (set %s or run `make build-envoy-wasm` in the repo root)", err, wasmEnv)
	}
	// Deferred calls run last-in first-out: the logs print before down removes the containers,
	// and a failed startup is covered as well.
	if !keep {
		defer docker("down", "--remove-orphans")
	}
	defer func() {
		if err != nil {
			_ = docker("logs", "--no-color")
		}
	}()
	// Recreate so bind-mounted file changes are not hidden by a stack left running by -keep.
	if err = docker("up", "-d", "--wait", "--force-recreate"); err != nil {
		return err
	}
	return e2e.Run(e2e.Config{
		ProxiedEntrypoint: "localhost:8080",
		HttpbinEntrypoint: "localhost:8081",
	})
}

// render writes the Envoy config with e2e.Directives as the filter's only policy.
func render(out string) error {
	cfg, err := json.MarshalIndent(map[string]any{
		"directives_map":     map[string]string{"e2e": e2e.Directives},
		"default_directives": "e2e",
	}, "", "  ")
	if err != nil {
		return err
	}
	// Indent the JSON to sit inside the YAML block scalar.
	indented := "                              " + strings.ReplaceAll(string(cfg), "\n", "\n                              ")

	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		return err
	}
	f, err := os.Create(out)
	if err != nil {
		return err
	}
	return errors.Join(template.Must(template.New("envoy").Parse(envoyTmpl)).Execute(f, map[string]string{"Config": indented}), f.Close())
}

func docker(args ...string) error {
	cmd := exec.Command("docker", append([]string{"compose"}, args...)...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}
