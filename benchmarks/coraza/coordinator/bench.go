// Copyright 2026 Coraza Rust Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"
)

// cargoArtifact is the subset of a cargo JSON message used to find the built
// bench executable.
type cargoArtifact struct {
	Reason     string `json:"reason"`
	Executable string `json:"executable"`
	Target     struct {
		Name string   `json:"name"`
		Kind []string `json:"kind"`
	} `json:"target"`
}

// runBenchCommand implements the bench subcommand: identity validation,
// correctness gate, one build per driver and the paired timing protocol.
func runBenchCommand(args []string) (retErr error) {
	cfg, err := parseConfig("bench", args)
	if err != nil {
		return err
	}
	if cfg == nil {
		return nil
	}
	workload, err := loadWorkload(cfg.workloads)
	if err != nil {
		return err
	}
	runDir, err := createRunDir(cfg.outputRoot, "bench")
	if err != nil {
		return fmt.Errorf("create artifact directory: %w", err)
	}
	result := benchResult{
		SchemaVersion: resultSchemaVersion,
		Kind:          "bench",
		RunID:         filepath.Base(runDir),
		StartedAt:     time.Now().UTC().Format(time.RFC3339),
		Status:        "failed",
		Workload:      workloadIdentityFrom(workload),
		Protocol: protocolRecord{
			TimingContract: timingContractVersion,
			Repetitions:    cfg.repetitions,
			Iterations:     cfg.iterations,
		},
		Runs:  []runRecord{},
		Cases: []caseResult{},
	}
	resultPath := filepath.Join(runDir, "run.json")
	defer func() {
		result.FinishedAt = time.Now().UTC().Format(time.RFC3339)
		if retErr != nil {
			result.Status = "failed"
			result.Error = retErr.Error()
		} else {
			result.Status = "passed"
		}
		if err := writeJSON(resultPath, result); err != nil && retErr == nil {
			retErr = fmt.Errorf("write bench result: %w", err)
		}
		fmt.Printf("bench artifacts: %s\n", runDir)
	}()

	ctx := context.Background()
	commands := plannedCommands(cfg, runDir)
	recordedIdentity, err := gatherIdentity(ctx, cfg, runDir, workload, commands)
	if err != nil {
		return err
	}
	result.Identity = recordedIdentity
	if err := writeIdentity(runDir, recordedIdentity); err != nil {
		return err
	}

	parity, err := runParityGate(ctx, cfg, runDir)
	result.Parity = parity
	if err != nil {
		return err
	}

	rustDriver, err := buildDriver(ctx, runDir, "rust", commands.RustBuild, commands.RustDriver)
	if err != nil {
		return err
	}
	goDriver, err := buildDriver(ctx, runDir, "go", commands.GoBuild, commands.GoDriver)
	if err != nil {
		return err
	}
	result.Identity.Commands.RustDriver = rustDriver
	result.Identity.Commands.GoDriver = goDriver
	if err := writeIdentity(runDir, result.Identity); err != nil {
		return err
	}

	for repetition := 0; repetition < cfg.repetitions; repetition++ {
		for position, engine := range runOrder(repetition) {
			driver := rustDriver
			if engine == "go" {
				driver = goDriver
			}
			run, err := executeTimingRun(ctx, cfg, workload, runDir, repetition+1, position+1, engine, driver.Command, driver.Dir)
			result.Runs = append(result.Runs, run)
			if err != nil {
				return err
			}
		}
	}
	result.Cases = summarizeCases(workload, result.Runs)
	return nil
}

// plannedCommands records the commands known before builds resolve executable
// paths. A driver entry stays absent until the default build produces it.
func plannedCommands(cfg *config, runDir string) commandsRecord {
	commands := commandsRecord{
		CheckResolve: commandRecord{Command: cfg.checkresolveCmd, Dir: cfg.goModule},
		Parity:       commandRecord{Command: parityInvocation(cfg), Dir: cfg.goModule},
	}
	commands.RustBuild, commands.RustDriver = planDriver(
		cfg.repoRoot, cfg.rustBuildCmd, cfg.rustDriverCmd, defaultRustBuildCommand,
	)
	commands.GoBuild, commands.GoDriver = planDriver(
		cfg.goModule, cfg.goBuildCmd, cfg.goDriverCmd,
		"go build -o "+shellQuote(goDriverBinary(runDir))+" "+defaultGoDriverPackage,
	)
	return commands
}

// planDriver returns one engine's build and driver commands. A configured
// driver command skips the default build, and its own build is optional.
// Without one the default build runs and the driver is unknown until it has.
func planDriver(dir, buildCommand, driverCommand, defaultBuild string) (build, driver *commandRecord) {
	switch {
	case driverCommand == "":
		return &commandRecord{Command: defaultBuild, Dir: dir}, nil
	case buildCommand == "":
		return nil, &commandRecord{Command: driverCommand, Dir: dir}
	default:
		return &commandRecord{Command: buildCommand, Dir: dir}, &commandRecord{Command: driverCommand, Dir: dir}
	}
}

// goDriverBinary is where the default Go build writes the driver.
func goDriverBinary(runDir string) string {
	return filepath.Join(runDir, "bin", defaultGoDriverBinary)
}

// writeIdentity writes the identity document used by both subcommands.
func writeIdentity(runDir string, value identity) error {
	if err := writeJSON(filepath.Join(runDir, "identity.json"), value); err != nil {
		return fmt.Errorf("write identity: %w", err)
	}
	return nil
}

// buildDriver runs one planned build once and returns the command that runs
// the driver: the planned one, or the executable a default build produced.
func buildDriver(ctx context.Context, runDir, engine string, build, driver *commandRecord) (*commandRecord, error) {
	if build != nil {
		if driver == nil && engine == "go" {
			if err := os.MkdirAll(filepath.Dir(goDriverBinary(runDir)), 0o755); err != nil {
				return nil, err
			}
		}
		if err := runBuild(ctx, *build, runDir, engine); err != nil {
			return nil, err
		}
	}
	if driver != nil {
		return driver, nil
	}
	executable, err := builtExecutable(runDir, engine)
	if err != nil {
		return nil, err
	}
	return &commandRecord{Command: shellQuote(executable), Dir: build.Dir}, nil
}

// builtExecutable resolves the driver executable a default build produced: the
// bench artifact named in cargo's JSON messages for Rust, the fixed output
// file for Go.
func builtExecutable(runDir, engine string) (string, error) {
	if engine == "rust" {
		return cargoExecutable(filepath.Join(runDir, "raw", "build-rust.stdout.log"))
	}
	binary := goDriverBinary(runDir)
	info, err := os.Stat(binary)
	if err != nil {
		return "", fmt.Errorf("Go driver build did not produce %s: %w", binary, err)
	}
	if info.IsDir() {
		return "", fmt.Errorf("Go driver build produced a directory at %s", binary)
	}
	return binary, nil
}

// runBuild executes one build command and captures its output.
func runBuild(ctx context.Context, build commandRecord, runDir, label string) error {
	stdoutPath := filepath.Join(runDir, "raw", "build-"+label+".stdout.log")
	stderrPath := filepath.Join(runDir, "raw", "build-"+label+".stderr.log")
	exitCode, err := runCommand(ctx, build.Command, build.Dir, goEnvIfGo(label), stdoutPath, stderrPath)
	if err != nil {
		return fmt.Errorf("%s driver build: %w", label, err)
	}
	if exitCode != 0 {
		return fmt.Errorf(
			"%s driver build exited with status %d; see %s",
			label, exitCode, relativeArtifact(runDir, stderrPath),
		)
	}
	return nil
}

// goEnvIfGo applies the isolated Go environment only to Go commands. Cargo
// inherits the caller environment unchanged.
func goEnvIfGo(label string) map[string]string {
	if label == "go" {
		return goEnv()
	}
	return nil
}

// cargoExecutable finds the bench executable in cargo JSON messages.
func cargoExecutable(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("read cargo build output: %w", err)
	}
	defer file.Close()
	decoder := json.NewDecoder(file)
	found := ""
	for {
		var message cargoArtifact
		err := decoder.Decode(&message)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", fmt.Errorf("parse cargo build output: %w", err)
		}
		if message.Reason != "compiler-artifact" || message.Executable == "" {
			continue
		}
		if message.Target.Name == "coraza_workload" && slices.Contains(message.Target.Kind, "bench") {
			found = message.Executable
		}
	}
	if found == "" {
		return "", errors.New("cargo build output did not name the coraza_workload bench executable")
	}
	return found, nil
}

// executeTimingRun runs one driver invocation and validates its raw output
// before returning it.
func executeTimingRun(
	ctx context.Context,
	cfg *config,
	workload *workload,
	runDir string,
	round int,
	position int,
	engine string,
	command string,
	dir string,
) (runRecord, error) {
	label := fmt.Sprintf("round-%02d-%s", round, engine)
	timingPath := filepath.Join(runDir, "raw", label+".timing.json")
	stdoutPath := filepath.Join(runDir, "raw", label+".stdout.log")
	stderrPath := filepath.Join(runDir, "raw", label+".stderr.log")
	invocation := command +
		" --workloads " + shellQuote(workload.Root) +
		" --timing " + shellQuote(timingPath) +
		" --iterations " + strconv.Itoa(cfg.iterations)
	record := runRecord{
		Round:     round,
		Position:  position,
		Engine:    engine,
		Command:   invocation,
		StartedAt: time.Now().UTC().Format(time.RFC3339),
		RawTiming: relativeArtifact(runDir, timingPath),
		Stdout:    relativeArtifact(runDir, stdoutPath),
		Stderr:    relativeArtifact(runDir, stderrPath),
	}
	exitCode, err := runCommand(ctx, invocation, dir, nil, stdoutPath, stderrPath)
	record.FinishedAt = time.Now().UTC().Format(time.RFC3339)
	record.ExitCode = exitCode
	if err != nil {
		return record, fmt.Errorf("%s driver: %w", engine, err)
	}
	if exitCode != 0 {
		return record, fmt.Errorf(
			"%s driver exited with status %d; see %s",
			engine, exitCode, record.Stderr,
		)
	}
	cases, err := readTiming(timingPath, engine, workload, cfg.iterations)
	if err != nil {
		return record, fmt.Errorf("%s driver: %w", engine, err)
	}
	record.Cases = cases
	return record, nil
}
