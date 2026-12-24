package deploy

import (
	"bytes"
	"context"
	"io"
	"os/exec"
	"sync"
)

// CommandRunner runs an external command. It is the single seam through
// which the deployment pipeline reaches the outside world: the tests replace
// runCmdCtx with a fake, no real git or docker is needed.
//
// The returned string is the combined output (stdout and stderr) of the
// command. When stdout is not nil, the output is written to it as well — the
// build log collects the output of the build and of the start.
//
// A nil env means "the environment of the process".
type CommandRunner func(ctx context.Context, env []string, dir, name string, args []string, stdout io.Writer) (string, error)

// runCmdCtx is the runner of every command of the deployment pipeline.
//
// The tests replace it while a background loop of the daemon (the cleanup
// loop) reads it: the variable is therefore guarded by cmdMu. Read it with
// commandRunner() and write it with setCommandRunner(). A direct write
// without the guard is a data race with a background loop that reads the
// runner (go test -race reported it in TestCleanupOnceSweepsCredentials).
var runCmdCtx CommandRunner = execRunner

// cmdMu guards runCmdCtx: the write of a test and the read of a background
// loop must not overlap.
var cmdMu sync.RWMutex

// commandRunner returns the runner of the deployment pipeline.
func commandRunner() CommandRunner {
	cmdMu.RLock()
	defer cmdMu.RUnlock()
	return runCmdCtx
}

// setCommandRunner replaces the runner of the deployment pipeline (the tests
// replace it with a fake, no real git or docker is needed).
//
// Every write of the runner must go through this function: a direct write
// of runCmdCtx races with the background loops of the daemon, which read
// the runner while a test runs.
func setCommandRunner(r CommandRunner) {
	cmdMu.Lock()
	defer cmdMu.Unlock()
	runCmdCtx = r
}

// execRunner runs the command with the operating system. A canceled context
// stops the command.
func execRunner(ctx context.Context, env []string, dir, name string, args []string, stdout io.Writer) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if env != nil {
		cmd.Env = env
	}
	if dir != "" {
		cmd.Dir = dir
	}
	if stdout != nil {
		// The output goes to the log file; only the tail is kept in memory,
		// a build log can be huge.
		tail := &tailWriter{max: 64 << 10}
		cmd.Stdout = io.MultiWriter(tail, stdout)
		cmd.Stderr = io.MultiWriter(tail, stdout)
		err := cmd.Run()
		return tail.String(), err
	}
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf.String(), err
}

// tailWriter keeps the last max bytes that were written to it.
type tailWriter struct {
	buf []byte
	max int
}

func (t *tailWriter) Write(p []byte) (int, error) {
	t.buf = append(t.buf, p...)
	if len(t.buf) > t.max {
		t.buf = t.buf[len(t.buf)-t.max:]
	}
	return len(p), nil
}

func (t *tailWriter) String() string { return string(t.buf) }

// runCmd runs a command without a cancellation and returns its output.
func runCmd(env []string, dir string, name string, args ...string) (string, error) {
	return commandRunner()(context.Background(), env, dir, name, args, nil)
}

// runCmdC runs a command with a context and returns its output. A canceled
// context stops the command.
func runCmdC(ctx context.Context, env []string, dir string, name string, args ...string) (string, error) {
	return commandRunner()(ctx, env, dir, name, args, nil)
}
