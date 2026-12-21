package deploy

import (
	"bytes"
	"context"
	"io"
	"os/exec"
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
var runCmdCtx CommandRunner = execRunner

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
	return runCmdCtx(context.Background(), env, dir, name, args, nil)
}

// runCmdC runs a command with a context and returns its output. A canceled
// context stops the command.
func runCmdC(ctx context.Context, env []string, dir string, name string, args ...string) (string, error) {
	return runCmdCtx(ctx, env, dir, name, args, nil)
}
