package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// stopTimeout is how long down waits for a process to leave on SIGTERM
// before it sends SIGKILL.
const stopTimeout = 10 * time.Second

// startDetached starts prog with args in its own session, so it survives
// up's exit and the terminal's close, with stdout and stderr appended to
// logFile and its pid written to pidFile. env is the whole environment of
// the child. The returned channel is closed when the child exits, for the
// readiness wait to notice an early death; after that the caller releases
// the process and forgets it.
func startDetached(dir, pidFile, logFile, prog string, args, env []string) (pid int, exited <-chan error, err error) {
	logs, err := os.OpenFile(filepath.Join(dir, logFile), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return 0, nil, fmt.Errorf("opening %s: %w", logFile, err)
	}
	defer logs.Close() // the child holds its own descriptor
	// Background on purpose: the child must outlive up, so no context of
	// up's can end it.
	cmd := exec.CommandContext(context.Background(), prog, args...)
	cmd.Env = env
	cmd.Stdout, cmd.Stderr = logs, logs
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return 0, nil, fmt.Errorf("starting %s: %w", filepath.Base(prog), err)
	}
	if err := writeFileAtomic(filepath.Join(dir, pidFile), []byte(strconv.Itoa(cmd.Process.Pid)+"\n"), 0o600); err != nil {
		_ = cmd.Process.Kill()
		return 0, nil, fmt.Errorf("writing %s: %w", pidFile, err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait(); close(done) }()
	return cmd.Process.Pid, done, nil
}

// readPID returns the pid in the file, or 0 when there is no file.
func readPID(dir, pidFile string) (int, error) {
	data, err := os.ReadFile(filepath.Join(dir, pidFile))
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		return 0, fmt.Errorf("%s does not hold a pid: %q", pidFile, strings.TrimSpace(string(data)))
	}
	return pid, nil
}

// alive reports whether a process with the pid exists and, where /proc
// says what it runs, that it is the program named, so a pid file left by
// a crash never points down at a stranger that reused the number.
func alive(pid int, prog string) bool {
	if pid <= 0 {
		return false
	}
	if err := syscall.Kill(pid, 0); err != nil && !errors.Is(err, syscall.EPERM) {
		return false
	}
	cmdline, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "cmdline"))
	if err != nil {
		return true // no /proc here: the pid is all there is to go on
	}
	return strings.Contains(string(cmdline), prog)
}

// stop sends SIGTERM to the process, waits for it to leave, and sends
// SIGKILL when it does not. It is a no-op for a process that is not
// alive.
func stop(pid int, prog string) error {
	if !alive(pid, prog) {
		return nil
	}
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil && !errors.Is(err, syscall.ESRCH) {
		return fmt.Errorf("stopping %s (pid %d): %w", prog, pid, err)
	}
	deadline := time.Now().Add(stopTimeout)
	for alive(pid, prog) {
		if time.Now().After(deadline) {
			if err := syscall.Kill(pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
				return fmt.Errorf("killing %s (pid %d): %w", prog, pid, err)
			}
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	for alive(pid, prog) {
		time.Sleep(50 * time.Millisecond)
	}
	return nil
}

// process names as they appear on the command line, for alive.
const (
	serverProg = "dnsid-server"
	frontProg  = "dnsid-devenv"
)

// running reports which of the two processes the pid files name are
// alive.
func running(dir string) (server, front int, err error) {
	server, err = readPID(dir, serverPID)
	if err != nil {
		return 0, 0, err
	}
	if !alive(server, serverProg) {
		server = 0
	}
	front, err = readPID(dir, frontPID)
	if err != nil {
		return 0, 0, err
	}
	if !alive(front, frontProg) {
		front = 0
	}
	return server, front, nil
}

// tail returns the last lines of the file, for an error message when a
// child died at start.
func tail(path string, lines int) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	all := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(all) > lines {
		all = all[len(all)-lines:]
	}
	return strings.Join(all, "\n")
}
