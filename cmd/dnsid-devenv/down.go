package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/urfave/cli/v3"
)

func downCommand(stateFlag *string) *cli.Command {
	return &cli.Command{
		Name:  "down",
		Usage: "stop the server, the TLS front and the resolver; the state stays",
		Action: func(_ context.Context, cmd *cli.Command) error {
			if cmd.NArg() > 0 {
				return cli.Exit("down takes no arguments", exitUsage)
			}
			dir, err := stateDir(*stateFlag)
			if err != nil {
				return err
			}
			return down(dir, cmd.Writer)
		},
	}
}

// down stops whichever of the two processes is running, the front first
// so nothing reaches the server while it shuts down, and removes the pid
// files. Nothing running is not an error.
func down(dir string, stdout io.Writer) error {
	server, front, err := running(dir)
	if err != nil {
		return err
	}
	var errs []error
	for _, p := range []struct {
		pid     int
		prog    string
		pidFile string
	}{{front, frontProg, frontPID}, {server, serverProg, serverPID}} {
		if p.pid != 0 {
			if err := stop(p.pid, p.prog); err != nil {
				errs = append(errs, err)
				continue
			}
			fmt.Fprintf(stdout, "stopped %s (pid %d)\n", p.prog, p.pid)
		}
		if err := os.Remove(filepath.Join(dir, p.pidFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	if server == 0 && front == 0 {
		fmt.Fprintln(stdout, "dnsid-devenv is not running")
	}
	return errors.Join(errs...)
}

func resetCommand(stateFlag *string) *cli.Command {
	return &cli.Command{
		Name:  "reset",
		Usage: "stop everything and remove the state directory: the agents, the keys, the CA and the admin key",
		Action: func(_ context.Context, cmd *cli.Command) error {
			if cmd.NArg() > 0 {
				return cli.Exit("reset takes no arguments", exitUsage)
			}
			dir, err := stateDir(*stateFlag)
			if err != nil {
				return err
			}
			return reset(dir, cmd.Writer)
		},
	}
}

// reset is down followed by removing the state directory. It removes a
// directory only when it is one up made, or an empty one, so a wrong
// --state never takes anything else with it.
func reset(dir string, stdout io.Writer) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(stdout, "nothing under %s\n", dir)
		return nil
	}
	if err != nil {
		return err
	}
	if len(entries) > 0 {
		if _, err := os.Stat(filepath.Join(dir, configFile)); err != nil {
			return fmt.Errorf("%s is not a dnsid-devenv state directory (no %s); not removing it", dir, configFile)
		}
	}
	if err := down(dir, stdout); err != nil {
		return err
	}
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("removing %s: %w", dir, err)
	}
	fmt.Fprintf(stdout, "removed %s\n", dir)
	return nil
}
