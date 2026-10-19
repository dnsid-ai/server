package main

import (
	"cmp"
	"context"
	"log"
	"net/http"
	"time"

	"github.com/urfave/cli/v3"

	"github.com/dnsid-ai/server/buildinfo"
	"github.com/dnsid-ai/server/config"
	"github.com/dnsid-ai/server/server"
	"github.com/dnsid-ai/server/sqlite"
)

func serveCommand() *cli.Command {
	var (
		configPath string
		listen     string
	)
	return &cli.Command{
		Name:  "serve",
		Usage: "serve the registry API",
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:        "config",
				Usage:       "configuration file; without one the local profile runs",
				Sources:     cli.EnvVars("DNSID_CONFIG"),
				Destination: &configPath,
			},
			&cli.StringFlag{
				Name:        "listen",
				Usage:       "listen address, over the file's listen",
				DefaultText: config.DefaultListen,
				Sources:     cli.EnvVars("DNSID_LISTEN"),
				Destination: &listen,
			},
		},
		Action: func(ctx context.Context, cmd *cli.Command) error {
			file, err := loadConfig(configPath)
			if err != nil {
				return err
			}
			if cmd.IsSet("listen") {
				file.Listen = listen
			}
			return serve(ctx, file)
		},
	}
}

// loadConfig reads the file at path, or builds the local profile when
// there is none.
func loadConfig(path string) (*config.File, error) {
	if path == "" {
		return localProfile(), nil
	}
	return config.Load(path)
}

// localProfile is what runs with no configuration file: the memory store,
// so nothing is written and nothing survives exit, and the anonymous
// authenticator, so a client needs no credential.
func localProfile() *config.File {
	return &config.File{
		Listen: config.DefaultListen,
		Data:   config.DefaultData,
		Store: config.Plugin{
			Name:   "sqlite",
			Config: map[string]any{"path": sqlite.Memory},
		},
		Auth: config.Plugin{Name: authenticatorAnonymous},
	}
}

func serve(ctx context.Context, file *config.File) error {
	st, err := openStore(file)
	if err != nil {
		return err
	}
	defer st.Close()
	auth, err := openAuthenticator(file)
	if err != nil {
		return err
	}
	if file.Auth.Name == authenticatorAnonymous {
		log.Printf("WARNING: auth is anonymous: every request under /api/v1 is accepted without a credential")
	}

	log.Printf("dnsid-server %s listening on %s (store=%s auth=%s)", buildinfo.Version, file.Listen, cmp.Or(file.Store.Name, defaultStore), cmp.Or(file.Auth.Name, "none"))
	httpSrv := &http.Server{
		Addr:              file.Listen,
		Handler:           server.New(server.Deps{Authenticator: auth}),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       time.Minute,
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- httpSrv.ListenAndServe() }()
	select {
	case err := <-serveErr:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return httpSrv.Shutdown(shutdownCtx)
	}
}
