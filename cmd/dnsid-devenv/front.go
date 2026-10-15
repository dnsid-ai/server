package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"time"

	"github.com/urfave/cli/v3"
)

// frontCommand is the process up starts beside the server: the TLS front
// and the resolver, until it is told to stop. It is not for a person to
// run, so it is hidden from the help.
func frontCommand(stateFlag *string) *cli.Command {
	return &cli.Command{
		Name:   "front",
		Usage:  "run the TLS front and the resolver in the foreground (started by up)",
		Hidden: true,
		Action: func(ctx context.Context, cmd *cli.Command) error {
			if cmd.NArg() > 0 {
				return cli.Exit("front takes no arguments", exitUsage)
			}
			dir, err := stateDir(*stateFlag)
			if err != nil {
				return err
			}
			return runFront(ctx, dir)
		},
	}
}

// runFront serves until ctx ends or a listener fails.
func runFront(ctx context.Context, dir string) error {
	c, err := loadConfig(dir)
	if err != nil {
		return err
	}
	leaf, err := loadLeaf(dir)
	if err != nil {
		return err
	}
	ns, err := listenDNS(ctx, c.ResolverListen, newResolver(c))
	if err != nil {
		return err
	}
	defer ns.Close()
	log.Printf("dnsid-devenv resolver listening on %s (zone %s, records from %s)", ns.Addr(), c.Zone, c.ServerDNSListen)

	proxy, err := newProxy(c.ServerListen)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           proxy,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{leaf}, MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       time.Minute,
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", c.HTTPSListen)
	if err != nil {
		return fmt.Errorf("front: listen on %s: %w", c.HTTPSListen, err)
	}
	log.Printf("dnsid-devenv front listening on %s, forwarding to http://%s", ln.Addr(), c.ServerListen)
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.ServeTLS(ln, "", "") }()
	select {
	case err := <-serveErr:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return errors.Join(srv.Shutdown(shutdownCtx), ns.Close())
	}
}

// newProxy is the reverse proxy in front of the server's plain HTTP
// listener. It forwards every request as it came, Host included, so the
// server's host router sees the agent's or the entity's name and picks
// the right documents, the way an ingress does.
func newProxy(serverListen string) (*httputil.ReverseProxy, error) {
	target, err := url.Parse("http://" + serverListen)
	if err != nil {
		return nil, fmt.Errorf("front: server address %q: %w", serverListen, err)
	}
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = pr.In.Host
			pr.SetXForwarded()
		},
		Transport: &http.Transport{
			DialContext:           (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
			ResponseHeaderTimeout: 30 * time.Second,
			IdleConnTimeout:       time.Minute,
		},
		ErrorLog: log.Default(),
	}, nil
}
