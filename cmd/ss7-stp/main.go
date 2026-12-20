// Command ss7-stp is an SS7 SIGTRAN Signaling Transfer Point daemon.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config/yamlprovider"

	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/security"
	"github.com/Swift-Mobile-Solutions-Dev/ss7-stp/internal/stp"
)

func main() { os.Exit(run()) }

func run() int {
	path := flag.String("config", "configs/example.yaml", "path to YAML configuration")
	validate := flag.Bool("validate", false, "validate the configuration and exit")
	flag.Parse()
	// PII-masking handler: no raw IMSI/MSISDN reaches the logs.
	log := slog.New(security.NewMaskingHandler(slog.NewJSONHandler(os.Stderr, nil)))

	if *validate {
		raw, err := os.ReadFile(*path)
		if err == nil {
			var c *stp.Config
			if c, err = stp.Parse(raw); err == nil {
				err = c.Validate()
			}
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "config invalid:", err)
			return 1
		}
		fmt.Println("config ok")
		return 0
	}

	// sigCtx ends on SIGINT/SIGTERM and starts a graceful drain; ctx (which
	// outlives it) is cancelled only once the drain has finished.
	sigCtx, stopSig := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSig()
	ctx, stop := context.WithCancel(context.Background())
	defer stop()

	store := config.NewStore[*stp.Config]()
	prov := yamlprovider.New(*path, store, stp.Parse, yamlprovider.WithLogger(log))
	if err := prov.Start(ctx); err != nil {
		log.Error("config load failed", "err", err)
		return 1
	}
	cfg := store.Load().Value
	srv := stp.NewServer(store, log)
	if err := srv.EnableRouting(); err != nil {
		log.Error("routing config invalid", "err", err)
		return 1
	}
	if cfg.Security.Enabled {
		srv.Sec = security.NewEngine()
	}

	if cfg.STP.HTTPListen != "" {
		go func() {
			if err := srv.ListenHTTP(ctx, cfg.STP.HTTPListen); err != nil {
				log.Error("http server failed", "err", err)
				stop()
			}
		}()
	}
	ln, err := listen(&cfg.STP)
	if err != nil {
		log.Error("sctp listen failed", "err", err)
		return 1
	}
	defer ln.Close()

	var outbound sync.WaitGroup
	startOutbound(ctx, srv, cfg, &outbound)
	go func() {
		select {
		case <-sigCtx.Done():
			srv.Drain(ctx, cfg.STP.DrainTimeoutValue())
			stop()
		case <-ctx.Done():
		}
	}()

	hosts, port := cfg.STP.ListenHosts()
	log.Info("ss7-stp started", "listen", hosts, "port", port, "outbound", len(cfg.STP.Outbound))
	err = srv.Serve(ctx, ln)
	stop()
	outbound.Wait()
	if err != nil {
		log.Error("serve failed", "err", err)
		return 1
	}
	log.Info("ss7-stp stopped")
	return 0
}
