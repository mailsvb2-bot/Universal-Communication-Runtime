package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	configFlag := flag.String("config", "", "Path to JSON config file (or set UCR_WHATSAPP_PERSONAL_CONFIG)")
	flag.Parse()

	configPath := *configFlag
	if configPath == "" {
		configPath = os.Getenv("UCR_WHATSAPP_PERSONAL_CONFIG")
	}
	if configPath == "" {
		fmt.Fprintln(os.Stderr, "error: --config or UCR_WHATSAPP_PERSONAL_CONFIG is required")
		os.Exit(2)
	}

	cfg, err := LoadConfigFromFile(configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	backend, err := NewWhatsmeowBackendWithKey(cfg.StateDir, cfg.ProxyURL, cfg.StateKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	defer backend.Close()

	ln, err := ListenLocal(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	if cfg.ListenKind == "unix" {
		defer os.Remove(cfg.ListenAddr)
	}

	srv := &http.Server{
		Handler:           NewDriverServer(cfg, backend),
		ReadHeaderTimeout: 5 * time.Second,
	}

	fmt.Fprintf(os.Stderr, "ucr-bridge-whatsapp-personal listening (%s)\n", cfg.RedactedSummary())

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		fmt.Fprintf(os.Stderr, "server error: %v\n", err)
		os.Exit(1)
	}
}
