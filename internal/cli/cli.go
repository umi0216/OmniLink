package cli

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"stunturn/internal/app"
	"stunturn/internal/observability"
	"stunturn/internal/platform/ipsec"
	"stunturn/internal/platform/netdomain"
	"stunturn/internal/platform/netns"
	"stunturn/internal/platform/network"
	"stunturn/internal/platform/tun"
)

func Main(version string) {
	if len(os.Args) > 1 && os.Args[1] == "init" {
		if err := initCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	role := flag.String("role", "", "node (unified), gateway, agent, client, tun or network-manager")
	config := flag.String("config", "", "JSON configuration file")
	showVersion := flag.Bool("version", false, "print build version")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	slog.SetDefault(slog.New(&observability.HandlerWrapper{Next: slog.NewJSONHandler(os.Stdout, nil), Store: observability.Local}))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	var err error
	switch *role {
	case "network-domain-manager":
		var c netdomain.ManagerConfig
		if err = app.LoadConfig(*config, &c); err == nil {
			err = netdomain.RunManager(ctx, c)
		}
	case "network-domain-worker":
		slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
		err = netdomain.RunWorker(ctx)
	case "network-domain-seed":
		err = netns.RunSeed()
	case "ipsec-worker":
		slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
		err = ipsec.RunWorker(ctx)
	case "network-ipsec-manager":
		var c network.IPsecManagerConfig
		if err = app.LoadConfig(*config, &c); err == nil {
			err = network.RunIPsecManager(ctx, c)
		}
	case "network-manager":
		var c network.HelperConfig
		if err = app.LoadConfig(*config, &c); err == nil {
			err = network.RunHelper(ctx, c)
		}
	case "tun":
		var c tun.Config
		if err = app.LoadConfig(*config, &c); err == nil {
			err = tun.Run(ctx, c)
		}
	case "node":
		var c app.NodeConfig
		if err = app.LoadConfig(*config, &c); err == nil {
			err = app.RunNode(ctx, c)
		}
	case "client":
		var c app.ClientConfig
		if err = app.LoadConfig(*config, &c); err == nil {
			err = app.RunClient(ctx, c)
		}
	case "gateway":
		var c app.GatewayConfig
		if err = app.LoadConfig(*config, &c); err == nil {
			err = app.RunGateway(ctx, c)
		}
	case "agent":
		var c app.AgentConfig
		if err = app.LoadConfig(*config, &c); err == nil {
			err = app.RunAgent(ctx, c)
		}
	default:
		err = app.ErrRole
	}
	if err != nil {
		slog.Error("startup failed", "error", err)
	}
	flush, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	_ = observability.Local.Close(flush)
	cancel()
	if err != nil {
		os.Exit(1)
	}
}
