package cli

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"stunturn/internal/app"
	"stunturn/internal/platform/ipsec"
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
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	var err error
	switch *role {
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
		os.Exit(1)
	}
}
