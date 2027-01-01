package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/SpeedwiT/iT-Tunnel/internal/cli"
	"github.com/SpeedwiT/iT-Tunnel/internal/config"
	"github.com/SpeedwiT/iT-Tunnel/internal/frame"
	"github.com/SpeedwiT/iT-Tunnel/internal/mesh"
	"github.com/SpeedwiT/iT-Tunnel/internal/protocol"
	"github.com/SpeedwiT/iT-Tunnel/internal/proxy"
)

var Version = "v1.0.0"

func main() {
	if len(os.Args) < 2 {
		if err := cli.RunMenu(Version); err != nil {
			log.Fatal(err)
		}
		return
	}

	switch os.Args[1] {
	case "server":
		runServer(os.Args[2:])
	case "client":
		runClient(os.Args[2:])
	case "menu":
		if err := cli.RunMenu(Version); err != nil {
			log.Fatal(err)
		}
	case "protocols":
		cli.PrintProtocols()
	case "link":
		runLink(os.Args[2:])
	case "bench":
		runBench()
	case "test":
		runTest(os.Args[2:])
	case "update":
		runUpdate(os.Args[2:])
	case "doctor":
		runDoctor(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Println("iT Tunnel", Version)
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", os.Args[1])
		printUsage()
		os.Exit(1)
	}
}

func runServer(args []string) {
	fs := flag.NewFlagSet("server", flag.ExitOnError)
	cfgPath := fs.String("c", cli.DefaultConfigPath, "path to config.json")
	_ = fs.Parse(args)

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	srv := proxy.NewServer(cfg, log.New(os.Stdout, "[iT-Server] ", log.LstdFlags))
	if err := srv.Run(ctx); err != nil {
		log.Fatal(err)
	}
}

func runClient(args []string) {
	fs := flag.NewFlagSet("client", flag.ExitOnError)
	cfgPath := fs.String("c", cli.DefaultConfigPath, "path to config.json")
	_ = fs.Parse(args)

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	cl := proxy.NewClient(cfg, log.New(os.Stdout, "[iT-Client] ", log.LstdFlags))
	if err := cl.Run(ctx); err != nil {
		log.Fatal(err)
	}
}

func runLink(args []string) {
	if len(args) == 0 {
		log.Fatal("usage: ittunnel link <generate|parse> ...")
	}
	switch args[0] {
	case "generate":
		fs := flag.NewFlagSet("link generate", flag.ExitOnError)
		cfgPath := fs.String("c", cli.DefaultConfigPath, "path to config.json")
		host := fs.String("host", "", "public Iran IP or domain")
		_ = fs.Parse(args[1:])
		cfg, err := config.Load(*cfgPath)
		if err != nil {
			log.Fatalf("load config: %v", err)
		}
		link, err := cfg.ShareLink(*host)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(link)
	case "parse":
		if len(args) < 2 {
			log.Fatal("usage: ittunnel link parse <ittunnel://...>")
		}
		cfg, err := config.ParseShareLink(args[1])
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("Role: %s | Endpoints: %d | AutoMesh: %v\n", cfg.Role, len(cfg.Endpoints), cfg.AutoMesh)
		for _, ep := range cfg.Endpoints {
			fmt.Printf("  - %-12s %s\n", ep.Protocol, ep.Address)
		}
	default:
		log.Fatalf("unknown link subcommand %q", args[0])
	}
}

func runBench() {
	fmt.Println("iT Tunnel Adaptive FEC & Auto-Mesh Self-Benchmark")
	group := [][]byte{
		[]byte("packet-1-low-ping-data-0123456789"),
		[]byte("packet-2-adaptive-fec-9876543210"),
		[]byte("packet-3-zero-rtt-recovery-abcdef"),
		[]byte("packet-4-ixp-survival-mode-ghijkl"),
	}
	start := time.Now()
	const iters = 10000
	for i := 0; i < iters; i++ {
		parity := frame.ComputeParity(group)
		_ = frame.RecoverMissing(group[:3], parity)
	}
	fmt.Printf("FEC Parity+Recover: %d ops in %v\n", iters, time.Since(start))
	for _, loss := range []float64{0.0, 0.03, 0.08, 0.18, 0.30} {
		fmt.Printf("  loss=%.0f%% -> FEC group=%d | SafeMSS(1280)=%d\n", loss*100, frame.RecommendedGroupSize(loss), mesh.SafeMSS(1280))
	}
	fmt.Printf("Registered protocols: %d\n", len(protocol.All()))
}

func runTest(args []string) {
	fs := flag.NewFlagSet("test", flag.ExitOnError)
	cfgPath := fs.String("c", cli.DefaultConfigPath, "path to config.json")
	_ = fs.Parse(args)
	if err := cli.RunDiagnostics(*cfgPath); err != nil {
		log.Fatal(err)
	}
}

func runUpdate(args []string) {
	fs := flag.NewFlagSet("update", flag.ExitOnError)
	yes := fs.Bool("y", false, "skip confirmation prompt")
	_ = fs.Parse(args)
	if err := cli.RunUpdater(bufio.NewReader(os.Stdin), Version, *yes); err != nil {
		log.Fatal(err)
	}
}

func runDoctor(args []string) {
	fs := flag.NewFlagSet("doctor", flag.ExitOnError)
	fix := fs.Bool("fix", false, "auto-apply BBR/sysctl tuning and restart stopped services")
	_ = fs.Parse(args)
	cli.RunDoctor(*fix)
}

func printUsage() {
	fmt.Println(`iT Tunnel — Smart Low-Ping Tunnel for Unstable / IXP Networks

Usage:
  ittunnel menu                         Interactive Red & Black wizard
  ittunnel server -c config.json        Run Iran entry server
  ittunnel client -c config.json        Run Kharej Auto-Mesh client
  ittunnel protocols                    List all 4 verified L3 protocols
  ittunnel test [-c config.json]        Test ping, jitter, loss & download
  ittunnel doctor [--fix]               Audit raw sockets, BBR tuning & services
  ittunnel update [-y]                  Update binary directly from GitHub
  ittunnel link generate -host IP [-c]  Print iT-Tunnel:// share link
  ittunnel link parse <iT-Tunnel://...> Inspect a share link
  ittunnel bench                        Run FEC & Auto-Mesh self-benchmark
  ittunnel version                      Show version`)
}
