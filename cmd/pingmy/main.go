package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/rudyorre/pingmy/internal/agent"
	"github.com/rudyorre/pingmy/internal/codes"
	"github.com/rudyorre/pingmy/internal/hci"
	"github.com/rudyorre/pingmy/internal/keys"
	"github.com/rudyorre/pingmy/internal/probes"
	"github.com/rudyorre/pingmy/internal/watcher"
)

var version = "v0.1.0"

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printUsage()
		return 0
	}
	if args[0] == "--version" || args[0] == "-version" || args[0] == "version" {
		fmt.Printf("pingmy %s\n", version)
		return 0
	}

	var err error
	var exitCode int

	switch args[0] {
	case "init":
		err = cmdInit(args[1:])
	case "keys":
		err = cmdKeys(args[1:])
	case "advertise":
		err = cmdAdvertise(args[1:])
	case "agent":
		err = cmdAgent(args[1:])
	case "login":
		err = cmdLogin(args[1:])
	case "check":
		exitCode, err = cmdCheck(args[1:])
	case "watch":
		err = cmdWatch(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "error: unknown command %q\n\n", args[0])
		printUsage()
		return 1
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	return exitCode
}

func printUsage() {
	fmt.Print(`pingmy — Out-of-band home-server outage canary over Apple's Find My BLE network.

Usage:
  pingmy <command> [flags]

Commands:
  init        Generate a 0600 shared master secret
  keys        Print derived P-224 keys and 31-byte BLE payloads
  advertise   Broadcast one status code over Linux raw BLE HCI
  agent       Run home-server outage monitor (BLE silent until failure)
  login       Sign in with a dedicated burner Apple ID (uses FindMy.py bridge)
  check       One-shot Find My query for recent outage sightings
  watch       External two-stage watcher (normal probe -> Find My fallback)
  version     Print version

Run 'pingmy <command> --help' for command flags.
`)
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	secretPath := fs.String("secret", keys.DefaultSecretPath(), "Secret file path")
	force := fs.Bool("force", false, "Overwrite existing secret")
	printSecret := fs.Bool("print-secret", false, "Echo base64 secret to stdout")
	if err := fs.Parse(args); err != nil {
		return err
	}

	secret, err := keys.GenerateSecret()
	if err != nil {
		return err
	}
	out, err := keys.WriteSecretFile(*secretPath, secret, *force)
	if err != nil {
		return err
	}
	fmt.Printf("Wrote 32-byte master secret to %s (mode 0600).\n", out)
	fmt.Println("Copy this exact file to your external watcher (or export PINGMY_SECRET):")
	if *printSecret {
		fmt.Printf("  PINGMY_SECRET=%s\n", base64.StdEncoding.EncodeToString(secret))
	} else {
		fmt.Println("  (pass --print-secret if you want it echoed to stdout)")
	}
	return nil
}

func cmdKeys(args []string) error {
	fs := flag.NewFlagSet("keys", flag.ContinueOnError)
	secretPath := fs.String("secret", "", "Secret file path (or PINGMY_SECRET env)")
	bucketFlag := fs.Int64("bucket", -1, "Explicit UTC bucket index")
	atUnix := fs.Int64("at", -1, "Unix timestamp to derive keys for")
	buckets := fs.Int("buckets", 1, "Number of recent buckets to display")
	bucketSecs := fs.Int64("bucket-seconds", keys.DefaultBucketSeconds, "Seconds per UTC bucket")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	secret, err := keys.LoadSecret(*secretPath)
	if err != nil {
		return err
	}
	var curBucket uint64
	if *bucketFlag >= 0 {
		curBucket = uint64(*bucketFlag)
	} else {
		ts := time.Now()
		if *atUnix >= 0 {
			ts = time.Unix(*atUnix, 0)
		}
		curBucket, err = keys.BucketForTime(ts, *bucketSecs)
		if err != nil {
			return err
		}
	}

	type row struct {
		Bucket          uint64 `json:"bucket"`
		Code            string `json:"code"`
		CodeHex         string `json:"code_hex"`
		MAC             string `json:"mac"`
		AdvKeyB64       string `json:"adv_key_b64"`
		HashedAdvKeyB64 string `json:"hashed_adv_key_b64"`
		BLEAdvHex       string `json:"ble_adv_hex"`
	}
	var rows []row
	for offset := 0; offset < *buckets; offset++ {
		if uint64(offset) > curBucket {
			break
		}
		dks, err := keys.DeriveCodebook(secret, curBucket-uint64(offset), nil)
		if err != nil {
			return err
		}
		for _, dk := range dks {
			adv := dk.BLEAdvPayload(0, 0)
			rows = append(rows, row{
				Bucket:          dk.Bucket,
				Code:            dk.Code.String(),
				CodeHex:         fmt.Sprintf("0x%02x", uint8(dk.Code)),
				MAC:             dk.MACAddress(),
				AdvKeyB64:       dk.AdvKeyBase64(),
				HashedAdvKeyB64: dk.HashedAdvKeyBase64(),
				BLEAdvHex:       hex.EncodeToString(adv[:]),
			})
		}
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rows)
	}
	fmt.Printf("%-8s %-15s %-18s %-40s %s\n", "BUCKET", "CODE", "MAC", "ADV KEY (base64)", "HASH (prefix)")
	for _, r := range rows {
		fmt.Printf("%-8d %-15s %-18s %-40s %s...\n", r.Bucket, r.Code, r.MAC, r.AdvKeyB64, r.HashedAdvKeyB64[:16])
	}
	return nil
}

func cmdAdvertise(args []string) error {
	fs := flag.NewFlagSet("advertise", flag.ContinueOnError)
	secretPath := fs.String("secret", "", "Secret file path (or PINGMY_SECRET env)")
	hciDev := fs.Int("hci", 0, "Bluetooth HCI device index")
	intervalMS := fs.Int("interval-ms", 2000, "BLE advertising interval in ms")
	durationSec := fs.Int("duration", 0, "Seconds to advertise (0 = until Ctrl-C)")
	bucketFlag := fs.Int64("bucket", -1, "Explicit UTC bucket index")
	bucketSecs := fs.Int64("bucket-seconds", keys.DefaultBucketSeconds, "Seconds per UTC bucket")
	stopOnly := fs.Bool("stop", false, "Stop BLE advertising and exit")
	dryRun := fs.Bool("dry-run", false, "Print exact HCI commands without touching hardware")
	codeFlag := fs.String("code", "", "Status code (also accepted as positional argument)")

	// Allow `pingmy advertise TEST_PING --dry-run` (positional code before flags).
	parsedArgs := args
	var posCode string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		posCode = args[0]
		parsedArgs = args[1:]
	}
	if err := fs.Parse(parsedArgs); err != nil {
		return err
	}
	if posCode == "" && fs.NArg() > 0 {
		posCode = fs.Arg(0)
	}
	if posCode == "" {
		posCode = *codeFlag
	}

	if *stopOnly {
		if *dryRun {
			cmd := hci.BuildStopCommand()
			pkt, _ := cmd.Packet()
			fmt.Printf("[dry-run] 0x%04x  %-34s  %s\n", cmd.Opcode(), cmd.Name, hex.EncodeToString(pkt))
			return nil
		}
		bc := hci.NewHCIBroadcaster(*hciDev, *intervalMS)
		defer bc.Close()
		if err := bc.Stop(); err != nil {
			return err
		}
		fmt.Printf("Stopped BLE advertising on hci%d.\n", *hciDev)
		return nil
	}

	if posCode == "" {
		return fmt.Errorf("provide a status CODE (e.g. TEST_PING) or pass --stop")
	}
	secret, err := keys.LoadSecret(*secretPath)
	if err != nil {
		return err
	}
	code, err := codes.Parse(posCode)
	if err != nil {
		return err
	}
	var bucket uint64
	if *bucketFlag >= 0 {
		bucket = uint64(*bucketFlag)
	} else {
		bucket, err = keys.BucketForTime(time.Now(), *bucketSecs)
		if err != nil {
			return err
		}
	}
	dk, err := keys.DeriveKey(secret, bucket, code)
	if err != nil {
		return err
	}

	if *dryRun {
		adv := dk.BLEAdvPayload(0, 0)
		fmt.Printf("Key:     %s (0x%02x) bucket=%d\n", code, uint8(code), bucket)
		fmt.Printf("MAC:     %s\n", dk.MACAddress())
		fmt.Printf("AdvKey:  %s\n", dk.AdvKeyBase64())
		fmt.Printf("Hash:    %s\n", dk.HashedAdvKeyBase64())
		fmt.Printf("Payload: %s\n", hex.EncodeToString(adv[:]))
		fmt.Println("HCI commands:")
		for _, c := range hci.BuildAdvertiseSequence(dk, *intervalMS, 0, 0) {
			pkt, _ := c.Packet()
			fmt.Printf("  0x%04x  %-34s  %s\n", c.Opcode(), c.Name, hex.EncodeToString(pkt))
		}
		return nil
	}

	ctx, stopSig := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSig()

	bc := hci.NewHCIBroadcaster(*hciDev, *intervalMS)
	defer bc.Close()

	if err := bc.Start(dk); err != nil {
		return err
	}
	defer func() { _ = bc.Stop() }()

	if *durationSec > 0 {
		fmt.Printf("Advertising %s (bucket=%d, mac=%s) on hci%d for %ds...\n",
			code, bucket, dk.MACAddress(), *hciDev, *durationSec)
		timer := time.NewTimer(time.Duration(*durationSec) * time.Second)
		defer timer.Stop()
		select {
		case <-ctx.Done():
		case <-timer.C:
		}
	} else {
		fmt.Printf("Advertising %s (bucket=%d, mac=%s) on hci%d (Ctrl-C to stop)...\n",
			code, bucket, dk.MACAddress(), *hciDev)
		<-ctx.Done()
	}
	return nil
}

func cmdAgent(args []string) error {
	fs := flag.NewFlagSet("agent", flag.ContinueOnError)
	secretPath := fs.String("secret", "", "Secret file path (or PINGMY_SECRET env)")
	hciDev := fs.Int("hci", 0, "Bluetooth HCI device index")
	intervalMS := fs.Int("interval-ms", 2000, "BLE advertising interval in ms")
	probeInterval := fs.Duration("probe-interval", 60*time.Second, "Interval between local probes")
	probeTimeout := fs.Duration("probe-timeout", 3*time.Second, "Per-probe timeout")
	failThreshold := fs.Int("fail-threshold", 3, "Consecutive failures before BLE broadcast")
	bucketSecs := fs.Int64("bucket-seconds", keys.DefaultBucketSeconds, "Seconds per UTC bucket")
	router := fs.String("router", "", "Router IP (default: auto-detect from /proc/net/route)")
	wanTargets := fs.String("wan-targets", "", "Comma-separated host:port WAN probes")
	checkTailscale := fs.Bool("check-tailscale", false, "Monitor `tailscale status --json`")
	vmTarget := fs.String("vm-target", "", "Optional VM host:port to TCP-probe")
	vmName := fs.String("vm-name", "", "Optional libvirt VM name for `virsh domstate`")
	heartbeatURL := fs.String("heartbeat-url", "", "Optional HTTP URL to ping while healthy")
	dryRun := fs.Bool("dry-run", false, "Log BLE transitions without touching HCI")
	if err := fs.Parse(args); err != nil {
		return err
	}

	secret, err := keys.LoadSecret(*secretPath)
	if err != nil {
		return err
	}

	var wans []string
	if *wanTargets != "" {
		for _, part := range strings.Split(*wanTargets, ",") {
			addr, err := probes.NormalizeHostPort(part, 443)
			if err != nil {
				return err
			}
			wans = append(wans, addr)
		}
	}
	var normVM string
	if *vmTarget != "" {
		normVM, err = probes.NormalizeHostPort(*vmTarget, 22)
		if err != nil {
			return err
		}
	}

	var bc hci.Broadcaster
	if *dryRun {
		bc = &hci.DryRunBroadcaster{IntervalMS: *intervalMS}
	} else {
		bc = hci.NewHCIBroadcaster(*hciDev, *intervalMS)
	}

	ctx, stopSig := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSig()

	return agent.Run(ctx, secret, bc, agent.Options{
		ProbeInterval: *probeInterval,
		FailThreshold: *failThreshold,
		BucketSeconds: *bucketSecs,
		ProbeConfig: probes.Config{
			Router:         *router,
			WANTargets:     wans,
			CheckTailscale: *checkTailscale,
			VMTarget:       normVM,
			VMName:         *vmName,
			HeartbeatURL:   *heartbeatURL,
			Timeout:        *probeTimeout,
		},
	})
}

func cmdLogin(args []string) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	accountPath := fs.String("account", keys.DefaultAccountPath(), "Apple account session JSON path")
	anisetteURL := fs.String("anisette-url", "", "Optional remote anisette-v3-server URL")
	email := fs.String("email", "", "Burner Apple ID email")
	pythonBin := fs.String("python", "", "Optional Python binary with `findmy` installed")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return watcher.Bridge{Python: *pythonBin}.Login(context.Background(), *accountPath, *anisetteURL, *email)
}

func cmdCheck(args []string) (int, error) {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	secretPath := fs.String("secret", "", "Secret file path (or PINGMY_SECRET env)")
	accountPath := fs.String("account", keys.DefaultAccountPath(), "Apple account session JSON path")
	pythonBin := fs.String("python", "", "Optional Python binary with `findmy` installed")
	buckets := fs.Int("buckets", 2, "Number of recent buckets to query")
	bucketSecs := fs.Int64("bucket-seconds", keys.DefaultBucketSeconds, "Seconds per UTC bucket")
	codesFlag := fs.String("codes", "", "Comma-separated status codes to query")
	sinceMins := fs.Float64("since-minutes", 120, "Ignore sightings older than N minutes (<=0 disables)")
	homeSpec := fs.String("home", "", "Optional geofence: LAT,LON[,RADIUS_M]")
	ntfyURL := fs.String("ntfy-url", "", "Optional ntfy URL to alert when sighted")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return 1, err
	}

	secret, err := keys.LoadSecret(*secretPath)
	if err != nil {
		return 1, err
	}
	var selected []codes.StatusCode
	if *codesFlag != "" {
		for _, p := range strings.Split(*codesFlag, ",") {
			c, err := codes.Parse(p)
			if err != nil {
				return 1, err
			}
			selected = append(selected, c)
		}
	}
	var since *time.Time
	if *sinceMins > 0 {
		t := time.Now().UTC().Add(-time.Duration(*sinceMins * float64(time.Minute)))
		since = &t
	}
	var home *watcher.HomeFence
	if *homeSpec != "" {
		home, err = watcher.ParseHomeFence(*homeSpec)
		if err != nil {
			return 1, err
		}
	}

	sightings, err := watcher.Bridge{Python: *pythonBin}.Query(context.Background(), secret, watcher.QueryOptions{
		AccountPath:   *accountPath,
		Buckets:       *buckets,
		BucketSeconds: *bucketSecs,
		Codes:         selected,
		Since:         since,
		Home:          home,
	})
	if err != nil {
		return 1, err
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(sightings); err != nil {
			return 1, err
		}
	} else if len(sightings) == 0 {
		fmt.Println("No Find My sightings found in window.")
	} else {
		now := time.Now().UTC()
		for _, s := range sightings {
			ageM := max(0, int(now.Sub(s.Timestamp).Minutes()))
			loc := "encrypted"
			if s.Latitude != nil && s.Longitude != nil {
				acc := 0
				if s.HorizontalAccuracy != nil {
					acc = *s.HorizontalAccuracy
				}
				loc = fmt.Sprintf("lat=%.5f lon=%.5f ±%dm", *s.Latitude, *s.Longitude, acc)
			}
			dist := ""
			if s.DistanceM != nil {
				dist = fmt.Sprintf(" dist=%.0fm", *s.DistanceM)
			}
			fmt.Printf("%s (%dm ago)  %-15s bucket=%d  %s%s\n",
				s.Timestamp.Format(time.RFC3339), ageM, s.Code, s.Bucket, loc, dist)
			fmt.Printf("  -> %s\n", s.Code.Summary())
		}
	}

	if len(sightings) > 0 && *ntfyURL != "" {
		latest := sightings[0]
		_ = watcher.SendNtfy(
			context.Background(),
			*ntfyURL,
			fmt.Sprintf("pingmy: %s", latest.Code),
			fmt.Sprintf("%s (sighted at %s)", latest.Code.Summary(), latest.Timestamp.Format(time.RFC3339)),
			"high",
		)
	}

	if len(sightings) == 0 {
		return 2, nil
	}
	return 0, nil
}

func cmdWatch(args []string) error {
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	target := fs.String("target", "", "HTTP(S) URL or tcp://host:port to monitor (required)")
	secretPath := fs.String("secret", "", "Secret file path (or PINGMY_SECRET env)")
	accountPath := fs.String("account", keys.DefaultAccountPath(), "Apple account session JSON path")
	pythonBin := fs.String("python", "", "Optional Python binary with `findmy` installed")
	probeInterval := fs.Duration("probe-interval", 60*time.Second, "Interval between target probes")
	grace := fs.Duration("grace", 15*time.Minute, "Wait before starting Find My queries")
	findMyInterval := fs.Duration("findmy-interval", 20*time.Minute, "Find My polling cadence during outage")
	silence := fs.Duration("silence", 60*time.Minute, "Unanswered outage duration before power/crash alert")
	buckets := fs.Int("buckets", 2, "Number of recent buckets to query")
	bucketSecs := fs.Int64("bucket-seconds", keys.DefaultBucketSeconds, "Seconds per UTC bucket")
	homeSpec := fs.String("home", "", "Optional geofence: LAT,LON[,RADIUS_M]")
	ntfyURL := fs.String("ntfy-url", "", "Optional ntfy URL for push alerts")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*target) == "" {
		return fmt.Errorf("--target is required (HTTP(S) URL or tcp://host:port)")
	}
	secret, err := keys.LoadSecret(*secretPath)
	if err != nil {
		return err
	}
	var home *watcher.HomeFence
	if *homeSpec != "" {
		home, err = watcher.ParseHomeFence(*homeSpec)
		if err != nil {
			return err
		}
	}

	ctx, stopSig := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSig()

	return watcher.RunWatch(ctx, secret, watcher.WatchOptions{
		Target:         *target,
		AccountPath:    *accountPath,
		Python:         *pythonBin,
		ProbeInterval:  *probeInterval,
		Grace:          *grace,
		FindMyInterval: *findMyInterval,
		SilenceTimeout: *silence,
		Buckets:        *buckets,
		BucketSeconds:  *bucketSecs,
		Home:           home,
		NtfyURL:        *ntfyURL,
	})
}
