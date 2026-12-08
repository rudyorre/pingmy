// Package watcher implements the external Find My query, geofence filter,
// two-stage outage state machine, and ntfy alerting.
package watcher

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/rudyorre/pingmy/internal/codes"
	"github.com/rudyorre/pingmy/internal/keys"
	"github.com/rudyorre/pingmy/internal/probes"
)

//go:embed findmy_bridge.py
var bridgeScript string

// HomeFence optionally verifies sightings originated near your apartment.
type HomeFence struct {
	Latitude  float64
	Longitude float64
	RadiusM   float64
}

// Sighting is a decoded Find My status sighting.
type Sighting struct {
	Code               codes.StatusCode `json:"-"`
	CodeName           string           `json:"code"`
	CodeHex            string           `json:"code_hex"`
	Summary            string           `json:"summary"`
	Bucket             uint64           `json:"bucket"`
	Timestamp          time.Time        `json:"timestamp"`
	Latitude           *float64         `json:"latitude,omitempty"`
	Longitude          *float64         `json:"longitude,omitempty"`
	HorizontalAccuracy *int             `json:"horizontal_accuracy_m,omitempty"`
	Confidence         *int             `json:"confidence,omitempty"`
	DistanceM          *float64         `json:"distance_m,omitempty"`
}

// ParseHomeFence parses `LAT,LON[,RADIUS_M]` (default radius 500m).
func ParseHomeFence(spec string) (*HomeFence, error) {
	parts := strings.Split(spec, ",")
	if len(parts) != 2 && len(parts) != 3 {
		return nil, fmt.Errorf("home fence must be LAT,LON or LAT,LON,RADIUS_M")
	}
	lat, err := strconv.ParseFloat(strings.TrimSpace(parts[0]), 64)
	if err != nil {
		return nil, fmt.Errorf("invalid latitude: %w", err)
	}
	lon, err := strconv.ParseFloat(strings.TrimSpace(parts[1]), 64)
	if err != nil {
		return nil, fmt.Errorf("invalid longitude: %w", err)
	}
	radius := 500.0
	if len(parts) == 3 {
		radius, err = strconv.ParseFloat(strings.TrimSpace(parts[2]), 64)
		if err != nil {
			return nil, fmt.Errorf("invalid radius: %w", err)
		}
	}
	if lat < -90 || lat > 90 || lon < -180 || lon > 180 {
		return nil, fmt.Errorf("coordinates out of range: %f, %f", lat, lon)
	}
	if radius <= 0 {
		return nil, fmt.Errorf("radius must be positive")
	}
	return &HomeFence{Latitude: lat, Longitude: lon, RadiusM: radius}, nil
}

// HaversineMeters returns great-circle distance in meters between two WGS84 points.
func HaversineMeters(lat1, lon1, lat2, lon2 float64) float64 {
	const earthR = 6_371_000.0
	p1 := lat1 * math.Pi / 180
	p2 := lat2 * math.Pi / 180
	dp := (lat2 - lat1) * math.Pi / 180
	dl := (lon2 - lon1) * math.Pi / 180
	a := math.Sin(dp/2)*math.Sin(dp/2) + math.Cos(p1)*math.Cos(p2)*math.Sin(dl/2)*math.Sin(dl/2)
	return 2 * earthR * math.Atan2(math.Sqrt(a), math.Sqrt(1-a))
}

// FilterSightings filters by minimum timestamp and optional home geofence, newest first.
func FilterSightings(in []Sighting, since *time.Time, home *HomeFence) []Sighting {
	out := make([]Sighting, 0, len(in))
	for _, s := range in {
		ts := s.Timestamp.UTC()
		if since != nil && ts.Before(since.UTC()) {
			continue
		}
		item := s
		item.Timestamp = ts
		item.CodeName = item.Code.String()
		item.CodeHex = fmt.Sprintf("0x%02x", uint8(item.Code))
		item.Summary = item.Code.Summary()

		if home != nil && item.Latitude != nil && item.Longitude != nil {
			d := math.Round(HaversineMeters(home.Latitude, home.Longitude, *item.Latitude, *item.Longitude)*10) / 10
			if d > home.RadiusM {
				continue
			}
			item.DistanceM = &d
		}
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Timestamp.After(out[j].Timestamp)
	})
	return out
}

// Bridge runs the embedded FindMy.py shim via `uv run --with findmy` or a configured Python.
type Bridge struct {
	Python string // optional explicit python binary (or PINGMY_PYTHON env)
}

func (b Bridge) command(ctx context.Context, args ...string) (*exec.Cmd, error) {
	py := strings.TrimSpace(b.Python)
	if py == "" {
		py = strings.TrimSpace(os.Getenv("PINGMY_PYTHON"))
	}
	if py != "" {
		full := append([]string{"-c", bridgeScript}, args...)
		return exec.CommandContext(ctx, py, full...), nil
	}
	if uv := findUV(); uv != "" {
		full := append([]string{"run", "--with", "findmy", "python3", "-c", bridgeScript}, args...)
		return exec.CommandContext(ctx, uv, full...), nil
	}
	if p3, err := exec.LookPath("python3"); err == nil {
		full := append([]string{"-c", bridgeScript}, args...)
		return exec.CommandContext(ctx, p3, full...), nil
	}
	return nil, fmt.Errorf("neither `uv` nor `python3` found on PATH (install `uv` or set PINGMY_PYTHON with `findmy` installed)")
}

func findUV() string {
	if p, err := exec.LookPath("uv"); err == nil {
		return p
	}
	if home, err := os.UserHomeDir(); err == nil {
		candidate := filepath.Join(home, ".local", "bin", "uv")
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
	}
	return ""
}

// Login interactively signs into a dedicated burner Apple ID and stores 0600 session JSON.
func (b Bridge) Login(ctx context.Context, accountPath, anisetteURL, email string) error {
	cmd, err := b.command(ctx, "login", keys.ExpandPath(accountPath), anisetteURL, email)
	if err != nil {
		return err
	}
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

// QueryOptions controls a batched Find My status check.
type QueryOptions struct {
	AccountPath   string
	Buckets       int
	BucketSeconds int64
	Codes         []codes.StatusCode
	Since         *time.Time
	Home          *HomeFence
	Now           time.Time
}

// Query derives candidate keys in Go and fetches/decrypts reports in one Find My API batch.
func (b Bridge) Query(ctx context.Context, secret []byte, opts QueryOptions) ([]Sighting, error) {
	if opts.Buckets < 1 {
		opts.Buckets = 2
	}
	if opts.BucketSeconds <= 0 {
		opts.BucketSeconds = keys.DefaultBucketSeconds
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	if opts.AccountPath == "" {
		opts.AccountPath = keys.DefaultAccountPath()
	}

	curBucket, err := keys.BucketForTime(now, opts.BucketSeconds)
	if err != nil {
		return nil, err
	}

	type bridgeKey struct {
		Bucket        uint64 `json:"bucket"`
		Code          uint8  `json:"code"`
		PrivateKeyB64 string `json:"private_key_b64"`
	}

	var reqKeys []bridgeKey
	for offset := 0; offset < opts.Buckets; offset++ {
		if uint64(offset) > curBucket {
			break
		}
		dks, err := keys.DeriveCodebook(secret, curBucket-uint64(offset), opts.Codes)
		if err != nil {
			return nil, err
		}
		for _, dk := range dks {
			reqKeys = append(reqKeys, bridgeKey{
				Bucket:        dk.Bucket,
				Code:          uint8(dk.Code),
				PrivateKeyB64: dk.PrivateKeyBase64(),
			})
		}
	}
	if len(reqKeys) > 256 {
		return nil, fmt.Errorf("too many candidate keys (%d > 256 per Apple API request)", len(reqKeys))
	}

	payload, err := json.Marshal(reqKeys)
	if err != nil {
		return nil, err
	}
	cmd, err := b.command(ctx, "fetch", keys.ExpandPath(opts.AccountPath))
	if err != nil {
		return nil, err
	}
	cmd.Stdin = bytes.NewReader(payload)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return nil, fmt.Errorf("%s", msg)
		}
		return nil, err
	}

	var raw []struct {
		Code               uint8    `json:"code"`
		Bucket             uint64   `json:"bucket"`
		Timestamp          string   `json:"timestamp"`
		Latitude           *float64 `json:"latitude"`
		Longitude          *float64 `json:"longitude"`
		HorizontalAccuracy *int     `json:"horizontal_accuracy"`
		Confidence         *int     `json:"confidence"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &raw); err != nil {
		return nil, fmt.Errorf("parse Find My bridge JSON: %w", err)
	}

	sightings := make([]Sighting, 0, len(raw))
	for _, r := range raw {
		ts, err := time.Parse(time.RFC3339Nano, r.Timestamp)
		if err != nil {
			continue
		}
		sightings = append(sightings, Sighting{
			Code:               codes.StatusCode(r.Code),
			Bucket:             r.Bucket,
			Timestamp:          ts.UTC(),
			Latitude:           r.Latitude,
			Longitude:          r.Longitude,
			HorizontalAccuracy: r.HorizontalAccuracy,
			Confidence:         r.Confidence,
		})
	}
	return FilterSightings(sightings, opts.Since, opts.Home), nil
}

// SendNtfy posts an alert to an ntfy-compatible endpoint.
func SendNtfy(ctx context.Context, rawURL, title, message, priority string) error {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(cctx, http.MethodPost, rawURL, strings.NewReader(message))
	if err != nil {
		return err
	}
	req.Header.Set("Title", title)
	if priority != "" {
		req.Header.Set("Priority", priority)
	}
	req.Header.Set("User-Agent", "pingmy/0.1")
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return fmt.Errorf("ntfy HTTP %d", resp.StatusCode)
	}
	return nil
}

// ProbeExternalTarget probes an HTTP(S) URL or `tcp://host:port` (or bare `host:port`).
func ProbeExternalTarget(ctx context.Context, target string, timeout time.Duration) bool {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		req, err := http.NewRequestWithContext(cctx, http.MethodGet, target, nil)
		if err != nil {
			return false
		}
		req.Header.Set("User-Agent", "pingmy-watch/0.1")
		resp, err := (&http.Client{Timeout: timeout}).Do(req)
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode >= 200 && resp.StatusCode < 500
	}

	addr, err := probes.NormalizeHostPort(strings.TrimPrefix(target, "tcp://"), 443)
	if err != nil {
		return false
	}
	return probes.ProbeTCP(cctx, addr)
}

// WatchStateMachine runs zero Find My queries while healthy, polling Apple only during outages.
type WatchStateMachine struct {
	queryFn        func(since time.Time) ([]Sighting, error)
	notifyFn       func(title, body, priority string)
	grace          time.Duration
	findMyInterval time.Duration
	silenceTimeout time.Duration
	now            func() time.Time

	outageStartedAt    *time.Time
	lastFindMyPoll     *time.Time
	lastAlertedState   string
	seenCodeThisOutage *codes.StatusCode
}

// NewWatchStateMachine creates a two-stage watcher state machine.
func NewWatchStateMachine(
	queryFn func(since time.Time) ([]Sighting, error),
	notifyFn func(title, body, priority string),
	grace, findMyInterval, silenceTimeout time.Duration,
	clock func() time.Time,
) *WatchStateMachine {
	if clock == nil {
		clock = time.Now
	}
	return &WatchStateMachine{
		queryFn:        queryFn,
		notifyFn:       notifyFn,
		grace:          grace,
		findMyInterval: findMyInterval,
		silenceTimeout: silenceTimeout,
		now:            clock,
	}
}

// Step processes one target reachability sample and returns the current state label.
func (w *WatchStateMachine) Step(targetAlive bool) string {
	now := w.now()
	if targetAlive {
		if w.lastAlertedState != "" {
			mins := 0
			if w.outageStartedAt != nil {
				mins = int(now.Sub(*w.outageStartedAt).Minutes())
			}
			w.notifyFn(
				"pingmy: RECOVERED",
				fmt.Sprintf("Home server target is reachable again (outage ~%dm).", mins),
				"default",
			)
		}
		w.outageStartedAt = nil
		w.lastFindMyPoll = nil
		w.lastAlertedState = ""
		w.seenCodeThisOutage = nil
		return "HEALTHY"
	}

	if w.outageStartedAt == nil {
		t := now
		w.outageStartedAt = &t
		log.Printf("target unreachable; waiting %s grace period", w.grace)
		return "GRACE"
	}

	elapsed := now.Sub(*w.outageStartedAt)
	if elapsed < w.grace {
		return "GRACE"
	}

	due := w.lastFindMyPoll == nil || now.Sub(*w.lastFindMyPoll) >= w.findMyInterval
	if !due {
		if w.lastAlertedState != "" {
			return w.lastAlertedState
		}
		return "OUTAGE_WAITING"
	}

	pollAt := now
	w.lastFindMyPoll = &pollAt
	since := w.outageStartedAt.Add(-5 * time.Minute)
	sightings, err := w.queryFn(since)
	if err != nil {
		log.Printf("Find My query failed: %v", err)
		return "OUTAGE_QUERY_ERROR"
	}

	if len(sightings) > 0 {
		latest := sightings[0]
		c := latest.Code
		w.seenCodeThisOutage = &c
		if w.lastAlertedState != latest.Code.String() {
			ageM := max(0, int(now.Sub(latest.Timestamp).Minutes()))
			loc := ""
			if latest.Latitude != nil && latest.Longitude != nil {
				loc = fmt.Sprintf(" (%.4f, %.4f)", *latest.Latitude, *latest.Longitude)
			}
			w.notifyFn(
				fmt.Sprintf("pingmy: %s", latest.Code),
				fmt.Sprintf("%s. Last Find My sighting %dm ago%s.", latest.Code.Summary(), ageM, loc),
				"high",
			)
			w.lastAlertedState = latest.Code.String()
		}
		return latest.Code.String()
	}

	if elapsed >= w.silenceTimeout && w.seenCodeThisOutage == nil {
		if w.lastAlertedState != "SILENCE_POWER_OR_CRASH" {
			mins := int(elapsed.Minutes())
			w.notifyFn(
				"pingmy: POWER OUTAGE OR CRASH",
				fmt.Sprintf("Target unreachable for %dm and no Find My distress key was sighted. Likely power cut or physical host lockup.", mins),
				"urgent",
			)
			w.lastAlertedState = "SILENCE_POWER_OR_CRASH"
		}
		return "SILENCE_POWER_OR_CRASH"
	}

	return "OUTAGE_NO_SIGHTING_YET"
}

// WatchOptions configures the external two-stage watcher loop.
type WatchOptions struct {
	Target         string
	AccountPath    string
	Python         string
	ProbeInterval  time.Duration
	Grace          time.Duration
	FindMyInterval time.Duration
	SilenceTimeout time.Duration
	Buckets        int
	BucketSeconds  int64
	Home           *HomeFence
	NtfyURL        string
}

// RunWatch runs the external watcher until ctx is canceled.
func RunWatch(ctx context.Context, secret []byte, opts WatchOptions) error {
	if opts.ProbeInterval <= 0 {
		opts.ProbeInterval = 60 * time.Second
	}
	if opts.Grace <= 0 {
		opts.Grace = 15 * time.Minute
	}
	if opts.FindMyInterval <= 0 {
		opts.FindMyInterval = 20 * time.Minute
	}
	if opts.SilenceTimeout <= 0 {
		opts.SilenceTimeout = 60 * time.Minute
	}
	if opts.Buckets <= 0 {
		opts.Buckets = 2
	}
	if opts.BucketSeconds <= 0 {
		opts.BucketSeconds = keys.DefaultBucketSeconds
	}

	bridge := Bridge{Python: opts.Python}
	sm := NewWatchStateMachine(
		func(since time.Time) ([]Sighting, error) {
			s := since
			return bridge.Query(ctx, secret, QueryOptions{
				AccountPath:   opts.AccountPath,
				Buckets:       opts.Buckets,
				BucketSeconds: opts.BucketSeconds,
				Since:         &s,
				Home:          opts.Home,
			})
		},
		func(title, body, priority string) {
			log.Printf("%s — %s", title, body)
			if opts.NtfyURL != "" {
				if err := SendNtfy(ctx, opts.NtfyURL, title, body, priority); err != nil {
					log.Printf("ntfy send failed: %v", err)
				}
			}
		},
		opts.Grace,
		opts.FindMyInterval,
		opts.SilenceTimeout,
		nil,
	)

	log.Printf("pingmy watch started (target=%s interval=%s grace=%s findmy=%s silence=%s)",
		opts.Target, opts.ProbeInterval, opts.Grace, opts.FindMyInterval, opts.SilenceTimeout)

	sm.Step(ProbeExternalTarget(ctx, opts.Target, 5*time.Second))
	ticker := time.NewTicker(opts.ProbeInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Printf("shutting down pingmy watch")
			return nil
		case <-ticker.C:
			sm.Step(ProbeExternalTarget(ctx, opts.Target, 5*time.Second))
		}
	}
}
