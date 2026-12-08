// Package agent runs the home-server outage monitor that keeps BLE silent until failure.
package agent

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/rudyorre/pingmy/internal/codes"
	"github.com/rudyorre/pingmy/internal/hci"
	"github.com/rudyorre/pingmy/internal/keys"
	"github.com/rudyorre/pingmy/internal/probes"
)

// StateMachine debounces probe failures and manages BLE key broadcasting + bucket rotation.
type StateMachine struct {
	secret        []byte
	broadcaster   hci.Broadcaster
	failThreshold int
	bucketSeconds int64
	now           func() time.Time

	ConsecutiveFailures int
	PendingCode         *codes.StatusCode
	ActiveKey           *keys.DerivedKey
}

// NewStateMachine constructs an Agent StateMachine.
func NewStateMachine(
	secret []byte,
	broadcaster hci.Broadcaster,
	failThreshold int,
	bucketSeconds int64,
	clock func() time.Time,
) (*StateMachine, error) {
	if failThreshold < 1 {
		return nil, fmt.Errorf("fail_threshold must be >= 1")
	}
	if bucketSeconds <= 0 {
		return nil, fmt.Errorf("bucket_seconds must be > 0")
	}
	if clock == nil {
		clock = time.Now
	}
	return &StateMachine{
		secret:        secret,
		broadcaster:   broadcaster,
		failThreshold: failThreshold,
		bucketSeconds: bucketSeconds,
		now:           clock,
	}, nil
}

// Step processes one probe evaluation; returns the actively advertised key (or nil when silent).
func (s *StateMachine) Step(code codes.StatusCode, failed bool) (*keys.DerivedKey, error) {
	if !failed {
		if s.ConsecutiveFailures > 0 && s.PendingCode != nil {
			log.Printf("connectivity recovered (was %s)", *s.PendingCode)
		}
		s.ConsecutiveFailures = 0
		s.PendingCode = nil
		if s.ActiveKey != nil {
			if err := s.broadcaster.Stop(); err != nil {
				return s.ActiveKey, err
			}
			s.ActiveKey = nil
		}
		return nil, nil
	}

	s.ConsecutiveFailures++
	c := code
	s.PendingCode = &c

	if s.ConsecutiveFailures < s.failThreshold {
		log.Printf("probe failed: %s (%d/%d before BLE broadcast)",
			code, s.ConsecutiveFailures, s.failThreshold)
		return s.ActiveKey, nil
	}

	bucket, err := keys.BucketForTime(s.now(), s.bucketSeconds)
	if err != nil {
		return s.ActiveKey, err
	}
	if s.ActiveKey == nil || s.ActiveKey.Code != code || s.ActiveKey.Bucket != bucket {
		dk, err := keys.DeriveKey(s.secret, bucket, code)
		if err != nil {
			return s.ActiveKey, err
		}
		if err := s.broadcaster.Start(dk); err != nil {
			return s.ActiveKey, err
		}
		s.ActiveKey = &dk
	}
	return s.ActiveKey, nil
}

// Shutdown stops BLE advertising cleanly on exit.
func (s *StateMachine) Shutdown() {
	if s.ActiveKey != nil {
		if err := s.broadcaster.Stop(); err != nil {
			log.Printf("error stopping BLE on shutdown: %v", err)
		}
		s.ActiveKey = nil
	}
}

// Options configures the blocking agent loop.
type Options struct {
	ProbeInterval time.Duration
	FailThreshold int
	BucketSeconds int64
	ProbeConfig   probes.Config
}

// Run executes the probe loop until ctx is canceled, always stopping BLE on exit.
func Run(ctx context.Context, secret []byte, bc hci.Broadcaster, opts Options) error {
	if opts.ProbeInterval <= 0 {
		opts.ProbeInterval = 60 * time.Second
	}
	if opts.FailThreshold <= 0 {
		opts.FailThreshold = 3
	}
	if opts.BucketSeconds <= 0 {
		opts.BucketSeconds = keys.DefaultBucketSeconds
	}

	sm, err := NewStateMachine(secret, bc, opts.FailThreshold, opts.BucketSeconds, nil)
	if err != nil {
		return err
	}
	defer func() {
		sm.Shutdown()
		_ = bc.Close()
	}()

	runner := probes.DefaultRunner()
	log.Printf("pingmy agent started (interval=%s threshold=%d bucket=%ds)",
		opts.ProbeInterval, opts.FailThreshold, opts.BucketSeconds)

	tick := func() {
		code, failed := runner.Evaluate(ctx, opts.ProbeConfig)
		active, err := sm.Step(code, failed)
		if err != nil {
			log.Printf("agent step error: %v", err)
			return
		}
		if !failed && active == nil && opts.ProbeConfig.HeartbeatURL != "" {
			probes.SendHeartbeat(ctx, opts.ProbeConfig.HeartbeatURL, opts.ProbeConfig.Timeout)
		}
	}

	tick()
	ticker := time.NewTicker(opts.ProbeInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Printf("shutting down pingmy agent")
			return nil
		case <-ticker.C:
			tick()
		}
	}
}
