package agent

import (
	"bytes"
	"testing"
	"time"

	"github.com/rudyorre/pingmy/internal/codes"
	"github.com/rudyorre/pingmy/internal/keys"
)

type event struct {
	op     string
	code   codes.StatusCode
	bucket uint64
}

type recordingBroadcaster struct {
	events []event
}

func (r *recordingBroadcaster) Start(key keys.DerivedKey) error {
	r.events = append(r.events, event{op: "start", code: key.Code, bucket: key.Bucket})
	return nil
}
func (r *recordingBroadcaster) Stop() error {
	r.events = append(r.events, event{op: "stop"})
	return nil
}
func (r *recordingBroadcaster) Close() error {
	r.events = append(r.events, event{op: "close"})
	return nil
}

func TestAgentStateMachineDebounceRotationAndRecovery(t *testing.T) {
	now := time.Unix(21600*10, 0) // bucket 10
	bc := &recordingBroadcaster{}
	sm, err := NewStateMachine(bytes.Repeat([]byte{0x33}, 32), bc, 3, 21600, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}

	// Healthy stays silent.
	if k, err := sm.Step(0, false); err != nil || k != nil || len(bc.events) != 0 {
		t.Fatalf("healthy tick should stay silent")
	}

	// 2 failures debounced.
	_, _ = sm.Step(codes.ISPDown, true)
	_, _ = sm.Step(codes.ISPDown, true)
	if len(bc.events) != 0 {
		t.Fatalf("expected 0 events before threshold, got %v", bc.events)
	}

	// 3rd failure broadcasts bucket 10 ISP_DOWN.
	k, err := sm.Step(codes.ISPDown, true)
	if err != nil || k == nil || k.Code != codes.ISPDown || k.Bucket != 10 {
		t.Fatalf("unexpected active key: %+v, err=%v", k, err)
	}
	if len(bc.events) != 1 || bc.events[0] != (event{op: "start", code: codes.ISPDown, bucket: 10}) {
		t.Fatalf("unexpected events: %+v", bc.events)
	}

	// Same failure in same bucket does not re-program HCI.
	_, _ = sm.Step(codes.ISPDown, true)
	if len(bc.events) != 1 {
		t.Fatalf("should not re-broadcast identical key")
	}

	// Bucket rollover mid-outage refreshes key.
	now = now.Add(6 * time.Hour) // bucket 11
	k, _ = sm.Step(codes.ISPDown, true)
	if k.Bucket != 11 || bc.events[len(bc.events)-1] != (event{op: "start", code: codes.ISPDown, bucket: 11}) {
		t.Fatalf("expected rollover to bucket 11, got %+v", bc.events)
	}

	// Escalation swaps advertised code immediately.
	k, _ = sm.Step(codes.RouterDown, true)
	if k.Code != codes.RouterDown || bc.events[len(bc.events)-1] != (event{op: "start", code: codes.RouterDown, bucket: 11}) {
		t.Fatalf("expected escalation to ROUTER_DOWN, got %+v", bc.events)
	}

	// Recovery stops BLE and resets debounce.
	if k, err := sm.Step(0, false); err != nil || k != nil {
		t.Fatalf("recovery failed: k=%v err=%v", k, err)
	}
	if bc.events[len(bc.events)-1].op != "stop" {
		t.Fatalf("expected stop event, got %+v", bc.events)
	}
	_, _ = sm.Step(codes.ISPDown, true)
	if len(bc.events) != 4 {
		t.Fatalf("debounce did not reset on recovery: %+v", bc.events)
	}
}
