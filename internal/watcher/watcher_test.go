package watcher

import (
	"math"
	"testing"
	"time"

	"github.com/rudyorre/pingmy/internal/codes"
)

func ptrF(v float64) *float64 { return &v }

func TestHomeFenceAndSightingFiltering(t *testing.T) {
	home, err := ParseHomeFence("37.7749,-122.4194,500")
	if err != nil {
		t.Fatal(err)
	}
	if d := HaversineMeters(37.7749, -122.4194, 37.7749, -122.4194); math.Abs(d) > 1e-6 {
		t.Fatalf("self distance = %f", d)
	}

	t0 := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	t1 := time.Date(2026, 12, 8, 12, 10, 0, 0, time.UTC)
	t2 := time.Date(2026, 12, 8, 12, 20, 0, 0, time.UTC)
	since := time.Date(2026, 12, 8, 12, 5, 0, 0, time.UTC)

	raw := []Sighting{
		{Code: codes.ISPDown, Bucket: 1, Timestamp: t0, Latitude: ptrF(37.7749), Longitude: ptrF(-122.4194)},
		{Code: codes.RouterDown, Bucket: 1, Timestamp: t2, Latitude: ptrF(37.82), Longitude: ptrF(-122.4194)},
		{Code: codes.ISPDown, Bucket: 1, Timestamp: t1, Latitude: ptrF(37.7750), Longitude: ptrF(-122.4194)},
	}
	kept := FilterSightings(raw, &since, home)
	if len(kept) != 1 || kept[0].Code != codes.ISPDown || kept[0].DistanceM == nil || *kept[0].DistanceM >= 25 {
		t.Fatalf("unexpected filtered sightings: %+v", kept)
	}
}

func TestWatchStateMachineTwoStageAndSilenceEscalation(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	var queries []time.Time
	type alert struct{ title, body, prio string }
	var alerts []alert
	var nextSightings []Sighting

	sm := NewWatchStateMachine(
		func(since time.Time) ([]Sighting, error) {
			queries = append(queries, since)
			return append([]Sighting(nil), nextSightings...), nil
		},
		func(title, body, prio string) {
			alerts = append(alerts, alert{title, body, prio})
		},
		15*time.Minute,
		20*time.Minute,
		60*time.Minute,
		func() time.Time { return now },
	)

	// Healthy -> 0 Find My calls.
	if st := sm.Step(true); st != "HEALTHY" || len(queries) != 0 {
		t.Fatalf("expected HEALTHY with 0 queries, got %s (%d)", st, len(queries))
	}

	// Target drops -> grace period, still 0 Find My calls.
	if st := sm.Step(false); st != "GRACE" {
		t.Fatalf("got %s", st)
	}
	now = now.Add(10 * time.Minute)
	if st := sm.Step(false); st != "GRACE" || len(queries) != 0 {
		t.Fatalf("expected GRACE with 0 queries, got %s (%d)", st, len(queries))
	}

	// After 15m grace -> first Find My poll (empty).
	now = now.Add(5 * time.Minute)
	if st := sm.Step(false); st != "OUTAGE_NO_SIGHTING_YET" || len(queries) != 1 || len(alerts) != 0 {
		t.Fatalf("unexpected post-grace state: %s queries=%d alerts=%d", st, len(queries), len(alerts))
	}

	// Before 20m findMyInterval -> does NOT poll again.
	now = now.Add(10 * time.Minute)
	if st := sm.Step(false); st != "OUTAGE_WAITING" || len(queries) != 1 {
		t.Fatalf("unexpected throttle state: %s queries=%d", st, len(queries))
	}

	// Next poll sees ISP_DOWN -> single high-priority alert.
	now = now.Add(10 * time.Minute)
	nextSightings = []Sighting{{
		Code:      codes.ISPDown,
		Bucket:    10,
		Timestamp: now.Add(-2 * time.Minute),
		Latitude:  ptrF(37.7749),
		Longitude: ptrF(-122.4194),
	}}
	if st := sm.Step(false); st != "ISP_DOWN" || len(queries) != 2 || len(alerts) != 1 || alerts[0].title != "pingmy: ISP_DOWN" {
		t.Fatalf("unexpected ISP_DOWN transition: %s alerts=%+v", st, alerts)
	}

	// Deduplicated on repeat poll.
	now = now.Add(20 * time.Minute)
	if st := sm.Step(false); st != "ISP_DOWN" || len(alerts) != 1 {
		t.Fatalf("expected dedupe, alerts=%+v", alerts)
	}

	// Recovery notifies once and resets.
	now = now.Add(time.Minute)
	if st := sm.Step(true); st != "HEALTHY" || len(alerts) != 2 || alerts[1].title != "pingmy: RECOVERED" {
		t.Fatalf("expected RECOVERED, alerts=%+v", alerts)
	}

	// Second outage with total silence -> escalates to POWER OUTAGE OR CRASH at 60m.
	nextSightings = nil
	now = now.Add(time.Minute)
	sm.Step(false)
	now = now.Add(60 * time.Minute)
	if st := sm.Step(false); st != "SILENCE_POWER_OR_CRASH" || alerts[len(alerts)-1].prio != "urgent" {
		t.Fatalf("expected SILENCE_POWER_OR_CRASH urgent alert, got %s %+v", st, alerts)
	}
}
