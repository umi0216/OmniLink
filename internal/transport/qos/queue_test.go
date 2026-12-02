package qos

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestFairQueueAdmitsSmallFlowUnderFlood(t *testing.T) {
	q, err := New(Config{Mode: "fair", Packets: 4, Bytes: 5120, PerFlow: 4})
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	bulk, interactive := Key{SourcePort: 1}, Key{SourcePort: 2}
	for range 4 {
		if !q.Push(bulk, make([]byte, 1280)) {
			t.Fatal("bulk not accepted")
		}
	}
	if !q.Push(interactive, []byte("interactive")) {
		t.Fatal("small flow starved")
	}
	s := q.Stats()
	if s.Packets != 4 || s.Bytes > 5120 || s.Dropped != 1 || s.Flows != 2 {
		t.Fatalf("invalid bounds: %+v", s)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	found := false
	for range 2 {
		item, e := q.Next(ctx)
		if e != nil {
			t.Fatal(e)
		}
		if string(item.Data) == "interactive" {
			found = true
		}
	}
	if !found {
		t.Fatal("interactive flow not scheduled within one round")
	}
}

func TestFairQueueUsesByteCredits(t *testing.T) {
	q, _ := New(Config{Mode: "fair", Packets: 100, PerFlow: 50})
	defer q.Close()
	for range 20 {
		q.Push(Key{SourcePort: 1}, make([]byte, 1280))
		q.Push(Key{SourcePort: 2}, make([]byte, 128))
	}
	counts := map[int]int{}
	for range 11 {
		v, e := q.Next(context.Background())
		if e != nil {
			t.Fatal(e)
		}
		counts[len(v.Data)]++
	}
	if counts[1280] != 1 || counts[128] != 10 {
		t.Fatalf("byte fairness lost: %v", counts)
	}
}

func TestFIFOAndBounds(t *testing.T) {
	q, _ := New(Config{Packets: 2})
	defer q.Close()
	if !q.Push(Key{SourcePort: 1}, []byte("first")) || !q.Push(Key{SourcePort: 2}, []byte("second")) || q.Push(Key{}, []byte("overflow")) {
		t.Fatal("bad admission")
	}
	for _, want := range []string{"first", "second"} {
		v, e := q.Next(context.Background())
		if e != nil || string(v.Data) != want {
			t.Fatal("FIFO changed", e)
		}
	}
	if s := q.Stats(); s.Packets != 0 || s.Bytes != 0 || s.Flows != 0 || s.Dropped != 1 {
		t.Fatalf("bad accounting: %+v", s)
	}
	q.Close()
	if q.Push(Key{}, []byte("closed")) {
		t.Fatal("accepted after close")
	}
	if _, e := q.Next(context.Background()); e == nil {
		t.Fatal("closed queue did not unblock")
	}
}

func TestExpiryAndCancellation(t *testing.T) {
	q, _ := New(Config{Mode: "fair", DelayMS: 1})
	defer q.Close()
	q.Push(Key{}, []byte("expired"))
	// Advance the enqueue timestamp without relying on scheduler sleep precision.
	q.mu.Lock()
	q.flows[Key{}].items[0].Enqueued = time.Now().Add(-time.Second)
	q.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if _, e := q.Next(ctx); !errors.Is(e, context.DeadlineExceeded) {
		t.Fatal(e)
	}
	if s := q.Stats(); s.Expired != 1 || s.Packets != 0 || s.Bytes != 0 || s.Flows != 0 {
		t.Fatalf("expired data retained: %+v", s)
	}
}

func TestQueueRejectsInvalidBudgets(t *testing.T) {
	for _, c := range []Config{{Mode: "unknown"}, {Packets: -1}, {Bytes: 1279}, {Flows: 1025}, {PerFlow: -1}, {DelayMS: 10001}, {BytesPerSecond: -1}, {BytesPerSecond: 1}, {BurstBytes: 1279}} {
		if _, e := New(c); e == nil {
			t.Fatalf("accepted %+v", c)
		}
	}
}
