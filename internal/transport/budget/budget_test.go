package budget

import (
	"stunturn/internal/model"
	"sync"
	"testing"
)

func TestBudgetSharedByIndependentPayloadExecutors(t *testing.T) {
	p := New(model.ResourceLimits{Sessions: 2, ByPayload: map[model.Payload]int{model.Stream: 2, model.Packet: 2, model.Frame: 1}})
	a, e := p.Acquire(model.Stream)
	if e != nil {
		t.Fatal(e)
	}
	b, e := p.Acquire(model.Packet)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = p.Acquire(model.Frame); e == nil {
		t.Fatal("separate executor bypassed total budget")
	}
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); a() }()
	}
	wg.Wait()
	c, e := p.Acquire(model.Frame)
	if e != nil {
		t.Fatal(e)
	}
	b()
	c()
	if _, e = p.Acquire(model.Datagram); e == nil {
		t.Fatal("unconfigured resource permitted")
	}
}

func TestGroupRollsBackPartialAcquisition(t *testing.T) {
	service := New(model.ResourceLimits{Sessions: 1, ByPayload: map[model.Payload]int{model.Stream: 1}})
	grant := New(model.ResourceLimits{Sessions: 1, ByPayload: map[model.Payload]int{model.Stream: 1}})
	occupied, err := grant.Acquire(model.Stream)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = (Group{service, grant}).Acquire(model.Stream); err == nil {
		t.Fatal("exhausted grant accepted")
	}
	// The failed grant acquisition must release the already-acquired service slot.
	free, err := service.Acquire(model.Stream)
	if err != nil {
		t.Fatal("partial acquisition leaked", err)
	}
	free()
	occupied()
	release, err := (Group{service, grant}).Acquire(model.Stream)
	if err != nil {
		t.Fatal(err)
	}
	release()
	release()
	again, err := (Group{service, grant}).Acquire(model.Stream)
	if err != nil {
		t.Fatal(err)
	}
	again()
}
