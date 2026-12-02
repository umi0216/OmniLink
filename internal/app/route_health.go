package app

import (
	"context"
	"time"

	"stunturn/internal/transport/pathquality"
)

type routeHealthKey struct{}

func withRouteHealth(ctx context.Context, p PeerRule) context.Context {
	if p.Protocol != "route" || routeHealth(ctx) != nil {
		return ctx
	}
	return context.WithValue(ctx, routeHealthKey{}, &pathquality.History{})
}
func routeHealth(ctx context.Context) *pathquality.History {
	h, _ := ctx.Value(routeHealthKey{}).(*pathquality.History)
	return h
}
func recordRouteProbe(ctx context.Context, rtt time.Duration, err error) {
	if ctx.Err() != nil {
		return
	}
	routeHealth(ctx).Record(rtt, err == nil, time.Now())
}
