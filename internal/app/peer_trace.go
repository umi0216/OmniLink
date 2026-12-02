package app

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"stunturn/internal/security"
)

type peerTraceKey struct{}
type peerTrace struct {
	logger  *slog.Logger
	started time.Time
}

// One attempt spans signaling, authentication, attachment and retirement. Events
// go to the process journal, never Raft. No packet payloads, tokens or keys.
func tracePeerAttempt(ctx context.Context, rule PeerRule, state clientIdentity) context.Context {
	return context.WithValue(ctx, peerTraceKey{}, peerTrace{
		logger:  slog.Default().With("attempt", security.RandomID(), "rule", rule.ID, "revision", rule.Revision, "node", state.NodeID, "profile", peerProfile(rule), "mode", rule.Mode, "coordinator", state.GatewayURL),
		started: time.Now(),
	})
}
func tracePeer(ctx context.Context, event string, err error, args ...any) {
	trace, ok := ctx.Value(peerTraceKey{}).(peerTrace)
	if !ok {
		return
	}
	fields := []any{"event", event, "elapsed_ms", time.Since(trace.started).Milliseconds()}
	level := slog.LevelInfo
	if err != nil {
		// Bound remote close reasons; JSON logging escapes any control characters.
		message := err.Error()
		if len(message) > 1024 {
			message = message[:1024]
		}
		fields = append(fields, "error", strings.ToValidUTF8(message, "�"))
		level = slog.LevelWarn
	}
	trace.logger.Log(ctx, level, "peer lifecycle", append(fields, args...)...)
}
