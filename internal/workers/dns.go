package workers

import (
	"context"
	"errors"
	"time"
)

type DNSState struct {
	Unbound, Adblock bool
	UpdatedTS        int64
}
type DNSResolver interface {
	Healthy(context.Context) error
	Restart(context.Context) error
}
type DNSJobs struct {
	Read                 func(context.Context) (DNSState, error)
	Refresh              func(context.Context, time.Time) error
	RecordRefreshFailure func(context.Context, string) error
	Resolver             DNSResolver
	// Failover must transactionally disable the failed resolver and adblock,
	// switch Xray back to system DNS, verify real runtime and preserve raw cache.
	// An unlink of a marker alone is not a successful failover.
	Failover func(context.Context) error
}

func (d DNSJobs) AdblockTick(ctx context.Context, now time.Time) error {
	if d.Read == nil || d.Refresh == nil {
		return errors.New("adblock worker unavailable")
	}
	state, e := d.Read(ctx)
	if e != nil {
		return e
	}
	if !state.Adblock {
		return nil
	}
	if !state.Unbound {
		return errors.New("adblock marker requires Unbound")
	}
	if state.UpdatedTS > 0 && now.Unix()-state.UpdatedTS < 86400 {
		return nil
	}
	if e = d.Refresh(ctx, now); e != nil {
		if d.RecordRefreshFailure != nil && ctx.Err() == nil {
			if recordErr := d.RecordRefreshFailure(ctx, "Обновление блоклиста не удалось; предыдущий список сохранён."); recordErr != nil {
				return errors.New("adblock refresh failed; state receipt unavailable")
			}
		}
		return errors.New("adblock refresh failed")
	}
	return nil
}
func (d DNSJobs) UnboundTick(ctx context.Context, _ time.Time) error {
	if d.Read == nil || d.Resolver == nil {
		return errors.New("Unbound watchdog unavailable")
	}
	state, e := d.Read(ctx)
	if e != nil {
		return e
	}
	if !state.Unbound {
		return nil
	}
	if e = d.Resolver.Healthy(ctx); e == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if e = d.Resolver.Restart(ctx); e == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if d.Failover == nil {
		return errors.New("Unbound failed; safe system DNS failover unavailable")
	}
	if e = d.Failover(ctx); e != nil {
		return errors.New("Unbound failed; system DNS failover unconfirmed")
	}
	// A successful DNS fallback is a real degraded state, not a healthy resolver.
	return errors.New("Unbound degraded: verified system DNS fallback applied")
}
