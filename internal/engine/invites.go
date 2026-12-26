package engine

import (
	"context"
	"encoding/json"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/host"
	"github.com/xCodeOn/Onyx-Panel/next/internal/metrics"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"github.com/xCodeOn/Onyx-Panel/next/internal/publicsub"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

// ClaimInvite atomically consumes one invitation and writes the newly created
// subscription. No new connection is provisioned until actual HWID issuance;
// the same durable journal protects both registry and invitation state.
func (f *FixtureManager) ClaimInvite(ctx context.Context, token string, now time.Time) (store.Document, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	p := store.Under(f.root)
	var result store.Document
	e := store.WithLock(p.Data+".lock", func() error {
		return store.WithLock(p.Users+".lock", func() error {
			d, e := store.ReadObject(p.Data)
			if e != nil {
				return e
			}
			r, e := store.ReadObject(p.Users)
			if e != nil {
				return e
			}
			draft, e := publicsub.DraftClaim(d, r, token, now)
			if e != nil {
				return e
			}
			metrics.RecordAudit(draft.State, now, "invite-claim", store.String(draft.Subscription["id"]), "активировано приглашение", "public")
			a, e := json.Marshal(draft.State)
			if e != nil {
				return e
			}
			b, e := json.Marshal(draft.Registry)
			if e != nil {
				return e
			}
			a = append(a, '\n')
			b = append(b, '\n')
			files := []host.Config{{Path: host.PanelData, Data: a}, {Path: host.Users, Data: b}}
			if f.config.DeploymentRunner != nil {
				_, e = f.deployment().Apply(ctx, protocols.DeploymentPlan{}, files)
			} else {
				_, e = f.simpleEngine().Apply(ctx, files)
			}
			if e != nil {
				return e
			}
			result = draft.Subscription
			return nil
		})
	})
	return result, e
}
