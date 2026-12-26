// Package workers composes native background jobs with explicit runtime
// dependencies. It never silently substitutes a fake success for a missing job.
package workers

import (
	"context"
	"errors"
	"sync"
	"time"
)

type Task func(context.Context, time.Time) error
type Spec struct {
	Name                       string
	Initial, Interval, Timeout time.Duration
	Run                        Task
}
type Status struct {
	Name, State                   string
	Attempts, Successes, Failures uint64
	LastStart, LastSuccess, Next  time.Time
}
type Runner struct {
	mu        sync.Mutex
	running   bool
	specs     []Spec
	status    map[string]Status
	stopHooks []func()
}

func New(specs []Spec) (*Runner, error) {
	r := &Runner{specs: append([]Spec(nil), specs...), status: map[string]Status{}}
	for _, s := range specs {
		if s.Name == "" || s.Initial < 0 || s.Interval < 0 || s.Timeout <= 0 {
			return nil, errors.New("invalid worker schedule")
		}
		if _, ok := r.status[s.Name]; ok {
			return nil, errors.New("duplicate worker name")
		}
		st := "waiting"
		if s.Run == nil {
			st = "unavailable"
		}
		r.status[s.Name] = Status{Name: s.Name, State: st}
	}
	return r, nil
}

// AddStopHook registers a synchronous resource quiescer before starting the
// worker group. Run returns only after all tasks and these hooks complete.
// The hook must be bounded and reusable across maintenance stop/start.
func (r *Runner) AddStopHook(fn func()) error {
	if fn == nil {
		return errors.New("worker stop hook missing")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.running {
		return errors.New("cannot add stop hook while workers running")
	}
	r.stopHooks = append(r.stopHooks, fn)
	return nil
}

func (r *Runner) Snapshot() map[string]Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := map[string]Status{}
	for k, v := range r.status {
		out[k] = v
	}
	return out
}
func (r *Runner) update(name string, fn func(*Status)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.status[name]
	fn(&s)
	r.status[name] = s
}
func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
func safeCall(ctx context.Context, t Task, now time.Time) (err error) {
	defer func() {
		if recover() != nil {
			err = errors.New("worker panic")
		}
	}()
	return t(ctx, now)
}

// Run waits for all worker loops on cancellation. Each task is called directly
// rather than spawning per tick: slow tasks cannot overlap or leak goroutines.
// Adapters must obey context cancellation to ensure a bounded shutdown.
func (r *Runner) Run(ctx context.Context) error {
	r.mu.Lock()
	if r.running {
		r.mu.Unlock()
		return errors.New("workers already running")
	}
	r.running = true
	hooks := append([]func(){}, r.stopHooks...)
	r.mu.Unlock()
	defer func() { r.mu.Lock(); r.running = false; r.mu.Unlock() }()
	var wg sync.WaitGroup
	for _, s := range r.specs {
		if s.Run == nil {
			continue
		}
		wg.Add(1)
		go func(s Spec) { defer wg.Done(); r.loop(ctx, s) }(s)
	}
	wg.Wait()
	for _, hook := range hooks {
		hook()
	}
	return ctx.Err()
}
func (r *Runner) loop(ctx context.Context, s Spec) {
	delay := s.Initial
	var failures int
	for {
		r.update(s.Name, func(st *Status) { st.State = "waiting"; st.Next = time.Now().Add(delay) })
		if !sleep(ctx, delay) {
			r.update(s.Name, func(st *Status) { st.State = "stopped"; st.Next = time.Time{} })
			return
		}
		if ctx.Err() != nil {
			return
		}
		now := time.Now()
		r.update(s.Name, func(st *Status) { st.State = "running"; st.Attempts++; st.LastStart = now; st.Next = time.Time{} })
		runctx, cancel := context.WithTimeout(ctx, s.Timeout)
		e := safeCall(runctx, s.Run, now)
		if e == nil {
			e = runctx.Err()
		}
		cancel()
		if e == nil {
			failures = 0
			r.update(s.Name, func(st *Status) { st.Successes++; st.LastSuccess = time.Now(); st.State = "ok" })
		} else {
			failures++
			r.update(s.Name, func(st *Status) { st.Failures++; st.State = "failed" })
		}
		if s.Interval == 0 && e == nil {
			r.update(s.Name, func(st *Status) { st.State = "complete" })
			return
		}
		delay = s.Interval
		if delay == 0 {
			delay = time.Second
		}
		if failures > 0 {
			n := failures
			if n > 3 {
				n = 3
			}
			for i := 0; i < n; i++ {
				if delay >= 24*time.Hour {
					break
				}
				delay *= 2
			}
		}
		if ctx.Err() != nil {
			r.update(s.Name, func(st *Status) { st.State = "stopped" })
			return
		}
	}
}
