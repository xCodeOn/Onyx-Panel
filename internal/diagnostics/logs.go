package diagnostics

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"
)

type LogService struct {
	runner Runner
	slots  chan struct{}
	tick   time.Duration
}

func NewLogService(r Runner) *LogService {
	return &LogService{runner: r, slots: make(chan struct{}, 8), tick: time.Second}
}
func (s *LogService) ValidateUnit(unit string) error {
	_, e := (Command{Kind: LogsFollow, Unit: Unit(unit)}).Plan()
	return e
}

// Follow writes SSE data lines and one-second heartbeat. Caller verifies admin
// and sets HTTP headers only after validating the unit. Context cancellation
// kills ExecRunner's subprocess and unblocks backpressure.
func (s *LogService) Follow(ctx context.Context, unit string, w io.Writer, flush func() error) error {
	if s == nil || s.runner == nil || w == nil {
		return errors.New("log service unavailable")
	}
	if e := s.ValidateUnit(unit); e != nil {
		return e
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		return errors.New("too many journal streams")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	lines := make(chan string, 32)
	done := make(chan error, 1)
	go func() {
		var scrub redactor
		done <- s.runner.Stream(ctx, Command{Kind: LogsFollow, Unit: Unit(unit)}, func(line string) error {
			line = scrub.line(line)
			if line == "" {
				return nil
			}
			select {
			case lines <- line:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
		close(lines)
	}()
	tick := time.NewTicker(s.tick)
	defer tick.Stop()
	write := func(text string) error {
		if _, e := io.WriteString(w, text); e != nil {
			return e
		}
		if flush != nil {
			return flush()
		}
		return nil
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case line, ok := <-lines:
			if !ok {
				return <-done
			}
			if e := write(fmt.Sprintf("data: %s\n\n", line)); e != nil {
				return e
			}
		case <-tick.C:
			if e := write(": ping\n\n"); e != nil {
				return e
			}
		}
	}
}
