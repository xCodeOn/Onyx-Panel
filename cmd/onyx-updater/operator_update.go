package main

import (
	"context"
	"errors"
	"flag"
	"fmt"

	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
)

func operatorUpdateAction(ctx context.Context, action string, args []string) error {
	if !migrate.OperatorTrialBuild() {
		return migrate.ErrProductionLocked
	}
	f := flag.NewFlagSet(action, flag.ContinueOnError)
	pkg := f.String("package", "", "trusted local signed update directory")
	ack := f.String("ack", "", "exact explicit operator risk acknowledgment")
	if e := f.Parse(args); e != nil {
		return e
	}
	if f.NArg() != 0 || *pkg == "" {
		return errors.New("explicit local update package required")
	}
	switch action {
	case "operator-update-ack":
		if *ack != "" {
			return errors.New("unexpected acknowledgment")
		}
		value, e := migrate.ShowLocalOperatorUpdateAcknowledgment(ctx, *pkg)
		if e != nil {
			return e
		}
		fmt.Println(value)
		return nil
	case "operator-prepare-update":
		if *ack == "" {
			return errors.New("explicit update acknowledgment required")
		}
		v, e := migrate.PrepareLocalOperatorUpdate(ctx, *pkg, *ack)
		if e != nil {
			return e
		}
		return printJSON(v)
	}
	return errors.New("unknown operator update action")
}
