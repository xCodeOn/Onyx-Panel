package main

import (
	"context"
	"errors"
	"flag"
	"fmt"

	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
)

func operatorMigrationAction(ctx context.Context, action string, args []string) error {
	if !migrate.OperatorTrialBuild() {
		return migrate.ErrProductionLocked
	}
	fs := flag.NewFlagSet(action, flag.ContinueOnError)
	pkg := fs.String("package", "", "trusted signed local package")
	key := fs.String("public-key", "", "separately trusted release public key")
	qkey := fs.String("qualification-key", "", "distinct local qualification trust public key (not a certification)")
	ack := fs.String("ack", "", "exact explicit operator risk acknowledgment")
	if e := fs.Parse(args); e != nil {
		return e
	}
	if fs.NArg() != 0 || *pkg == "" || *key == "" || *qkey == "" {
		return errors.New("operator migration requires explicit local package and distinct trust keys")
	}
	switch action {
	case "operator-migration-ack":
		if *ack != "" {
			return errors.New("unexpected acknowledgment")
		}
		value, e := migrate.ShowLocalOperatorMigrationAcknowledgment(*pkg, *key, *qkey)
		if e != nil {
			return e
		}
		fmt.Println(value)
		return nil
	case "operator-migration-check":
		if *ack != "" {
			return errors.New("unexpected acknowledgment")
		}
		report, e := migrate.CheckLocalOperatorMigration(ctx, *pkg, *key, *qkey)
		if e != nil {
			return e
		}
		return printJSON(report)
	case "operator-prepare-migration":
		if *ack == "" {
			return errors.New("operator acknowledgment is required")
		}
		report, e := migrate.PrepareLocalOperatorMigration(*pkg, *key, *qkey, *ack)
		if e != nil {
			return e
		}
		return printJSON(report)
	case "operator-migrate", "operator-recover-migration":
		if *ack != "" {
			return errors.New("acceptance must be prepared separately")
		}
		report, e := migrate.RunLocalOperatorMigration(ctx, *pkg, *key, *qkey, action == "operator-recover-migration")
		if e != nil {
			return e
		}
		if action == "operator-recover-migration" {
			return printJSON(map[string]bool{"operator_recovery_complete": true})
		}
		return printJSON(report)
	}
	return errors.New("unknown operator action")
}
