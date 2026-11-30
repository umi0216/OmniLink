//go:build linux

package network

import (
	"context"
	"errors"
)

func (l *Linux) CheckSelection(ctx context.Context, r Resource) error {
	s, err := spec[RuleSpec](r)
	if err != nil {
		return err
	}
	rows, err := l.rules(ctx)
	if err != nil {
		return err
	}
	for _, row := range rows {
		if row.Priority == s.Priority {
			return errors.New("selection priority is occupied by an external rule")
		}
	}
	return nil
}
