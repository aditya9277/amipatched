// Package notify shows desktop notifications. Notifications carry what is
// affected and the one action to take; they never have buttons that apply
// anything.
package notify

import (
	"context"
	"errors"
)

// ErrNotShown means nothing could be shown here (headless, SSH, cron without a
// display, or no notification tool). Callers must not treat it as delivered.
var ErrNotShown = errors.New("no way to show a desktop notification here")

// Desktop shows a notification. Text is sanitized and length-capped here.
// It returns ErrNotShown when there is no way to show one.
func Desktop(ctx context.Context, title, body string) error { return desktop(ctx, title, body) }
