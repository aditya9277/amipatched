// Package notify shows desktop notifications. Notifications carry what is
// affected and the one action to take; they never have buttons that apply
// anything.
package notify

import "context"

// Desktop shows a notification. Text is sanitized and length-capped here.
// It returns nil without doing anything on headless systems.
func Desktop(ctx context.Context, title, body string) error { return desktop(ctx, title, body) }
