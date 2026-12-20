package tray

import (
	"time"

	"whitehat/internal/glance"
)

// Options say what the icon shows and does.
type Options struct {
	// Glance says how things stand; it is asked every Every (30 seconds when
	// not set), on the icon's own thread, so it has to be quick.
	Glance func() glance.Glance
	Every  time.Duration
	// Open opens the page; it runs on a goroutine of its own.
	Open func()
	// Before is how things stood when the icon was last shown, so that a new
	// start does not tell again what was told; Seen is told each change, to
	// keep it for the next start.
	Before glance.Glance
	Seen   func(glance.Glance)
	// UrgentElsewhere: something newly urgent gets a message box from the
	// program the icon lives in, so the icon's notice does not say it twice.
	UrgentElsewhere bool
}
