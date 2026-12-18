package main

import (
	"context"
	"errors"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/fix"
	"whitehat/internal/router"
)

// readRouter asks the home router which ports it forwards from the internet,
// keeps the answer in the environment folder, and says whether it differs
// from the one kept before. It changes nothing on the router.
func readRouter(ctx context.Context, dir string, c *charter.Charter, now time.Time) (changed bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	before, had := router.Load(dir)
	rd := router.Read(ctx, fix.LocalHost(dir, c, now), now)
	if err := router.Save(dir, rd); err != nil {
		return false, err
	}
	changed = !had || router.Changed(before, rd)
	if rd.Problem != "" {
		return changed, errors.New(rd.Problem)
	}
	return changed, nil
}
