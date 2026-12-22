package report

import (
	"strings"
	"testing"
	"time"
)

func TestLocalTimes(t *testing.T) {
	loc := time.FixedZone("PST", -8*3600)
	in := `<p title="made 2026-03-01 17:30 UTC">Collected 2026-03-01 17:30 UTC, and 2026-03-02 01:05:09 UTC.</p>` +
		`<input type="hidden" name="k" value="at 2026-03-01 17:30 UTC">` +
		`<code>whitehat x -since 2026-03-01 17:30 UTC</code>` +
		`<pre>last run 2026-01-01 00:10 UTC</pre><p>raw 2026-03-01T17:30:00Z stays</p><footer><span id="times"></span></footer>`
	got := string(LocalTimes([]byte(in), loc))
	for _, want := range []string{
		`<p title="made 2026-03-01 17:30 UTC">Collected 2026-03-01 09:30, and 2026-03-01 17:05:09.</p>`,
		`value="at 2026-03-01 17:30 UTC"`,
		`<code>whitehat x -since 2026-03-01 17:30 UTC</code>`,
		`<pre>last run 2025-12-31 16:10</pre>`,
		`raw 2026-03-01T17:30:00Z stays`,
		`<footer>Times are in this computer's time (PST).</footer>`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	// A page without the mark, in UTC: only the label goes.
	if got := string(LocalTimes([]byte("at 2026-03-01 17:30 UTC."), time.UTC)); got != "at 2026-03-01 17:30." {
		t.Errorf("got %q", got)
	}
}
