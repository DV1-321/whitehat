package alarmtest

import (
	"strconv"
	"strings"
)

// antivirusOn reads the lines "name|state" that Windows Security gives for
// each antivirus product it knows and returns the names of those whose
// protection is on. Of the state, a number, the second byte is 0x10 or 0x11
// when the product reports its protection on, 0x00 or 0x01 when it is off.
func antivirusOn(out string) []string {
	var on []string
	for _, line := range strings.Split(out, "\n") {
		name, state, ok := strings.Cut(strings.TrimSpace(line), "|")
		if !ok || name == "" {
			continue
		}
		n, err := strconv.ParseUint(strings.TrimSpace(state), 10, 32)
		if err != nil {
			continue
		}
		if b := (n >> 8) & 0xFF; b == 0x10 || b == 0x11 {
			on = append(on, name)
		}
	}
	return on
}
