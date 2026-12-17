// Package scripts carries the script that registers whitehat's own scheduled
// tasks inside the program, so that the installed whitehat needs no zip of the
// release to do it ("whitehat tasks -register").
package scripts

import _ "embed"

// ScheduleReports is Schedule-Reports.ps1.
//
//go:embed Schedule-Reports.ps1
var ScheduleReports string
