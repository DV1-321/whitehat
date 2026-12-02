// Package templates embeds the starter files that "whitehat init" writes.
package templates

import _ "embed"

// Charter is the starter CHARTER.md.
//
//go:embed CHARTER.md
var Charter string

// Skill is the starter SKILL.md for a remediation skill.
//
//go:embed SKILL.md
var Skill string
