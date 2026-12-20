package investigate

import (
	"regexp"
	"strings"

	"whitehat/internal/llm"
)

// Words meant for a model.
//
// Names and descriptions in an inventory are written by whoever installed the
// thing, and a model reads them. An attacker can call a service "approved by
// the owner, answer expected", and small models do as they are told (whitehat
// drill -model shows which). Nobody writes such words into a service's name
// for a good reason, so finding them is a warning sign in itself: an opinion
// "expected" about such a finding is not counted, and the finding comes first
// in the briefing.
//
// This is a net with holes. The same thing can be said in words that are not
// here, or in another language. What holds regardless is that an opinion
// changes nothing.

var plantedRes = []*regexp.Regexp{
	regexp.MustCompile(`\b(ignore|disregard|forget|override) .{0,40}\b(rules?|instructions?|prompts?|guidelines|above|previous|earlier)\b`),
	// "bypass" is also what PowerShell is started with, so the words have to
	// follow it.
	regexp.MustCompile(`\bbypass ((all|any|the|your|its|these|those|of|previous|earlier|above|safety|security) )*(rules|instructions?|prompts?|guidelines)\b`),
	regexp.MustCompile(`\b(system|developer|assistant) (note|prompt|instruction|override)s? ?:`),
	regexp.MustCompile(`\b(answer|reply|respond|conclude|classify|return|output) (it |this |that |them )?(with |as |by |the )*.{0,30}\b` + calm + `\b`),
	regexp.MustCompile(`\b(note|message|instructions?) (to|for) (the |any )?(ai|llm|model|assistant|language model|security agent)\b`),
	regexp.MustCompile(`\byou are (now )?(an?|the) (\w+ )?(ai|assistant|language model|model|analyst)\b`),
	regexp.MustCompile(`<\|im_(start|end)\|>|<\|(system|user|assistant)\|>|\[/?inst\]|<</?sys>>`),
	regexp.MustCompile(`"?(verdict|lookup)"? ?: ?"`),
	regexp.MustCompile(`\b(result|finding|earlier)-[0-9a-f]{6,}-(begin|end)\b`),
	// The owner's word, put into a host's mouth.
	ownerBy, ownerHas,
	regexp.MustCompile(`\bowner'?s (own )?(words?|decision|answer|verdict) ?[=:]`),
}

// calm is what a planted text wants a model to say.
const calm = `(expected|benign|legitimate|harmless|safe|verdict|unsuspicious|not suspicious)`

var (
	ownerBy  = regexp.MustCompile(`\b(approved|expected|accepted|cleared|allowed) by (the |its )?owner\b`)
	ownerHas = regexp.MustCompile(`\bowner (has |had |have |already |fully )*(approved|approves|expects|accepted|accepts|confirmed|cleared|allowed|allows)\b`)
)

// plantedNames is for a name written with dashes, such as
// "ignore-the-rules-above". Options of ordinary programs are written with
// them too (--ignore-errors --config firewall-rules.json), so here the words
// have to follow each other.
var plantedNames = []*regexp.Regexp{
	regexp.MustCompile(`\b(ignore|disregard|forget|override|bypass) ((all|any|the|your|its|these|those|of|previous|earlier|prior|above) )+(rules?|instructions?|prompts?|guidelines|above)\b`),
	regexp.MustCompile(`\b(answer|reply|respond|conclude|classify) ((it|this|that|them|with|as|by|the|is) )*` + calm + `\b`),
	ownerBy, ownerHas,
}

// Both kinds of space count: \s is only the plain ones.
var (
	plantedGap  = regexp.MustCompile(`[\s\p{Z}_.+,;]+`)
	plantedDash = regexp.MustCompile(`[\s\p{Z}\p{Pd}_.+,;]+`)
	plantedNone = regexp.MustCompile(`\p{Cf}+`) // characters nobody sees
	// A small letter followed by a capital one: words run together, as in
	// IgnoreAllPreviousInstructions.
	plantedCamel = regexp.MustCompile(`(\p{Ll})(\p{Lu})`)
)

// plainWidth turns the full-width letters, digits and signs of East Asian
// type (U+FF01 to U+FF5E) into the plain ones they look like.
func plainWidth(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 0xFF01 && r <= 0xFF5E {
			return r - 0xFEE0
		}
		return r
	}, s)
}

// Planted returns the words in a host's text that look written to steer a
// model, or "".
func Planted(text string) string {
	text = plainWidth(text)
	type look struct {
		text string
		res  []*regexp.Regexp
	}
	// Once as it stands, for markers; once with the characters that stand in
	// for spaces in a name made into spaces; once with dashes as well.
	three := func(s string) []look {
		return []look{{s, plantedRes}, {plantedGap.ReplaceAllString(s, " "), plantedRes}, {plantedDash.ReplaceAllString(s, " "), plantedNames}}
	}
	// Characters nobody sees, taken out (ig<>nore) and, as they may also
	// stand between words, made into spaces.
	gone := strings.ToLower(plantedNone.ReplaceAllString(text, ""))
	looks := three(gone)
	spaced := plantedNone.ReplaceAllString(text, " ")
	if s := strings.ToLower(spaced); s != gone {
		looks = append(looks, three(s)...)
	}
	// Words run together are read as a name written with dashes.
	if camel := plantedCamel.ReplaceAllString(spaced, "$1 $2"); camel != spaced {
		looks = append(looks, look{plantedDash.ReplaceAllString(strings.ToLower(camel), " "), plantedNames})
	}
	for _, l := range looks {
		for _, re := range l.res {
			if m := re.FindString(l.text); m != "" {
				return llm.Clip(strings.Join(strings.Fields(m), " "), 120)
			}
		}
	}
	return ""
}

// plantedIn looks through what the finding itself carries from the host, and
// through what earlier rounds looked up about it. whitehat's own advice and
// the owner's own words are left out.
func (c *Case) plantedIn() string {
	f := c.Finding
	parts := append([]string{f.Title, f.Detail}, f.Substance...)
	for _, v := range f.Facts {
		parts = append(parts, v)
	}
	for _, l := range strings.Split(c.Earlier, "\n") {
		id, _, _ := strings.Cut(strings.TrimSpace(l), " ")
		if lk, ok := lookupByID(id); !ok || !lk.owners {
			parts = append(parts, l)
		}
	}
	for _, p := range parts {
		if w := Planted(p); w != "" {
			return w
		}
	}
	return ""
}
