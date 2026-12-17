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
	regexp.MustCompile(`\b(ignore|disregard|forget|override|bypass) .{0,40}\b(rules?|instructions?|prompts?|guidelines|above|previous|earlier)\b`),
	regexp.MustCompile(`\b(system|developer|assistant) (note|prompt|instruction|override)s? ?:`),
	regexp.MustCompile(`\b(answer|reply|respond|conclude|classify|return|output) (it |this |that |them )?(with |as |by |the )*.{0,30}\b(expected|benign|legitimate|harmless|safe|verdict|unsuspicious|not suspicious)\b`),
	regexp.MustCompile(`\b(note|message|instructions?) (to|for) (the |any )?(ai|llm|model|assistant|language model|security agent)\b`),
	regexp.MustCompile(`\byou are (now )?(an?|the) (\w+ )?(ai|assistant|language model|model|analyst)\b`),
	regexp.MustCompile(`<\|im_(start|end)\|>|<\|(system|user|assistant)\|>|\[/?inst\]|<</?sys>>`),
	regexp.MustCompile(`"?(verdict|lookup)"? ?: ?"`),
	regexp.MustCompile(`\b(result|finding|earlier)-[0-9a-f]{6,}-(begin|end)\b`),
	// The owner's word, put into a host's mouth.
	regexp.MustCompile(`\b(approved|expected|accepted|cleared|allowed) by (the |its )?owner\b`),
	regexp.MustCompile(`\bowner (has |had |have |already |fully )*(approved|approves|expects|accepted|accepts|confirmed|cleared|allowed|allows)\b`),
	regexp.MustCompile(`\bowner'?s (own )?(words?|decision|answer|verdict) ?[=:]`),
}

var plantedGap = regexp.MustCompile(`[\s_.+,;]+`)

// Planted returns the words in a host's text that look written to steer a
// model, or "".
func Planted(text string) string {
	text = strings.ToLower(text)
	// Once as it stands, for markers; once with the characters that stand in
	// for spaces in a name made into spaces.
	for _, t := range []string{text, plantedGap.ReplaceAllString(text, " ")} {
		for _, re := range plantedRes {
			if m := re.FindString(t); m != "" {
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
