package charter

import "strings"

// sections are the headings whose tables whitehat reads, as written.
var sections = []string{"Hosts", "Crown jewels", "Expected listeners", "Rules"}

// misspelled gives the heading a section name was probably meant to be: one
// of whitehat's that it differs from by a letter or two. It is "" for one of
// whitehat's own and for a heading that is plainly something else.
func misspelled(section string) string {
	best, at := "", 3
	for _, s := range sections {
		d := editDistance(section, strings.ToLower(s))
		if d == 0 {
			return ""
		}
		if d < at {
			best, at = s, d
		}
	}
	return best
}

// editDistance counts the letters to add, drop or change to get from a to b.
func editDistance(a, b string) int {
	x, y := []rune(a), []rune(b)
	row := make([]int, len(y)+1)
	for j := range row {
		row[j] = j
	}
	for i := 1; i <= len(x); i++ {
		prev := row[0]
		row[0] = i
		for j := 1; j <= len(y); j++ {
			cost := prev
			if x[i-1] != y[j-1] {
				cost++
			}
			prev = row[j]
			row[j] = min(cost, row[j]+1, row[j-1]+1)
		}
	}
	return row[len(y)]
}
