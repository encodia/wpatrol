package yara

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
)

// Limits on what a rule set can ask for. Rule sets come from third parties:
// one that exhausts the memory or never ends would stop the scan without a
// chance to recover. Each limit is several times what YARA Forge's core set
// (4,800 rules) uses.
const (
	// maxRuleFile bounds the size of a rule file (YARA Forge's core set is
	// 8 MB), maxRuleBytes that of all of them.
	maxRuleFile  = 32 << 20
	maxRuleBytes = 64 << 20
	maxRules     = 50000
	// maxIncludeDepth bounds nested includes.
	maxIncludeDepth = 16
	// maxName bounds the names of rules, as in YARA.
	maxName = 128
	// maxRuleTokens bounds the length of a rule.
	maxRuleTokens = 1 << 19
	// maxDepth bounds nested parentheses, indexes, not and minus.
	maxDepth = 200
	// maxOperators bounds the arithmetic operators of a condition: each
	// one nests the expression on its left.
	maxOperators = 1000
	// maxReferences bounds the chains of rules that use other rules.
	maxReferences = 100
	// maxHexTokens bounds the elements of a hex string (a run of plain
	// bytes is one), maxHexBranches its alternatives and variable jumps,
	// each of which takes memory while matching.
	maxHexTokens   = 10000
	maxHexBranches = 200
	// maxRegexSize bounds the instructions a regular expression compiles
	// to: matching takes time in proportion. regexCost is what each one
	// counts for besides its instructions.
	maxRegexSize = 20000
	regexCost    = 20

	// Totals of all the rules.
	maxStrings    = 200000
	maxTerms      = 2000000
	maxSetWork    = 5000000
	maxTotalHex   = 1000000
	maxTotalRegex = 1000000
)

// usage is what the rules loaded so far use of the totals above.
type usage struct {
	rules, strings, hex, regex int
	// terms of the conditions, and strings compared with the sets of "of".
	terms, setWork int
}

// add counts n against a total.
func add(total *int, n, limit int, what string) error {
	if *total += n; *total > limit {
		return unsupported("the rule files have more than %d %s in total", limit, what)
	}
	return nil
}

// maxKeptMatches bounds the matches kept while matching a file. Beyond it
// those of other strings are forgotten, and searched again if needed: a file
// made to have many must not keep the rules from being used.
const maxKeptMatches = 8000000

// maxTime bounds the time spent on a file, maxLoadTime that spent reading
// the rules: real sets need a few hundred milliseconds for the largest files
// and to be read. They are replaced in tests.
var (
	maxTime     = 10 * time.Second
	maxLoadTime = time.Minute
)

// ErrLimit is returned by Match when a file needs more time than allowed:
// whether the rules match it is not known.
var ErrLimit = errors.New("the rules take too long")

// stop is the panic that interrupts matching; Match turns it into err.
type stop struct{ err error }

// clock interrupts matching at a deadline.
type clock struct {
	ctx      context.Context
	deadline time.Time
	ticks    uint
}

// tick is called in every loop that rules or files can make long. It looks
// at the time only now and then.
func (c *clock) tick() {
	if c.ticks++; c.ticks%1024 == 0 {
		c.check()
	}
}

// check is for steps that can take long by themselves.
func (c *clock) check() {
	if err := c.ctx.Err(); err != nil {
		panic(stop{err})
	}
	if time.Now().After(c.deadline) {
		panic(stop{ErrLimit})
	}
}

// clean makes text of a rule file fit for messages, which reach terminals
// and notifications: no control characters, at most n characters.
func clean(s string, n int) string {
	var b strings.Builder
	for _, r := range s {
		if n--; n < 0 {
			b.WriteString("…")
			break
		}
		if unicode.IsControl(r) || r == unicode.ReplacementChar {
			r = ' '
		}
		b.WriteRune(r)
	}
	return b.String()
}

// cleanError is an error with a message made clean.
func cleanError(err error) error { return fmt.Errorf("%s", clean(err.Error(), 300)) }
