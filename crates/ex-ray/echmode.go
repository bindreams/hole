package main

import (
	"fmt"
	"slices"
	"strings"
)

// The ECH modes, by the words of the `ech` option. docs/how-it-works/ech-and-doh.md
// defines them; the bridge reads the same words (crates/bridge, EchMode).
const (
	echDisabled   = "disabled"
	echAdvertised = "advertised"
	echRequired   = "required"
)

// echModes lists the modes in the order an error names them.
var echModes = []string{echDisabled, echAdvertised, echRequired}

// deprecatedEchModes maps a mode's former word to the mode.
var deprecatedEchModes = map[string]string{
	"never":  echDisabled,
	"auto":   echAdvertised,
	"always": echRequired,
}

// parseEchOption sets dest, the ech flag, to the mode the ech option names, or, when
// the option is absent, to the mode the flag's own value names. It warns about a
// deprecated word and replaces it, so nothing behind it sees one.
func parseEchOption(opts Args, dest *string) error {
	word, ok := opts.Get("ech")
	if !ok {
		word = *dest
	}
	if mode, deprecated := deprecatedEchModes[word]; deprecated {
		logWarn(fmt.Sprintf("ech=%s is deprecated, use ech=%s", word, mode))
		word = mode
	}
	if !slices.Contains(echModes, word) {
		return newError("invalid ech: expected one of " + strings.Join(echModes, ", "))
	}
	*dest = word
	return nil
}
