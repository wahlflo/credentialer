package regex

import "github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"

// keywordMatcher finds which of a set of keywords occur in a file with a single pass over the
// content (Aho-Corasick automaton). Keywords are matched case-insensitively for ASCII letters;
// the case folding is part of the transition table, so the content does not have to be copied.
type keywordMatcher struct {
	// transitions[state<<8 | byte] is the next state, failure transitions are precomputed
	transitions []int32
	// outputs[state] are the ids of all keywords which end in this state
	outputs     [][]int32
	numKeywords int
}

// newKeywordMatcher builds the automaton. The id of a keyword is its index in the slice.
// Keywords must be lower case and not empty.
func newKeywordMatcher(keywords [][]byte) *keywordMatcher {
	matcher := &keywordMatcher{numKeywords: len(keywords)}
	newState := func() int32 {
		matcher.transitions = append(matcher.transitions, make([]int32, 256)...)
		for i := len(matcher.transitions) - 256; i < len(matcher.transitions); i++ {
			matcher.transitions[i] = -1
		}
		matcher.outputs = append(matcher.outputs, nil)
		return int32(len(matcher.outputs) - 1)
	}
	newState() // root

	// trie of the keywords
	for id, keyword := range keywords {
		state := int32(0)
		for _, c := range keyword {
			index := int(state)<<8 | int(c)
			if matcher.transitions[index] < 0 {
				next := newState()
				matcher.transitions[index] = next
			}
			state = matcher.transitions[index]
		}
		matcher.outputs[state] = append(matcher.outputs[state], int32(id))
	}

	// breadth first search to compute failure links and complete the transition table
	failure := make([]int32, len(matcher.outputs))
	queue := make([]int32, 0, len(matcher.outputs))
	for c := 0; c < 256; c++ {
		if next := matcher.transitions[c]; next > 0 {
			failure[next] = 0
			queue = append(queue, next)
		} else {
			matcher.transitions[c] = 0
		}
	}
	for len(queue) > 0 {
		state := queue[0]
		queue = queue[1:]
		matcher.outputs[state] = append(matcher.outputs[state], matcher.outputs[failure[state]]...)
		for c := 0; c < 256; c++ {
			index := int(state)<<8 | c
			fallback := matcher.transitions[int(failure[state])<<8|c]
			if next := matcher.transitions[index]; next >= 0 {
				failure[next] = fallback
				queue = append(queue, next)
			} else {
				matcher.transitions[index] = fallback
			}
		}
	}

	// case-insensitive: an upper case letter behaves like the lower case letter
	for state := 0; state < len(matcher.outputs); state++ {
		for c := 'A'; c <= 'Z'; c++ {
			matcher.transitions[state<<8|int(c)] = matcher.transitions[state<<8|int(c+'a'-'A')]
		}
	}
	return matcher
}

// findKeywords returns for every keyword id if the keyword occurs in the content.
func (matcher *keywordMatcher) findKeywords(content []byte) []bool {
	found := make([]bool, matcher.numKeywords)
	if matcher.numKeywords == 0 {
		return found
	}
	remaining := matcher.numKeywords
	transitions := matcher.transitions
	outputs := matcher.outputs
	state := int32(0)
	for _, c := range content {
		state = transitions[int(state)<<8|int(c)]
		if outputs[state] == nil {
			continue
		}
		for _, id := range outputs[state] {
			if !found[id] {
				found[id] = true
				remaining--
			}
		}
		if remaining == 0 {
			break
		}
	}
	return found
}

// lowerKeyword converts a keyword to the form expected by newKeywordMatcher
func lowerKeyword(keyword string) []byte {
	return patterns.ToLowerASCII([]byte(keyword))
}
