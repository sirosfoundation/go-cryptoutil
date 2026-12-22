package pkcs11pool

import (
	"errors"
	"testing"

	"github.com/miekg/pkcs11"
)

// TestCollectUpToKeepsAskingUntilTheSearchIsDone.
//
// C_FindObjects returns at most the count asked for. Returning fewer is not a
// statement that no more match - the search is over only when a call comes
// back empty. A module that hands matches over one at a time is conformant,
// and on one of those, asking once for two and getting one would make an
// ambiguous selector look unique. That is the case the uniqueness checks in
// FindCertificate and findTheOnlyPrivateKey exist to catch, so it is the case
// this has to get right.
func TestCollectUpToKeepsAskingUntilTheSearchIsDone(t *testing.T) {
	for name, tc := range map[string]struct {
		available int // how many objects actually match
		perCall   int // how many the module hands over per call
		want      int // handles collected when asking for 2
	}{
		"two matches, one per call":  {available: 2, perCall: 1, want: 2},
		"two matches, both at once":  {available: 2, perCall: 2, want: 2},
		"one match, one per call":    {available: 1, perCall: 1, want: 1},
		"no match":                   {available: 0, perCall: 1, want: 0},
		"many matches, one per call": {available: 9, perCall: 1, want: 2},
		"many matches, batched":      {available: 9, perCall: 5, want: 2},
	} {
		t.Run(name, func(t *testing.T) {
			left := tc.available
			calls := 0
			next := func(max int) ([]pkcs11.ObjectHandle, error) {
				calls++
				if calls > 10 {
					t.Fatal("collectUpTo did not stop; it must give up when a call returns nothing")
				}
				n := min(min(tc.perCall, max), left)
				left -= n
				out := make([]pkcs11.ObjectHandle, n)
				for i := range out {
					out[i] = pkcs11.ObjectHandle(100 + i)
				}
				return out, nil
			}

			got, err := collectUpTo(2, next)
			if err != nil {
				t.Fatalf("collectUpTo: %v", err)
			}
			if len(got) != tc.want {
				t.Errorf("collected %d handles, want %d: a module handing matches over %d at a time "+
					"must not make %d matches look like %d", len(got), tc.want, tc.perCall, tc.available, len(got))
			}
		})
	}
}

// TestCollectUpToNeverAsksForMoreThanItStillNeeds, so a search is not left
// holding handles the caller never reads.
func TestCollectUpToNeverAsksForMoreThanItStillNeeds(t *testing.T) {
	var asked []int
	next := func(max int) ([]pkcs11.ObjectHandle, error) {
		asked = append(asked, max)
		return []pkcs11.ObjectHandle{1}, nil
	}
	if _, err := collectUpTo(3, next); err != nil {
		t.Fatal(err)
	}
	want := []int{3, 2, 1}
	if len(asked) != len(want) {
		t.Fatalf("asked %v, want %v", asked, want)
	}
	for i := range want {
		if asked[i] != want[i] {
			t.Errorf("call %d asked for %d, want %d", i+1, asked[i], want[i])
		}
	}
}

// TestCollectUpToPropagatesTheModulesError rather than reporting the handles
// it happened to gather first: a partial answer from a failed search would be
// read as a complete one.
func TestCollectUpToPropagatesTheModulesError(t *testing.T) {
	boom := errors.New("CKR_DEVICE_ERROR")
	calls := 0
	next := func(int) ([]pkcs11.ObjectHandle, error) {
		calls++
		if calls == 1 {
			return []pkcs11.ObjectHandle{1}, nil
		}
		return nil, boom
	}
	got, err := collectUpTo(2, next)
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want %v", err, boom)
	}
	if got != nil {
		t.Errorf("a failed search returned %v; a partial result would be read as a complete one", got)
	}
}
