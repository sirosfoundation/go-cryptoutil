package jcs

import (
	"crypto/ed25519"
	stdjson "encoding/json"
	"testing"

	jsonv2 "github.com/go-json-experiment/json"
	"github.com/go-json-experiment/json/jsontext"
	jsonv1 "github.com/go-json-experiment/json/v1"
)

// The proof a document carries must survive being read into the exported
// struct and written back out: the signature covers the proof's "@context"
// (eddsa-jcs-2022 section 3.3.1 step 2), so a struct that drops it turns a
// valid proof into one that verifies nowhere. See issue #50.
func TestAProofSurvivesTheTypedStruct(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	suite := NewSuite()

	for name, document := range map[string]map[string]any{
		"an array context": {
			"@context": []any{"https://www.w3.org/ns/credentials/v2", "https://www.w3.org/ns/credentials/examples/v2"},
			"id":       "urn:uuid:array",
		},
		"a string context": {
			"@context": "https://www.w3.org/ns/credentials/v2",
			"id":       "urn:uuid:string",
		},
		"an object context": {
			"@context": map[string]any{"@vocab": "https://example.org/"},
			"id":       "urn:uuid:object",
		},
		"no context at all": {
			"id": "urn:uuid:none",
		},
	} {
		t.Run(name, func(t *testing.T) {
			signed, err := suite.Sign(document, priv, &SignOptions{
				VerificationMethod: "did:key:zTest#zTest",
				ProofPurpose:       "assertionMethod",
			})
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			if err := suite.Verify(signed, pub); err != nil {
				t.Fatalf("the freshly signed document does not verify: %v", err)
			}

			// The round trip the issue is about: proof out to the struct,
			// struct back to a proof.
			proofJSON, err := stdjson.Marshal(signed[keyProof])
			if err != nil {
				t.Fatal(err)
			}
			var typed DataIntegrityProof
			if err := stdjson.Unmarshal(proofJSON, &typed); err != nil {
				t.Fatalf("unmarshal into DataIntegrityProof: %v", err)
			}
			rebuiltJSON, err := stdjson.Marshal(typed)
			if err != nil {
				t.Fatal(err)
			}
			var rebuilt map[string]any
			if err := stdjson.Unmarshal(rebuiltJSON, &rebuilt); err != nil {
				t.Fatal(err)
			}

			signed[keyProof] = rebuilt
			if err := suite.Verify(signed, pub); err != nil {
				t.Errorf("the proof no longer verifies after a trip through DataIntegrityProof: %v", err)
			}
		})
	}
}

// An absent "@context" and an explicit null are different documents, and the
// struct has to tell them apart: omitempty would collapse both to absent, so
// a proof that said null would come back saying nothing.
func TestAnExplicitNullContextIsNotAnAbsentOne(t *testing.T) {
	for name, marshal := range map[string]struct {
		unmarshal func([]byte, *DataIntegrityProof) error
		marshal   func(DataIntegrityProof) ([]byte, error)
	}{
		"encoding/json": {
			unmarshal: func(b []byte, p *DataIntegrityProof) error { return stdjson.Unmarshal(b, p) },
			marshal:   func(p DataIntegrityProof) ([]byte, error) { return stdjson.Marshal(p) },
		},
		"the v1-compatible options this package signs with": {
			unmarshal: func(b []byte, p *DataIntegrityProof) error {
				return jsonv2.Unmarshal(b, p, jsonv1.DefaultOptionsV1())
			},
			marshal: func(p DataIntegrityProof) ([]byte, error) {
				return jsonv2.Marshal(p, jsonv1.DefaultOptionsV1())
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			for _, tc := range []struct {
				name string
				in   string
				want string
			}{
				{"absent", `{"type":"DataIntegrityProof"}`, ""},
				{"null", `{"type":"DataIntegrityProof","@context":null}`, "null"},
				{"a string", `{"type":"DataIntegrityProof","@context":"https://example.org/"}`, `"https://example.org/"`},
				{"an array", `{"type":"DataIntegrityProof","@context":["a","b"]}`, `["a","b"]`},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var p DataIntegrityProof
					if err := marshal.unmarshal([]byte(tc.in), &p); err != nil {
						t.Fatalf("unmarshal: %v", err)
					}
					if got := string(p.Context); got != tc.want {
						t.Errorf("Context = %q, want %q", got, tc.want)
					}

					out, err := marshal.marshal(p)
					if err != nil {
						t.Fatalf("marshal: %v", err)
					}
					if !sameJSONKey(t, out, []byte(tc.in)) {
						t.Errorf("round trip changed the proof: %s -> %s", tc.in, out)
					}
				})
			}
		})
	}
}

// sameJSONKey reports whether two proofs agree on "@context": present with
// the same value, or absent in both.
func sameJSONKey(t *testing.T, got, want []byte) bool {
	t.Helper()
	var g, w map[string]jsontext.Value
	if err := stdjson.Unmarshal(got, &g); err != nil {
		t.Fatal(err)
	}
	if err := stdjson.Unmarshal(want, &w); err != nil {
		t.Fatal(err)
	}
	gv, gok := g[keyContext]
	wv, wok := w[keyContext]
	if gok != wok {
		return false
	}
	return string(gv) == string(wv)
}

// A caller that clears the context writes a proof without one, rather than
// an error. A slice is zero only when it is nil, so under omitzero an empty,
// non-nil value reaches the encoder and fails there; omitempty omits it.
func TestAClearedContextIsAProofWithoutOne(t *testing.T) {
	p := DataIntegrityProof{Type: ProofTypeDataIntegrity, Context: jsontext.Value{}}

	// Compared against a proof with no @context at all, so the assertion
	// names what must happen - the key is omitted - rather than only ruling
	// out null. An output carrying "@context":[] or "" would fail this.
	const noContext = `{"type":"DataIntegrityProof"}`

	out, err := stdjson.Marshal(p)
	if err != nil {
		t.Fatalf("a cleared context must marshal, not fail: %v", err)
	}
	if !sameJSONKey(t, out, []byte(noContext)) {
		t.Errorf("a cleared context must be omitted entirely: %s", out)
	}

	out, err = jsonv2.Marshal(p, jsonv1.DefaultOptionsV1())
	if err != nil {
		t.Fatalf("a cleared context must marshal, not fail: %v", err)
	}
	if !sameJSONKey(t, out, []byte(noContext)) {
		t.Errorf("a cleared context must be omitted entirely: %s", out)
	}
}
