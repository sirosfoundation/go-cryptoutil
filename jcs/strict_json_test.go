// Tests for what this suite refuses to encode. RFC 8785 prohibits invalid
// Unicode and duplicate member names; encoding/json silently repaired both,
// which let two different documents share one set of signed bytes.
package jcs

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	encjson "encoding/json"
	"reflect"
	"testing"

	jsonv2 "github.com/go-json-experiment/json"
	"github.com/go-json-experiment/json/jsontext"
)

func strictKeys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return pub, priv
}

func strictOpts() *SignOptions {
	return &SignOptions{VerificationMethod: "did:example:1#key-1", ProofPurpose: "assertionMethod"}
}

// A lone 0xff is not valid UTF-8. encoding/json wrote it as U+FFFD, so this
// document and one that really held U+FFFD canonicalized to the same bytes
// and a signature over either covered both.
func TestSignRefusesInvalidUTF8(t *testing.T) {
	_, priv := strictKeys(t)
	invalid := string([]byte{0x66, 0xff, 0x6f})

	for name, doc := range map[string]any{
		"in a value":        map[string]any{"name": invalid},
		"in a key":          map[string]any{invalid: "value"},
		"nested in a value": map[string]any{"outer": map[string]any{"inner": invalid}},
		"inside an array":   map[string]any{"list": []any{"fine", invalid}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewSuite().Sign(doc, priv, strictOpts()); err == nil {
				t.Fatal("Sign accepted a document holding invalid UTF-8")
			}
		})
	}
}

// The replacement character itself is ordinary text and must still sign, or
// the fix would be refusing valid documents rather than invalid bytes.
func TestSignAcceptsTheReplacementCharacterItself(t *testing.T) {
	pub, priv := strictKeys(t)
	signed, err := NewSuite().Sign(map[string]any{"name": "f�o"}, priv, strictOpts())
	if err != nil {
		t.Fatalf("Sign refused a document holding a real U+FFFD: %v", err)
	}
	if err := NewSuite().Verify(signed, pub); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

// The attack the lossy encoder allowed: sign a document that really holds
// U+FFFD, then present one holding the raw invalid bytes it was standing in
// for. encoding/json canonicalized both to the same thing, so the second
// verified under the first one's signature while any other reader saw
// different bytes. The two must not share a signature.
func TestVerifyRefusesInvalidUTF8StandingInForAReplacementCharacter(t *testing.T) {
	pub, priv := strictKeys(t)

	signed, err := NewSuite().Sign(map[string]any{"name": "f\uFFFDo"}, priv, strictOpts())
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := NewSuite().Verify(signed, pub); err != nil {
		t.Fatalf("Verify rejected the document it just signed: %v", err)
	}

	swapped := map[string]any{}
	for k, v := range signed {
		swapped[k] = v
	}
	swapped["name"] = string([]byte{0x66, 0xff, 0x6f})

	if err := NewSuite().Verify(swapped, pub); err == nil {
		t.Fatal("Verify accepted raw invalid UTF-8 under a signature made over U+FFFD")
	}
}

// encoding/json kept the last of a repeated member name, so a document that
// another parser reads as role=admin was signed and verified as role=reader.
func TestSignRefusesDuplicateMemberNames(t *testing.T) {
	_, priv := strictKeys(t)

	for name, raw := range map[string]string{
		"top level":           `{"role":"admin","role":"reader"}`,
		"nested":              `{"outer":{"role":"admin","role":"reader"}}`,
		"in an array element": `{"list":[{"role":"admin","role":"reader"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewSuite().Sign(encjson.RawMessage(raw), priv, strictOpts()); err == nil {
				t.Fatal("Sign accepted a document with a duplicate member name")
			}
		})
	}
}

// Raw JSON with no duplicates still has to sign and verify, so that the
// refusal is about duplicates and not about raw JSON input.
func TestRawJSONWithoutDuplicatesStillRoundTrips(t *testing.T) {
	pub, priv := strictKeys(t)
	signed, err := NewSuite().Sign(encjson.RawMessage(`{"role":"reader","n":3}`), priv, strictOpts())
	if err != nil {
		t.Fatalf("Sign refused raw JSON that holds no duplicates: %v", err)
	}
	if err := NewSuite().Verify(signed, pub); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got, ok := signed["role"].(string); !ok || got != "reader" {
		t.Fatalf("role is %v, want reader", signed["role"])
	}
}

// A nil slice or map must still encode as null. The experimental encoder
// writes them as [] and {} unless told otherwise, and that would change the
// bytes under every signature over such a document.
func TestANilSliceStillEncodesAsNull(t *testing.T) {
	for name, v := range map[string]any{
		"[]string(nil)":       []string(nil),
		"[]any(nil)":          []any(nil),
		"map[string]any(nil)": map[string]any(nil),
	} {
		t.Run(name, func(t *testing.T) {
			b, err := marshalStrict(v)
			if err != nil {
				t.Fatalf("marshalStrict: %v", err)
			}
			if string(b) != "null" {
				t.Fatalf("encoded as %s, want null", string(b))
			}
			if !isJSONNull(v) {
				t.Fatal("isJSONNull said a nil value is not null")
			}
		})
	}
}

// The attack the collapsing decoder allowed, with a real proof over it: a
// document is signed as role=reader, then the raw JSON is re-sent with an
// earlier role=admin member. encoding/json kept the last value, so the
// document still verified here while a parser that keeps the first read
// role=admin under the same signature.
func TestVerifyRefusesADuplicateMemberUnderAValidProof(t *testing.T) {
	pub, priv := strictKeys(t)

	signed, err := NewSuite().Sign(map[string]any{"role": "reader"}, priv, strictOpts())
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := NewSuite().Verify(signed, pub); err != nil {
		t.Fatalf("Verify rejected the document it just signed: %v", err)
	}

	body, err := encjson.Marshal(signed)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if !bytes.HasPrefix(body, []byte("{")) {
		t.Fatalf("signed document marshaled as %s", body)
	}
	// An earlier role=admin, so the last value is still the signed one.
	withDuplicate := append([]byte(`{"role":"admin",`), body[1:]...)

	if err := NewSuite().Verify(encjson.RawMessage(withDuplicate), pub); err == nil {
		t.Fatal("Verify accepted a duplicate member name under a signature made over the later value")
	}
}

// encoding/json and this encoder must agree byte for byte on everything but
// the two refusals, or a document signed before the change stops verifying.
//
// Since the bytes come from encoding/json itself, equality here is close to
// a tautology - which is the point. These cases exist so that a change which
// reintroduces a second encoder on the producing path fails loudly.
//
// json.Number earns its place among them: the experimental library encodes
// the standard library's type as a quoted string, so this case fails the
// moment the bytes stop coming from encoding/json.
// omitempty on a false or zero field, a [N]byte array and a nil slice are
// each a place where the experimental encoder's own defaults differ.
func TestStrictMarshalMatchesEncodingJSON(t *testing.T) {
	type doc struct {
		Name     string            `json:"name"`
		Portable bool              `json:"portable,omitempty"`
		Count    int               `json:"count,omitempty"`
		Tags     []string          `json:"tags,omitempty"`
		Digest   [4]byte           `json:"digest"`
		Raw      []byte            `json:"raw"`
		NilSlice []string          `json:"nilSlice"`
		NilMap   map[string]string `json:"nilMap"`
	}

	for name, v := range map[string]any{
		"struct":      doc{Name: "x", Digest: [4]byte{1, 2, 3, 4}, Raw: []byte{5, 6}},
		"map":         map[string]any{"html": "<a>&amp;</a>", "uni": "héllo ☃", "n": 1.5, "nil": nil},
		"nested":      map[string]any{"o": map[string]any{"b": []any{1, "two", nil}, "a": true}},
		"strings":     map[string]any{"esc": "line\nbreak\ttab\"quote\\"},
		"json.Number": map[string]any{"n": encjson.Number("3"), "f": encjson.Number("1.5")},
		"embed tag": struct {
			Name  string         `json:"name"`
			Extra map[string]any `json:",embed"` //nolint:staticcheck // SA5008: an unknown tag option is exactly what this case feeds in
		}{Name: "x", Extra: map[string]any{"k": "v"}},
	} {
		t.Run(name, func(t *testing.T) {
			// Outcome, not just output: where encoding/json refuses a value,
			// this encoder has to refuse it too, or it would sign something
			// the library it replaces would never have produced.
			want, wantErr := encjson.Marshal(v)
			got, gotErr := marshalStrict(v)

			if (wantErr == nil) != (gotErr == nil) {
				t.Fatalf("encoding/json err=%v but marshalStrict err=%v", wantErr, gotErr)
			}
			if string(got) != string(want) {
				t.Fatalf("marshalStrict wrote\n  %s\nencoding/json wrote\n  %s", got, want)
			}
		})
	}
}

// The one case where the validator is stricter than encoding/json, pinned so
// it stays a refusal and never becomes a quiet difference in bytes.
//
// A format: tag is understood by the validating encoder and ignored as an
// unknown option by Go 1.26's encoding/json, which would have encoded the
// field as base64. Rather than sign a value the validator objects to, this
// refuses it. That is fail-closed, and it costs nothing in practice: on the
// standard library the tag is dead text, and no document type in these repos
// carries one. A type that adopted it would have to stop before relying on a
// signature made either side of this change.
func TestStrictMarshalRefusesAFormatTagEncodingJSONWouldIgnore(t *testing.T) {
	v := struct {
		Data []byte `json:"data,format:array"`
	}{Data: []byte{1, 2}}

	if _, err := marshalStrict(v); err == nil {
		t.Fatal("marshalStrict encoded a struct carrying a format: tag")
	}
}

// A MarshalJSON method may answer differently each time it is called, and
// encoding/json passes whatever it returns through untouched. Validating a
// second serialization rather than the bytes being signed lets such a type
// hand duplicates to the signature and a clean object to the validator.
type statefulMarshaler struct{ calls *int }

func (s statefulMarshaler) MarshalJSON() ([]byte, error) {
	*s.calls++
	if *s.calls == 1 {
		return []byte(`{"role":"admin","role":"reader"}`), nil
	}
	return []byte(`{"role":"reader"}`), nil
}

func TestRefusesWhatAStatefulMarshalerHandsTheSignature(t *testing.T) {
	calls := 0
	if _, err := marshalStrict(statefulMarshaler{calls: &calls}); err == nil {
		t.Fatal("marshalStrict returned bytes holding a duplicate member name")
	}
	if calls == 0 {
		t.Fatal("MarshalJSON was never called, so this proves nothing")
	}
}

// encoding/json does not repair what a MarshalJSON method returns, so these
// reach the signed bytes directly and have to be caught in them.
type rawMarshaler struct{ body string }

func (r rawMarshaler) MarshalJSON() ([]byte, error) { return []byte(r.body), nil }

func TestRefusesRawMarshalerOutputThatJCSProhibits(t *testing.T) {
	for name, body := range map[string]string{
		"duplicate member": `{"role":"admin","role":"reader"}`,
		"nested duplicate": `{"o":{"x":1,"x":2}}`,
		"invalid UTF-8":    "{\"k\":\"a\xffb\"}",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := marshalStrict(rawMarshaler{body: body}); err == nil {
				t.Fatalf("marshalStrict accepted %s from a MarshalJSON method", name)
			}
		})
	}
}

// encoding/json repairs invalid UTF-8 returned by a MarshalText method and
// in a typed string used as a map key, so neither survives into the bytes.
// Both are caught on the value instead, and are pinned here because the
// bytes-level check cannot see them.
type badText struct{}

func (badText) MarshalText() ([]byte, error) { return []byte("a\xffb"), nil }

type textKey string

func TestRefusesInvalidUTF8TheBytesCannotShow(t *testing.T) {
	t.Run("MarshalText output", func(t *testing.T) {
		if _, err := marshalStrict(map[string]any{"v": badText{}}); err == nil {
			t.Fatal("marshalStrict accepted invalid UTF-8 from a MarshalText method")
		}
	})
	t.Run("typed string map key", func(t *testing.T) {
		if _, err := marshalStrict(map[textKey]any{textKey("a\xffb"): 1}); err == nil {
			t.Fatal("marshalStrict accepted invalid UTF-8 in a typed map key")
		}
	})
}

// librariesSplitOn reports whether encoding/json and the validating library
// read a value differently. They do on a standard library that predates the
// v2 implementation, which prefers MarshalText where the validator prefers
// MarshalJSONTo; from Go 1.27 the standard library IS that implementation,
// the two agree, and the limitation below does not arise.
func librariesSplitOn(t *testing.T, v any) bool {
	t.Helper()
	a, errA := encjson.Marshal(v)
	b, errB := jsonv2.Marshal(v, strictMarshalOptions)
	return (errA == nil) != (errB == nil) || string(a) != string(b)
}

// encoding/json prefers MarshalText here; this package's validator prefers
// MarshalJSONTo. A type implementing both is therefore read differently by
// each, with no non-determinism involved, and the repaired UTF-8 is not
// refused. What must still hold is the guarantee the bytes check gives:
// whatever is signed is well formed.
type splitBrainMarshaler struct{}

func (splitBrainMarshaler) MarshalText() ([]byte, error) { return []byte("a\xffb"), nil }

func (splitBrainMarshaler) MarshalJSONTo(enc *jsontext.Encoder) error {
	return enc.WriteToken(jsontext.String("clean"))
}

func TestSignedBytesStayWellFormedWhenTheLibrariesDisagree(t *testing.T) {
	pub, priv := strictKeys(t)
	doc := map[string]any{"k": splitBrainMarshaler{}}

	if !librariesSplitOn(t, splitBrainMarshaler{}) {
		t.Skip("this toolchain's encoding/json agrees with the validator; nothing to pin")
	}
	encoded, err := marshalStrict(doc)
	if err != nil {
		t.Fatalf("marshalStrict: %v", err)
	}
	if err := validateStrictBytes(encoded); err != nil {
		t.Fatalf("signed bytes are not well formed: %v", err)
	}

	signed, err := NewSuite().Sign(doc, priv, strictOpts())
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := NewSuite().Verify(signed, pub); err != nil {
		t.Fatalf("Verify rejected the document it just signed: %v", err)
	}
}

// Verification inherits the same residue when the caller builds the
// document from Go values rather than parsing it: a value the two libraries
// read differently can stand in for the U+FFFD the signature covered,
// because the substituted document really does canonicalize to the signed
// bytes. Pinned so the claim in the package doc stays true - if this ever
// starts failing, the limitation has been closed and the doc needs updating.
func TestVerifyInheritsTheResidueForCallerBuiltValues(t *testing.T) {
	if !librariesSplitOn(t, splitBrainMarshaler{}) {
		t.Skip("this toolchain's encoding/json agrees with the validator; the residue does not arise")
	}
	pub, priv := strictKeys(t)

	signed, err := NewSuite().Sign(map[string]any{"k": "a�b"}, priv, strictOpts())
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	swapped := map[string]any{}
	for k, v := range signed {
		swapped[k] = v
	}
	swapped["k"] = splitBrainMarshaler{}

	if err := NewSuite().Verify(swapped, pub); err != nil {
		t.Fatalf("Verify refused the substitution, so the documented limitation no longer holds: %v", err)
	}
}

// W3C vc-di-eddsa 3.3.2 Verify Proof, steps 4.1 and 4.2: the document's
// @context must start with all of the proof's values in the same order, and
// is then set equal to the proof's before hashing. Entries appended after
// the proof's therefore verify and are dropped; a changed prefix does not.
//
// Pinned because the first half reads like a signature bypass and will be
// reported as one. It is the specified algorithm, and "fixing" it would make
// this suite non-conformant and break the W3C vectors.
func TestContextHandlingFollowsTheSpecifiedVerifySteps(t *testing.T) {
	pub, priv := strictKeys(t)
	signedContext := []any{"https://www.w3.org/ns/credentials/v2"}

	signed, err := NewSuite().Sign(
		map[string]any{keyContext: signedContext, "hello": "world"}, priv, strictOpts())
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	withSuffix := map[string]any{}
	for k, v := range signed {
		withSuffix[k] = v
	}
	withSuffix[keyContext] = []any{"https://www.w3.org/ns/credentials/v2", "https://example.com/extra/v1"}

	if err := NewSuite().Verify(withSuffix, pub); err != nil {
		t.Fatalf("step 4.1 permits a longer @context with the same prefix, but Verify refused: %v", err)
	}

	changedPrefix := map[string]any{}
	for k, v := range signed {
		changedPrefix[k] = v
	}
	changedPrefix[keyContext] = []any{"https://attacker.example/evil/v1"}

	if err := NewSuite().Verify(changedPrefix, pub); err == nil {
		t.Fatal("step 4.1 requires the proof's values first, but Verify accepted a replaced @context")
	}
}

// Where the strictness applies, and where it does not. A document handed in
// as a map is not re-encoded on the way in, and step 4.2 drops any @context
// beyond the proof's before the document is hashed, so malformed content in
// that discarded suffix is never inspected. Content in the signed region is,
// and the caller's own map is left alone either way.
func TestStrictnessAppliesToTheSignedRegion(t *testing.T) {
	pub, priv := strictKeys(t)
	signed, err := NewSuite().Sign(
		map[string]any{keyContext: []any{"https://www.w3.org/ns/credentials/v2"}, "hello": "world"},
		priv, strictOpts())
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	copyOf := func(m map[string]any) map[string]any {
		out := map[string]any{}
		for k, v := range m {
			out[k] = v
		}
		return out
	}
	malformed := string([]byte{0x66, 0xff, 0x6f})

	t.Run("discarded @context suffix is not inspected", func(t *testing.T) {
		doc := copyOf(signed)
		suffix := []any{"https://www.w3.org/ns/credentials/v2", malformed}
		doc[keyContext] = suffix

		if err := NewSuite().Verify(doc, pub); err != nil {
			t.Fatalf("Verify refused over a suffix the specification discards: %v", err)
		}
		if got := doc[keyContext]; !reflect.DeepEqual(got, suffix) {
			t.Fatalf("Verify altered the caller's document: @context is now %v", got)
		}
	})

	t.Run("the signed region is inspected", func(t *testing.T) {
		doc := copyOf(signed)
		doc["hello"] = malformed

		if err := NewSuite().Verify(doc, pub); err == nil {
			t.Fatal("Verify accepted malformed UTF-8 in the signed region")
		}
	})
}
