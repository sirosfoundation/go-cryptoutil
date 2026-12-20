// Package jcs implements the EdDSA Cryptosuite using JSON Canonicalization Scheme (JCS)
// as defined in the W3C Data Integrity EdDSA Cryptosuites v1.0 specification.
//
// This implements the eddsa-jcs-2022 cryptosuite which uses:
// - JSON Canonicalization Scheme (RFC 8785) for document canonicalization
// - SHA-256 for hashing
// - Ed25519 for signatures
//
// Reference: https://www.w3.org/TR/vc-di-eddsa/#eddsa-jcs-2022
//
// This package was moved here from github.com/SUNET/vc
// (pkg/vc20/crypto/jcs), which had no in-repo consumer of its own. It
// lives in go-cryptoutil so that callers such as go-trust can reach it
// without taking a module dependency on vc.
package jcs

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"time"

	jsonv2 "github.com/go-json-experiment/json"
	"github.com/go-json-experiment/json/jsontext"
	jsonv1 "github.com/go-json-experiment/json/v1"
	"github.com/multiformats/go-multibase"
)

const (
	// CryptosuiteEdDSAJCS2022 is the identifier for the eddsa-jcs-2022 cryptosuite
	CryptosuiteEdDSAJCS2022 = "eddsa-jcs-2022"

	// ProofTypeDataIntegrity is the W3C Data Integrity proof type
	ProofTypeDataIntegrity = "DataIntegrityProof"

	// JSON-LD keys
	keyContext    = "@context"
	keyProof      = "proof"
	keyProofValue = "proofValue"
)

// Suite implements the eddsa-jcs-2022 cryptosuite for W3C Data Integrity proofs.
type Suite struct{}

// NewSuite creates a new eddsa-jcs-2022 cryptosuite instance.
func NewSuite() *Suite {
	return &Suite{}
}

// SignOptions contains options for creating a Data Integrity proof.
type SignOptions struct {
	VerificationMethod string
	ProofPurpose       string
	Created            time.Time
	Domain             string
	Challenge          string
}

// DataIntegrityProof represents a W3C Data Integrity proof.
//
// Context carries the proof's own "@context". The signature covers it:
// eddsa-jcs-2022 section 3.3.1 step 2 copies the document's "@context" into
// the proof configuration before canonicalization, and verification refuses a
// proof whose context does not match the document's. A proof read into this
// struct and written back out without it is therefore unverifiable, which is
// what this field exists to prevent. See issue #50.
//
// It is raw JSON rather than a Go type because "@context" is a string, an
// array or an object depending on the document, and because an explicit null
// has to survive the trip distinctly from an absent key - a proof that said
// null must not come back saying nothing. Raw bytes give exactly that: an
// absent key leaves the field nil and is written back absent, while a null
// leaves the four bytes "null" and is written back as null.
//
// omitempty, not omitzero: both keep "null", since those four bytes are
// neither empty nor zero, but a caller that clears the field to an empty,
// non-nil value is a document under omitempty and a marshalling error under
// omitzero - a slice is zero only when it is nil.
type DataIntegrityProof struct {
	Context            jsontext.Value `json:"@context,omitempty"`
	Type               string         `json:"type"`
	Cryptosuite        string         `json:"cryptosuite"`
	VerificationMethod string         `json:"verificationMethod"`
	ProofPurpose       string         `json:"proofPurpose"`
	Created            string         `json:"created"`
	ProofValue         string         `json:"proofValue"`
	Domain             string         `json:"domain,omitempty"`
	Challenge          string         `json:"challenge,omitempty"`
}

// Sign creates a Data Integrity proof for a JSON document using eddsa-jcs-2022.
func (s *Suite) Sign(document any, key ed25519.PrivateKey, opts *SignOptions) (map[string]any, error) {
	if err := validateSignInputs(document, key, opts); err != nil {
		return nil, err
	}

	docMap, err := toMap(document)
	if err != nil {
		return nil, fmt.Errorf("failed to convert document to map: %w", err)
	}

	docWithoutProof := copyMapWithoutKey(docMap, keyProof)
	proofConfig := buildProofConfig(opts, docWithoutProof)

	proofValue, err := createSignature(docWithoutProof, proofConfig, key)
	if err != nil {
		return nil, err
	}
	proofConfig[keyProofValue] = proofValue

	return buildSignedDocument(docMap, proofConfig), nil
}

// validateSignInputs validates the inputs for the Sign method.
func validateSignInputs(document any, key ed25519.PrivateKey, opts *SignOptions) error {
	if document == nil {
		return fmt.Errorf("document is nil")
	}
	if key == nil {
		return fmt.Errorf("private key is nil")
	}
	if len(key) != ed25519.PrivateKeySize {
		return fmt.Errorf("private key is %d bytes, want %d", len(key), ed25519.PrivateKeySize)
	}
	if opts == nil {
		return fmt.Errorf("sign options are nil")
	}
	if opts.VerificationMethod == "" {
		return fmt.Errorf("verificationMethod is required")
	}
	if opts.ProofPurpose == "" {
		return fmt.Errorf("proofPurpose is required")
	}
	return nil
}

// buildProofConfig creates the proof configuration object.
func buildProofConfig(opts *SignOptions, docWithoutProof map[string]any) map[string]any {
	created := opts.Created
	if created.IsZero() {
		created = time.Now().UTC()
	}

	proofConfig := map[string]any{
		"type":               ProofTypeDataIntegrity,
		"cryptosuite":        CryptosuiteEdDSAJCS2022,
		"verificationMethod": opts.VerificationMethod,
		"proofPurpose":       opts.ProofPurpose,
		"created":            created.Format(time.RFC3339),
	}

	if opts.Domain != "" {
		proofConfig["domain"] = opts.Domain
	}
	if opts.Challenge != "" {
		proofConfig["challenge"] = opts.Challenge
	}

	// Per W3C eddsa-jcs-2022 spec Section 3.3.1 step 2:
	// If unsecuredDocument.@context is present, set proof.@context to unsecuredDocument.@context
	if ctx, ok := docWithoutProof[keyContext]; ok {
		proofConfig[keyContext] = ctx
	}

	return proofConfig
}

// createSignature generates the signature for the document and proof config.
func createSignature(docWithoutProof, proofConfig map[string]any, key ed25519.PrivateKey) (string, error) {
	docCanonical, err := Canonicalize(docWithoutProof)
	if err != nil {
		return "", fmt.Errorf("failed to canonicalize document: %w", err)
	}

	proofCanonical, err := Canonicalize(proofConfig)
	if err != nil {
		return "", fmt.Errorf("failed to canonicalize proof config: %w", err)
	}

	docHash := sha256.Sum256(docCanonical)
	proofHash := sha256.Sum256(proofCanonical)
	combined := append(proofHash[:], docHash[:]...)

	signature := ed25519.Sign(key, combined)

	proofValue, err := multibase.Encode(multibase.Base58BTC, signature)
	if err != nil {
		return "", fmt.Errorf("failed to encode signature: %w", err)
	}

	return proofValue, nil
}

// buildSignedDocument creates the result document with the proof attached.
func buildSignedDocument(docMap, proofConfig map[string]any) map[string]any {
	result := copyMapWithoutKey(docMap, keyProof)

	existingProof, ok := docMap[keyProof]
	if !ok {
		result[keyProof] = proofConfig
		return result
	}

	switch p := existingProof.(type) {
	case []any:
		// Copy the slice to avoid mutating the original document
		newProofs := make([]any, len(p)+1)
		copy(newProofs, p)
		newProofs[len(p)] = proofConfig
		result[keyProof] = newProofs
	case map[string]any:
		result[keyProof] = []any{p, proofConfig}
	default:
		// Preserve existing proof of unexpected type by wrapping it with the new proof
		result[keyProof] = []any{existingProof, proofConfig}
	}

	return result
}

// copyMapWithoutKey creates a shallow copy of a map excluding a specific key.
func copyMapWithoutKey(src map[string]any, excludeKey string) map[string]any {
	result := make(map[string]any)
	for k, v := range src {
		if k != excludeKey {
			result[k] = v
		}
	}
	return result
}

// Verify verifies an eddsa-jcs-2022 Data Integrity proof on a document.
func (s *Suite) Verify(document any, publicKey ed25519.PublicKey) error {
	docMap, err := toMap(document)
	if err != nil {
		return fmt.Errorf("failed to convert document to map: %w", err)
	}

	proof, err := findJCSProof(docMap)
	if err != nil {
		return err
	}

	return s.VerifyWithProof(docMap, proof, publicKey)
}

// VerifyWithProof verifies a document with a specific proof object.
func (s *Suite) VerifyWithProof(document map[string]any, proof map[string]any, publicKey ed25519.PublicKey) error {
	if publicKey == nil {
		return fmt.Errorf("public key is nil")
	}
	if len(publicKey) != ed25519.PublicKeySize {
		return fmt.Errorf("public key is %d bytes, want %d", len(publicKey), ed25519.PublicKeySize)
	}

	signatureBytes, err := validateAndDecodeProof(proof)
	if err != nil {
		return err
	}

	docWithoutProof := copyMapWithoutKey(document, keyProof)
	proofConfig := copyMapWithoutKey(proof, keyProofValue)

	if err := validateContext(docWithoutProof, proofConfig); err != nil {
		return err
	}

	return verifySignature(docWithoutProof, proofConfig, signatureBytes, publicKey)
}

// validateAndDecodeProof validates the proof structure and decodes the signature.
func validateAndDecodeProof(proof map[string]any) ([]byte, error) {
	proofType, _ := getString(proof, "type")
	if proofType != ProofTypeDataIntegrity {
		return nil, fmt.Errorf("invalid proof type: expected %s, got %s", ProofTypeDataIntegrity, proofType)
	}

	cryptosuite, _ := getString(proof, "cryptosuite")
	if cryptosuite != CryptosuiteEdDSAJCS2022 {
		return nil, fmt.Errorf("invalid cryptosuite: expected %s, got %s", CryptosuiteEdDSAJCS2022, cryptosuite)
	}

	proofValue, ok := getString(proof, keyProofValue)
	if !ok || proofValue == "" {
		return nil, fmt.Errorf("proof is missing proofValue")
	}

	encoding, signatureBytes, err := multibase.Decode(proofValue)
	if err != nil {
		return nil, fmt.Errorf("failed to decode proofValue: %w", err)
	}

	// eddsa-jcs-2022 fixes the proofValue encoding at base58-btc, which is
	// what Sign emits and what the specification's own vectors carry.
	// multibase.Decode accepts every encoding it knows, so without this a
	// signature re-encoded as base64 or base16 verifies here and is refused
	// by a conforming verifier, and one signature gains many spellings.
	if encoding != multibase.Base58BTC {
		return nil, fmt.Errorf("proofValue is multibase %q, but %s requires base58-btc", string(rune(encoding)), CryptosuiteEdDSAJCS2022)
	}

	if len(signatureBytes) != ed25519.SignatureSize {
		return nil, fmt.Errorf("invalid signature length: expected %d, got %d", ed25519.SignatureSize, len(signatureBytes))
	}

	return signatureBytes, nil
}

// validateContext validates @context per W3C eddsa-jcs-2022 spec Section 3.3.2 steps 4.1-4.2.
func validateContext(docWithoutProof, proofConfig map[string]any) error {
	proofCtx, ok := proofConfig[keyContext]
	if !ok {
		return nil
	}

	docCtx, hasDocCtx := docWithoutProof[keyContext]
	if !hasDocCtx {
		return fmt.Errorf("proof has @context but document does not")
	}
	if !contextStartsWith(docCtx, proofCtx) {
		return fmt.Errorf("document @context does not start with proof @context values")
	}
	// W3C vc-di-eddsa 3.3.2 Verify Proof, step 4.2: set unsecuredDocument's
	// @context equal to the proof options' @context, after step 4.1 has
	// checked that the document's starts with all of the proof's values in
	// the same order.
	//
	// A consequence that reads like a defect and is not: entries appended
	// after the proof's own pass the prefix check and are then dropped here,
	// before the document is hashed, so a document whose @context has grown
	// since signing still verifies and the returned document carries the
	// proof's @context rather than the grown one. That is the algorithm as
	// specified, and the W3C vectors depend on it. It applies only when the
	// proof carries an @context at all; without one this step is skipped and
	// an appended entry breaks verification, as it is then part of the hash.
	docWithoutProof[keyContext] = proofCtx
	return nil
}

// verifySignature verifies the Ed25519 signature.
func verifySignature(docWithoutProof, proofConfig map[string]any, signatureBytes []byte, publicKey ed25519.PublicKey) error {
	docCanonical, err := Canonicalize(docWithoutProof)
	if err != nil {
		return fmt.Errorf("failed to canonicalize document: %w", err)
	}

	proofCanonical, err := Canonicalize(proofConfig)
	if err != nil {
		return fmt.Errorf("failed to canonicalize proof config: %w", err)
	}

	docHash := sha256.Sum256(docCanonical)
	proofHash := sha256.Sum256(proofCanonical)
	combined := append(proofHash[:], docHash[:]...)

	if !ed25519.Verify(publicKey, combined, signatureBytes) {
		return fmt.Errorf("signature verification failed")
	}

	return nil
}

// strictMarshalOptions is encoding/json's own behavior, minus exactly the
// two repairs RFC 8785 prohibits.
//
// One difference remains and cannot be configured away: struct tags that
// only the experimental library defines, format: and embed. Go 1.26's
// encoding/json ignores them as unknown options, while this encoder acts on
// them, so a struct carrying one encodes differently or is refused. On the
// standard library those tags are dead text, so nothing that was signed
// through this package can have depended on them, but a document type that
// adopts one would not round-trip a signature made before this change.
//
// Taking the v1 options wholesale rather than naming individual differences
// is deliberate. The encoders disagree in more places than are easy to
// enumerate - omitempty keeps a false or zero field, a [N]byte array
// encodes as base64 rather than a list of numbers, a nil slice encodes as
// [] - and every one of those changes the bytes a signature covers, so a
// document signed before the change would stop verifying. Starting from v1
// means a difference nobody thought of cannot alter an existing signature.
var strictMarshalOptions = jsonv2.JoinOptions(
	jsonv1.DefaultOptionsV1(),
	jsontext.AllowInvalidUTF8(false),
	jsontext.AllowDuplicateNames(false),
)

// marshalStrict encodes a value the way a signature over it requires:
// refusing what JCS cannot represent faithfully, rather than altering it.
//
// The bytes always come from encoding/json, the library that produced every
// signature this package has ever made, so no document's canonical form can
// move. The strict encoder runs beside it purely as a validator, and its
// output is discarded. It can therefore only cause a refusal; it can never
// produce a different signature.
//
// That division matters more than it looks. The experimental library's v1
// options reproduce its OWN v1 API, not the standard library's types: on a
// build without the jsonv2 experiment it encodes an encoding/json.Number as
// a quoted string, so a caller using Decoder.UseNumber would have signed
// {"n":"3"} where every earlier signature covered {"n":3}. Taking the bytes
// from encoding/json makes that class of difference unreachable instead of
// leaving it to be enumerated.
//
// What the validator catches is what RFC 8785 prohibits and encoding/json
// silently repairs: invalid UTF-8, which it replaces with U+FFFD, and a
// repeated member name, of which it keeps the last. Either means the signed
// bytes no longer determine the document that was signed.
func marshalStrict(data any) ([]byte, error) {
	encoded, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	// Validate the bytes being returned, not another serialization of the
	// value. A MarshalJSON method is free to answer differently each time it
	// is called, and encoding/json passes its output through untouched, so a
	// stateful one can hand duplicates or invalid UTF-8 to the signature and
	// a clean object to anything that marshals a second time.
	if err := validateStrictBytes(encoded); err != nil {
		return nil, err
	}
	// The value as well, because the bytes cannot show invalid UTF-8 that
	// encoding/json had already replaced with U+FFFD before they existed:
	// in a plain Go string, in a typed string used as a map key, or in what
	// a MarshalText method returned.
	//
	// These two checks are not of equal strength, and the difference is
	// worth stating rather than discovering.
	//
	// The bytes check is a guarantee: what it inspects is exactly what gets
	// signed, so no signature this package makes can cover a duplicate
	// member name or invalid UTF-8.
	//
	// The value check is best effort. It asks a second library what the
	// value means, and the two do not always agree: encoding/json prefers
	// MarshalJSON then MarshalText, while this one prefers MarshalJSONTo, so
	// a type implementing MarshalText and MarshalJSONTo is read differently
	// by each. A marshaler that answers differently on each call splits them
	// too. Both are specific to a standard library that predates the v2
	// implementation: from Go 1.27 encoding/json IS that implementation,
	// the two agree on which method to call, and the split does not arise.
	// In those cases input that encoding/json repaired on the way into
	// the bytes - invalid UTF-8 becoming U+FFFD - is not refused.
	//
	// What it costs is bounded by what the caller hands in, on both sides.
	// A document parsed from JSON holds no marshalers, so nothing in it can
	// split the two libraries: for bytes off the wire, which is how a
	// verifier normally receives one, the guarantee above is the whole
	// story. A document built from Go values is a different matter, and
	// verification is not exempt. Sign {"k":"a\uFFFDb"}, then hand Verify
	// the same document with that value replaced by a type the libraries
	// read differently, and the signature still checks out, because the
	// document really does canonicalize to the signed bytes. An application
	// that verifies such a value and then re-serializes it with the other
	// library acts on content it did not verify.
	//
	// Closing that means taking parsed JSON rather than any, so no
	// caller-supplied marshaler is in the loop. It is an interface change,
	// not a validation one.
	if _, err := jsonv2.Marshal(data, strictMarshalOptions); err != nil {
		return nil, err
	}
	return encoded, nil
}

// validateStrictBytes refuses JSON that RFC 8785 prohibits: a repeated
// member name at any depth, or invalid UTF-8. It works on a copy, since
// canonicalizing rewrites the value in place and the caller keeps the
// original bytes.
func validateStrictBytes(encoded []byte) error {
	value := jsontext.Value(bytes.Clone(encoded))
	return value.Canonicalize()
}

// Canonicalize applies JSON Canonicalization Scheme (RFC 8785) to the input.
func Canonicalize(data any) ([]byte, error) {
	jsonBytes, err := marshalStrict(data)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal to JSON: %w", err)
	}

	val := jsontext.Value(jsonBytes)
	if err := val.Canonicalize(); err != nil {
		return nil, fmt.Errorf("failed to canonicalize JSON: %w", err)
	}

	return []byte(val), nil
}

// toMap converts any type to map[string]any via JSON marshaling/unmarshaling.
func toMap(data any) (map[string]any, error) {
	if m, ok := data.(map[string]any); ok {
		return m, nil
	}

	jsonBytes, err := marshalStrict(data)
	if err != nil {
		return nil, err
	}

	var result map[string]any
	if err := json.Unmarshal(jsonBytes, &result); err != nil {
		return nil, err
	}

	return result, nil
}

// findJCSProof finds the first eddsa-jcs-2022 proof in a document.
func findJCSProof(doc map[string]any) (map[string]any, error) {
	proofVal, ok := doc[keyProof]
	if !ok {
		return nil, fmt.Errorf("document has no proof")
	}

	switch p := proofVal.(type) {
	case map[string]any:
		if isJCSProof(p) {
			return p, nil
		}
		return nil, fmt.Errorf("proof is not an eddsa-jcs-2022 proof")
	case []any:
		for _, item := range p {
			if proofMap, ok := item.(map[string]any); ok && isJCSProof(proofMap) {
				return proofMap, nil
			}
		}
		return nil, fmt.Errorf("no eddsa-jcs-2022 proof found in proof array")
	default:
		return nil, fmt.Errorf("invalid proof format")
	}
}

// isJCSProof checks if a proof object is an eddsa-jcs-2022 proof.
func isJCSProof(proof map[string]any) bool {
	proofType, _ := getString(proof, "type")
	cryptosuite, _ := getString(proof, "cryptosuite")
	return proofType == ProofTypeDataIntegrity && cryptosuite == CryptosuiteEdDSAJCS2022
}

// getString safely gets a string value from a map.
func getString(m map[string]any, key string) (string, bool) {
	if v, ok := m[key]; ok {
		if s, ok := v.(string); ok {
			return s, true
		}
	}
	return "", false
}

// contextStartsWith checks if docCtx starts with proofCtx values in the same order.
// This implements the W3C eddsa-jcs-2022 spec Section 3.3.2 step 4.1.
func contextStartsWith(docCtx, proofCtx any) bool {
	// An explicit JSON null is a context value in its own right, not an empty
	// prefix. Without this, a proof over "@context": null normalizes to a
	// zero-length prefix that every document context starts with, and
	// validateContext then overwrites the document's context with null before
	// hashing - so a document whose context was replaced still verifies.
	if isJSONNull(docCtx) || isJSONNull(proofCtx) {
		return isJSONNull(docCtx) && isJSONNull(proofCtx)
	}
	// Normalize both to slices for comparison
	docSlice := normalizeContext(docCtx)
	proofSlice := normalizeContext(proofCtx)

	if len(proofSlice) > len(docSlice) {
		return false
	}

	for i, proofVal := range proofSlice {
		if !contextValuesEqual(docSlice[i], proofVal) {
			return false
		}
	}

	return true
}

// isJSONNull reports whether a value serializes to JSON null. A Go nil in an
// any is only one way to hold a null: []string(nil) and []any(nil) carry a
// type, so they are not == nil, yet they marshal to null and hash as null.
// Comparing @context by Go nilness alone let those straight past the guard.
func isJSONNull(v any) bool {
	if v == nil {
		return true
	}
	b, err := marshalStrict(v)
	return err == nil && string(b) == "null"
}

// normalizeContext converts a @context value to a slice of values.
func normalizeContext(ctx any) []any {
	if ctx == nil {
		return nil
	}
	if slice, ok := ctx.([]any); ok {
		return slice
	}
	// Handle []string (common in Go code)
	if strSlice, ok := ctx.([]string); ok {
		result := make([]any, len(strSlice))
		for i, s := range strSlice {
			result[i] = s
		}
		return result
	}
	// Single value context
	return []any{ctx}
}

// contextValuesEqual compares two @context values for equality.
func contextValuesEqual(a, b any) bool {
	// A JSON null on both sides is the same value. Without this, a document
	// whose @context holds a null signs but then fails its own verification.
	if isJSONNull(a) || isJSONNull(b) {
		return isJSONNull(a) && isJSONNull(b)
	}
	// Compare each value's canonical JSON, so two contexts that serialize
	// identically are equal whatever their concrete Go types. A document the
	// caller built by hand can carry an inline context as map[string]string
	// inside a map[string]any, which toMap preserves and Sign accepts; a
	// comparison that asserted map[string]any rejected it on verification.
	aJSON, errA := Canonicalize(a)
	bJSON, errB := Canonicalize(b)
	if errA != nil || errB != nil {
		return false
	}
	return string(aJSON) == string(bJSON)
}
