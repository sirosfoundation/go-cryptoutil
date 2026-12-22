//go:build windows

package pkcs11pool

import "fmt"

// On Windows the PKCS#11 headers pack their structures to a byte boundary
// and CK_ULONG is 32 bits while a pointer is 64, so CK_EDDSA_PARAMS is
// neither the size nor the shape the other file computes. No token has
// checked that layout here, and shipping a guessed one is exactly what
// issue #73 refused: on a token that ignores the parameter it looks right,
// and on a token that reads it the signature is over something other than
// what the caller asked for.
//
// So Ed448 is refused on Windows, before a session is taken, until a token
// on that platform proves the layout.
func pureEdDSAParams() ([]byte, error) {
	return nil, fmt.Errorf("pkcs11pool: the CK_EDDSA_PARAMS layout on Windows has not been checked against a token, so Ed448 is refused here rather than signed under a guessed layout")
}
