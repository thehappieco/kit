package platform

import "errors"

// The sentinel errors. Each one is an error name of the protocol (SPEC
// section 11.10), which ErrorCode returns, the vectors record and the
// TypeScript side throws as PlatformError. Messages never carry the input
// that was refused. Errors from the kit's other packages never escape this
// one: they are reported as one of these.
var (
	// ErrPasswordInvalid means the password is not well-formed Unicode,
	// holds a run of more than 30 marks or Hangul vowel and final jamo in
	// its compatibility decomposition (section 11.2), or holds a control
	// character.
	ErrPasswordInvalid = errors.New("platform: password is not well-formed or holds a control character")
	// ErrPasswordTooShort means a new password has fewer than 12 code points.
	ErrPasswordTooShort = errors.New("platform: password is shorter than 12 code points")
	// ErrPasswordTooLong means a password has more than 256 code points.
	ErrPasswordTooLong = errors.New("platform: password is longer than 256 code points")
	// ErrKDFPolicy means KDF parameters or a salt outside the bounds of
	// section 11.3. It is returned before anything is derived.
	ErrKDFPolicy = errors.New("platform: kdf parameters outside the protocol bounds")
	// ErrWrap means a root wrap is malformed or did not open: wrong key,
	// another account, epoch or kind, or altered bytes; or that a passkey
	// wrap key cannot be made (section 11.16): a relying party id outside
	// its one spelling, or a PRF output that is not 32 bytes. Which one is
	// deliberately not reported.
	ErrWrap = errors.New("platform: root wrap did not open")
	// ErrRecoveryCode means the text is not a recovery code.
	ErrRecoveryCode = errors.New("platform: not a recovery code")
	// ErrEmailInvalid means the address is not accepted by section 11.8.
	ErrEmailInvalid = errors.New("platform: email address not accepted")
	// ErrProductKey means a product id, epoch or product public key is not
	// acceptable, a listed public key does not match the root, or a
	// delivered key's public half is not the binding's (section 11.12).
	ErrProductKey = errors.New("platform: product key not acceptable")
	// ErrBundle means the bytes are not a key bundle this version reads.
	ErrBundle = errors.New("platform: not a key bundle")
	// ErrKeyDelivery means a key delivery cannot be sealed or did not open
	// (section 11.12): an akd_pub that fails the check of section 11.4, a
	// binding the AAD cannot carry, a sealed key that is not 80 bytes, an
	// encapsulated key that is not the canonical encoding of an X25519
	// point, another recipient, another flow, or altered bytes. Which one is
	// deliberately not reported.
	ErrKeyDelivery = errors.New("platform: key delivery refused")
	// ErrPKCE means a PKCE code verifier is outside RFC 7636: not 43 to 128
	// characters from [A-Za-z0-9._~-] (section 11.13).
	ErrPKCE = errors.New("platform: not a PKCE code verifier")
	// ErrClientExtensions means a WebAuthn credential's
	// clientExtensionResults hold something outside the allowlist of section
	// 11.16: anything but credProps {rk: boolean} and prf {enabled: boolean},
	// above all a PRF output. What was there is deliberately not reported.
	ErrClientExtensions = errors.New("platform: client extension results outside the allowlist")
	// ErrAddressBook means a key, grant, feeder's answer, snapshot, record or
	// ref of the address book (section 11.21) cannot be made, did not open or
	// did not verify: an id, key, seq, version or place outside its spelling
	// or range, another account, book, product key, grant, source or record,
	// a tag, count or hash that does not hold, or altered bytes. Which one is
	// deliberately not reported.
	ErrAddressBook = errors.New("platform: address book refused")
	// ErrBookPlaintext means the text of a snapshot chunk or a record is
	// outside section 11.21: its padding, its JSON, a member unknown, missing
	// or repeated, or a value out of its bounds. What was there is
	// deliberately not reported.
	ErrBookPlaintext = errors.New("platform: not an address book text")
	// ErrEncoding means a value is not in its one accepted spelling: strict
	// base64url of the right length, a lowercase UUID, or a restricted JSON
	// array element.
	ErrEncoding = errors.New("platform: value not in its canonical encoding")
)

var errorCodes = []struct {
	err  error
	code string
}{
	{ErrPasswordInvalid, "password_invalid"},
	{ErrPasswordTooShort, "password_too_short"},
	{ErrPasswordTooLong, "password_too_long"},
	{ErrKDFPolicy, "kdf_policy"},
	{ErrWrap, "wrap"},
	{ErrRecoveryCode, "recovery_code"},
	{ErrEmailInvalid, "email"},
	{ErrProductKey, "product_key"},
	{ErrBundle, "bundle"},
	{ErrKeyDelivery, "key_delivery"},
	{ErrPKCE, "pkce"},
	{ErrClientExtensions, "client_extensions"},
	{ErrAddressBook, "address_book"},
	{ErrBookPlaintext, "book_plaintext"},
	// Last, because it is the generic one: a specific error that also wraps
	// it keeps its own name.
	{ErrEncoding, "encoding"},
}

// ErrorCode returns the protocol error name of err ("kdf_policy", "wrap", ...)
// or "" when err is nil or not one of this package's errors. When an error
// wraps more than one sentinel, the first in the order above wins.
func ErrorCode(err error) string {
	if err == nil {
		return ""
	}
	for _, e := range errorCodes {
		if errors.Is(err, e.err) {
			return e.code
		}
	}
	return ""
}
