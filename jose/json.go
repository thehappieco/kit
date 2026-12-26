package jose

import (
	"encoding/json"
	"errors"
	"io"
	"slices"
)

// encoding/json is too forgiving for headers and keys: it matches member
// names case-insensitively ("ALG" fills Alg), lets a repeated name silently
// overwrite the first, and ignores members it does not know. The readers here
// walk the token stream instead, so every member is seen exactly as written.

var (
	errNotObject    = errors.New("not a JSON object")
	errNotString    = errors.New("member value is not a string")
	errNotAllowed   = errors.New("member not allowed")
	errPrivate      = errors.New("private key member present")
	errDuplicate    = errors.New("duplicate member")
	errTrailing     = errors.New("data after the JSON value")
	errNotArray     = errors.New("not a JSON array")
	errUnterminated = errors.New("unterminated JSON value")
)

// readStrings reads one JSON object from dec whose members are all strings
// named in allowed, each at most once. A nested value is refused as soon as
// its opening delimiter is seen, so depth costs nothing.
func readStrings(dec *json.Decoder, allowed []string) (map[string]string, error) {
	if err := expectDelim(dec, '{', errNotObject); err != nil {
		return nil, err
	}
	out := make(map[string]string, len(allowed))
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		name, _ := tok.(string) // object names are always strings
		if !slices.Contains(allowed, name) {
			if name == "d" {
				return nil, errPrivate
			}
			return nil, errNotAllowed
		}
		if _, seen := out[name]; seen {
			return nil, errDuplicate
		}
		tok, err = dec.Token()
		if err != nil {
			return nil, err
		}
		value, ok := tok.(string)
		if !ok {
			return nil, errNotString
		}
		out[name] = value
	}
	if err := expectDelim(dec, '}', errUnterminated); err != nil {
		return nil, err
	}
	return out, nil
}

// expectDelim reads the next token and requires it to be want.
func expectDelim(dec *json.Decoder, want json.Delim, otherwise error) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := tok.(json.Delim); !ok || d != want {
		return otherwise
	}
	return nil
}

// expectEnd requires that nothing but whitespace follows the value just read.
func expectEnd(dec *json.Decoder) error {
	if _, err := dec.Token(); err != io.EOF {
		return errTrailing
	}
	return nil
}
