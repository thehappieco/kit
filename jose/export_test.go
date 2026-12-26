package jose

// Unexported pieces the external tests reach directly: the raw signature
// check (for RFC 7515 Appendix A.3, whose header has no kid or typ) and the
// header parser (for fuzzing the JSON reader without base64 in the way).
var (
	VerifySignature = verifySignature
	ParseHeader     = parseHeader
)

// Settled waits for the cache's reading under way, if there is one.
func (c *KeyCache) Settled() {
	c.mu.Lock()
	r := c.reading
	c.mu.Unlock()
	if r != nil {
		<-r.done
	}
}
