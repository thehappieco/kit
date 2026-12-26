package contract

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
)

// The client's calls of the address book (SPEC section 11.22). Each refuses,
// before it sends anything, an id outside its spelling and a body that does
// not validate, and takes an answer that does not validate as ErrUnverified.
// A signed refusal is a *Refusal: not_found when the app was never allowed or
// is stopped, does not follow the account, the account is not active, or the
// source or record is not there; rate_limited past
// AddressBookCallsPerMinute; invalid_request past a cap of the book too. No
// error carries what a body held.

// bookPath is the calls' path for the account sub.
func bookPath(sub string) (string, error) {
	if !ValidUUID(sub) {
		return "", invalid("sub")
	}
	return "/contract/v1/accounts/" + sub + "/address-book", nil
}

// sourcePath is a source's path, and snapshotPath one of its snapshots'.
func sourcePath(sub, sourceID string) (string, error) {
	base, err := bookPath(sub)
	if err == nil && !ValidUUID(sourceID) {
		err = invalid("source_id")
	}
	return base + "/sources/" + sourceID, err
}

func snapshotPath(sub, sourceID string, seq int64) (string, error) {
	base, err := sourcePath(sub, sourceID)
	if err == nil && !validBookNumber(seq) {
		err = invalid("seq")
	}
	return base + "/snapshots/" + strconv.FormatInt(seq, 10), err
}

func chunkPath(sub, sourceID string, seq int64, i int) (string, error) {
	base, err := snapshotPath(sub, sourceID, seq)
	if err == nil && (i < 1 || i > MaxBookChunks) {
		err = invalid("chunk")
	}
	return base + "/chunks/" + strconv.Itoa(i), err
}

func recordPath(sub, recordID string) (string, error) {
	base, err := bookPath(sub)
	if err == nil && !ValidBookID(recordID) {
		err = invalid("record_id")
	}
	return base + "/records/" + recordID, err
}

// AddressBook reads the account's book as the app may read it: its grant and
// every source, or that the app was stopped: GET .../address-book.
func (c *Client) AddressBook(ctx context.Context, sub string) (AddressBook, error) {
	path, err := bookPath(sub)
	if err != nil {
		return AddressBook{}, err
	}
	var a AddressBook
	if err := c.call(ctx, callTimeout, http.MethodGet, path, nil, &a); err != nil {
		return AddressBook{}, err
	}
	if err := a.Validate(); err != nil {
		return AddressBook{}, fmt.Errorf("%w: %w", ErrUnverified, err)
	}
	return a, nil
}

// AddBookSource switches a source on and returns its id, for the feeder:
// POST .../address-book/sources. A mailbox that is not in the person's own
// personal workspace is not_found, and another book a conflict. The feeder
// then reads the account's document (Client.Account), and again when a chunk or
// a commit is not_found, and takes that answer's sources even at a version it
// has already applied. Until that answer, or a document that names the source,
// the source's absence from AddressBookMember.Sources says nothing.
func (c *Client) AddBookSource(ctx context.Context, sub string, r BookSourceRequest) (string, error) {
	path, err := bookPath(sub)
	if err != nil {
		return "", err
	}
	if err := r.Validate(); err != nil {
		return "", err
	}
	var a BookSourceAnswer
	if err := c.call(ctx, callTimeout, http.MethodPost, path+"/sources", r, &a); err != nil {
		return "", err
	}
	if err := a.Validate(); err != nil {
		return "", fmt.Errorf("%w: %w", ErrUnverified, err)
	}
	return a.SourceID, nil
}

// DeleteBookSource switches a source off, for the feeder: the platform
// deletes it, its snapshot and the records that rest on it at once:
// DELETE .../address-book/sources/{id}. It is always taken for a source the
// app feeds: with no grant, before the book is reconciled after a restore,
// for an account the app does not follow, and whatever that account's
// status. So not_found means only that the app has no such source there
// (deleted already, or its account closed), and the feeder takes it as done.
// Unsubscribe deletes no source: an app that takes a person's contacts out
// deletes each one first.
func (c *Client) DeleteBookSource(ctx context.Context, sub, sourceID string) error {
	path, err := sourcePath(sub, sourceID)
	if err != nil {
		return err
	}
	return c.taken(ctx, http.MethodDelete, path, nil, "the deletion")
}

// taken sends a request whose answer is {"accepted": true}.
func (c *Client) taken(ctx context.Context, method, path string, body any, what string) error {
	var r AccessResult
	if err := c.call(ctx, callTimeout, method, path, body, &r); err != nil {
		return err
	}
	if !r.Accepted {
		return fmt.Errorf("%w: %s was not accepted", ErrUnverified, what)
	}
	return nil
}

// PutBookChunk sends chunk i, from 1, of the snapshot seq of a source, for
// the feeder: PUT .../sources/{id}/snapshots/{seq}/chunks/{i}. Chunk 1 goes
// first: it starts an upload, and drops every chunk of the source not
// committed yet, of this seq too, so an upload cut short is simply started
// again. A later chunk replaces itself, and drops those of another seq. Only
// a seq at or below the source's current snapshot is a conflict. Nothing is
// served of it before CommitBookSnapshot.
func (c *Client) PutBookChunk(ctx context.Context, sub, sourceID string, seq int64, i int, chunk []byte) error {
	path, err := chunkPath(sub, sourceID, seq, i)
	if err != nil {
		return err
	}
	body := BookChunk{Chunk: chunk}
	if err := body.Validate(); err != nil {
		return err
	}
	return c.taken(ctx, http.MethodPut, path, body, "the chunk")
}

// CommitBookSnapshot replaces a source's snapshot by the chunks sent for seq,
// all at once, for the feeder: POST .../sources/{id}/snapshots/{seq}. The
// platform refuses it, a conflict, unless it holds exactly the chunks of
// these hashes; the snapshot before stays. The current snapshot committed
// again is taken as its first send. A feeder commits each source at least once
// a day, even when nothing changed, except while the workspace is paused: the
// commit's time tells the person that the contacts are current.
func (c *Client) CommitBookSnapshot(ctx context.Context, sub, sourceID string, seq int64, commit BookCommit) error {
	path, err := snapshotPath(sub, sourceID, seq)
	if err != nil {
		return err
	}
	if err := commit.Validate(); err != nil {
		return err
	}
	return c.taken(ctx, http.MethodPost, path, commit, "the snapshot")
}

// ReconcileBookSources sends the ids of the sources the feeder still feeds,
// after a new generation, and returns those the platform holds now:
// POST .../address-book/sources/reconcile. It needs no grant. Only a book
// that waits after a restore loses the feeder's other sources (BookReconcile);
// BookReconciled says what the feeder does with the answer.
func (c *Client) ReconcileBookSources(ctx context.Context, sub, bookID string, sourceIDs []string) ([]string, error) {
	path, err := bookPath(sub)
	if err != nil {
		return nil, err
	}
	if sourceIDs == nil {
		sourceIDs = []string{}
	}
	body := BookReconcile{BookID: bookID, Sources: sourceIDs}
	if err := body.Validate(); err != nil {
		return nil, err
	}
	var a BookReconciled
	if err := c.call(ctx, callTimeout, http.MethodPost, path+"/sources/reconcile", body, &a); err != nil {
		return nil, err
	}
	if err := a.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnverified, err)
	}
	return a.Sources, nil
}

// BookChunk reads chunk i, from 1, of the snapshot seq of a source:
// GET .../sources/{id}/snapshots/{seq}/chunks/{i}. A snapshot replaced
// meanwhile is gone: the app reads the book again. The reader checks the
// whole snapshot before it opens a chunk (platform.OpenSnapshot).
func (c *Client) BookChunk(ctx context.Context, sub, sourceID string, seq int64, i int) ([]byte, error) {
	path, err := chunkPath(sub, sourceID, seq, i)
	if err != nil {
		return nil, err
	}
	var a bookChunkAnswer
	if err := c.call(ctx, callTimeout, http.MethodGet, path, nil, &a); err != nil {
		return nil, err
	}
	if err := a.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnverified, err)
	}
	return a.Chunk, nil
}

// BookRecords reads a page of the book's records, those at or after the
// record id from, in the order of their ids: GET .../records/from/{id}. It
// starts at FirstBookRecord and goes on from each page's Next.
func (c *Client) BookRecords(ctx context.Context, sub, from string) (BookRecordPage, error) {
	path, err := bookPath(sub)
	if err != nil {
		return BookRecordPage{}, err
	}
	if from != FirstBookRecord && !ValidBookID(from) {
		return BookRecordPage{}, invalid("from")
	}
	var p BookRecordPage
	if err := c.call(ctx, callTimeout, http.MethodGet, path+"/records/from/"+from, nil, &p); err != nil {
		return BookRecordPage{}, err
	}
	if err := p.ValidateFrom(from); err != nil {
		return BookRecordPage{}, fmt.Errorf("%w: %w", ErrUnverified, err)
	}
	return p, nil
}

// PutBookRecord writes one version of a record: PUT .../records/{id}. A
// conflict means another page wrote it first, or another book: the app reads
// it again. A source that is gone is not_found.
func (c *Client) PutBookRecord(ctx context.Context, sub, recordID string, w BookRecordWrite) error {
	path, err := recordPath(sub, recordID)
	if err != nil {
		return err
	}
	if w.Sources == nil {
		w.Sources = []string{}
	}
	if err := w.Validate(); err != nil {
		return err
	}
	return c.taken(ctx, http.MethodPut, path, w, "the record")
}

// DeleteBookRecord deletes a record of the book d names, whose version is
// still the one the person saw, else a conflict: POST .../records/{id}/delete.
// One already gone is not_found, which the app takes as done.
func (c *Client) DeleteBookRecord(ctx context.Context, sub, recordID string, d BookRecordDelete) error {
	path, err := recordPath(sub, recordID)
	if err != nil {
		return err
	}
	if err := d.Validate(); err != nil {
		return err
	}
	return c.taken(ctx, http.MethodPost, path+"/delete", d, "the deletion")
}
