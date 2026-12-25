package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"

	"github.com/ToS0/cpa-plugin-pseudonymizer/mapping"
	"github.com/ToS0/cpa-plugin-pseudonymizer/payload"
	"github.com/ToS0/cpa-plugin-pseudonymizer/pseudo"
	"github.com/router-for-me/CLIProxyAPI/v7/sdk/pluginapi"
	log "github.com/sirupsen/logrus"
)

var _ pluginapi.StreamChunkInterceptor = (*pseudonymizerPlugin)(nil)

// errStreamPanic marks a recovered panic while restoring a stream chunk.
var errStreamPanic = errors.New("pseudonymizer: recovered panic on the stream")

// blockHold is the text held back at the end of one content block: the
// longest suffix of what has been seen that could be the beginning of a
// pseudonym. It is prepended to the next fragment of the block and flushed
// as a synthetic delta before the block's stop event.
type blockHold struct {
	tail      mapping.Tail
	deltaType string
	escaped   bool
	// where names the block for the count of unknown tokens by place:
	// "text", or "tool:" and the name of the tool whose input it is.
	where string
	// seen is the end of the text delivered so far that the count of
	// unknown tokens still needs: what may yet become a token, and a few
	// bytes in front of it for the boundary rule. skip is where in seen the
	// part begins that has not been counted. See countBlock.
	seen string
	skip int
}

// text returns the held text of the block.
func (h *blockHold) text() string { return h.tail.Held() }

// streamState is the return-path state of one streamed response. It lives
// from the header-init call to request.complete and is replaced by every
// header-init call, because the host repeats that call when it retries the
// upstream connection and then counts the chunks from zero again.
type streamState struct {
	mu       sync.Mutex
	restorer mapping.Restorer
	holds    map[int]*blockHold
	// restored counts events whose text changed, flushed the synthetic
	// deltas, for the log line at message_stop.
	restored int
	flushed  int
	// unknown counts, by token, what the delivered text still carries in
	// the plugin's own shape after the restore; see pseudo.ShapedTokens. A
	// token cut in two by a fragment boundary is counted when its second
	// half is delivered, see countBlock.
	unknown map[string]int
	// unknownAt counts the same occurrences by place: "text", "tool:<name>"
	// for the input of a tool, "event" for an event that arrived whole.
	unknownAt map[string]int
	// tools names the tool of every tool block by index, read from the
	// block's start event.
	tools map[int]string
	// table is the conversation's table, for the label of the log line,
	// the count of what the boundary rule left alone, and the question
	// whether an unknown token is part of one of its rows. gluedLeft and
	// gluedRight are the table's counts when the stream began. issued is
	// the memory of the pseudonyms handed out, see issuedLog.
	table                 *mapping.Table
	gluedLeft, gluedRight uint64
	issued                *issuedLog
	// untagged is the table's count of addresses without their tag when
	// the stream began, see mapping.Table.Untagged.
	untagged uint64
	// req is the label of the request in the log line.
	req string
	// missing is set when no table exists for the request, so the miss is
	// logged once and every further chunk passes through quietly.
	missing bool
	// deny is the list the whole events are walked with, the same as on
	// the forward path and the whole-response path; nil means the default.
	deny *payload.DenyList
}

// streams holds the streamState of every open stream by RequestID. Like the
// mapping store it belongs to the runtimeState, not to a plugin instance;
// see runtimeState in main.go for why.
type streams struct {
	mu     sync.Mutex
	states map[string]*streamState
}

func newStreams() *streams {
	return &streams{states: make(map[string]*streamState)}
}

func (s *streams) get(requestID string) *streamState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.states[requestID]
}

func (s *streams) put(requestID string, st *streamState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.states[requestID] = st
}

// finish drops the state of a completed request, writes the log line of
// the stream: how many events were restored, how many synthetic deltas
// flushed the holdback, and how many tokens in the plugin's shape no table
// row explained, and returns those tokens with their counts for the audit
// log. A holdback that is still pending here was never flushed, which
// means the upstream ended the stream without a stop event.
func (s *streams) finish(requestID string, stream bool) map[string]int {
	s.mu.Lock()
	st := s.states[requestID]
	delete(s.states, requestID)
	s.mu.Unlock()
	if st == nil || !stream || st.missing {
		return nil
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	pending := 0
	for _, h := range st.holds {
		if h.text() != "" {
			pending++
		}
	}
	fields := log.Fields{
		"session": tableLabel(st.table), "req": st.req,
		"restored": st.restored, "flushed": st.flushed,
		"unknown": len(st.unknown), "unknown_hits": countHits(st.unknown),
	}
	var untagged uint64
	if st.table != nil {
		// The table counts over its whole life; the difference is this
		// stream's, together with whatever ran beside it in the same
		// conversation.
		left, right := st.table.Glued()
		fields["glued_left"], fields["glued_right"] = left-st.gluedLeft, right-st.gluedRight
		untagged = st.table.Untagged() - st.untagged
		fields["untagged"] = untagged
	}
	if len(st.unknown) > 0 {
		describeUnknown(st.unknown, st.table, st.issued).add(fields)
		fields["unknown_at"] = formatPlaces(st.unknownAt)
	}
	switch {
	case pending > 0:
		fields["unflushed_blocks"] = pending
		log.WithFields(fields).Warn("pseudonymizer: stream ended with text still held back")
	case st.restored > 0:
		log.WithFields(fields).Info("pseudonymizer: stream restored")
	case len(st.unknown) > 0:
		log.WithFields(fields).Info("pseudonymizer: stream carried pseudonym shapes without a table row")
	case untagged > 0:
		log.WithFields(fields).Info("pseudonymizer: stream carried address pseudonyms without their tag")
	default:
		if log.IsLevelEnabled(log.DebugLevel) {
			log.WithFields(fields).Debug("pseudonymizer: stream carried no pseudonym")
		}
	}
	return st.unknown
}

// count adds the tokens of text that still have the plugin's shape after
// the restore to the unknown counter; see pseudo.ShapedTokens. escaped says
// text is a fragment of a tool input, still in JSON string encoding, where
// a token at the beginning of a line stands behind the two bytes of "\n".
// where names the place the text stood in, for the count by place.
func (st *streamState) count(text string, escaped bool, where string) {
	for _, s := range pseudo.ShapedSpans(text, escaped) {
		st.note(text[s[0]:s[1]], where)
	}
}

// shapedContext is how much delivered text the count keeps in front of what
// it has not counted yet: as far back as the boundary rule reads, which is
// over a "\uXXXX" escape of a tool input.
const shapedContext = 8

// countBlock counts the unknown tokens of text, the next piece a block
// delivers, across the pieces: a fragment boundary cuts where it likes, and
// a token whose halves arrive in two pieces is in neither. The block keeps
// the end of what it delivered as long as that end may still become a
// token, the beginning of one or a complete one the next byte could glue to
// a word, and counts it with the piece that decides it; final says the
// block has ended and nothing follows. Only the count reads the kept text:
// what the client receives is not touched and not delayed.
func (st *streamState) countBlock(h *blockHold, text string, final bool) {
	combined := h.seen + text
	cut := len(combined)
	if !final {
		cut -= pseudo.ShapedTail(combined, h.escaped)
	}
	for _, s := range pseudo.ShapedSpans(combined, h.escaped) {
		if s[0] >= h.skip && s[0] < cut {
			st.note(combined[s[0]:s[1]], h.where)
		}
	}
	from := cut - shapedContext
	if from < 0 {
		from = 0
	}
	h.seen, h.skip = combined[from:], cut-from
}

// note counts one occurrence of an unknown token at a place.
func (st *streamState) note(token, where string) {
	if st.unknown == nil {
		st.unknown = map[string]int{}
	}
	if st.unknownAt == nil {
		st.unknownAt = map[string]int{}
	}
	st.unknown[token]++
	st.unknownAt[where]++
}

// nameTool remembers the tool of a block from its start event, so that the
// count by place can say whose input a token stood in. A block that is no
// tool call leaves no name.
func (st *streamState) nameTool(ev payload.Event) {
	var start struct {
		Block struct {
			Type string `json:"type"`
			Name string `json:"name"`
		} `json:"content_block"`
	}
	if json.Unmarshal(ev.Data, &start) != nil || start.Block.Name == "" {
		return
	}
	if st.tools == nil {
		st.tools = map[int]string{}
	}
	st.tools[ev.Index] = placeName(start.Block.Name)
}

// place returns the name of the block index for the count by place.
func (st *streamState) place(index int, escaped bool) string {
	if !escaped {
		return "text"
	}
	if name := st.tools[index]; name != "" {
		return "tool:" + name
	}
	return "tool"
}

// prune drops the state of every stream whose table the store no longer
// holds. It runs on each header-init call, so the map is bounded by the
// number of live tables even if completions never arrive.
func (s *streams) prune(store *mapping.Store) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id := range s.states {
		if !store.Has(id) {
			delete(s.states, id)
		}
	}
}

// InterceptStreamChunk is the return path for a streamed Messages response.
// The header-init call fetches the table and resets the state; every payload
// chunk is one or more complete SSE events. Text fragments are restored with
// a holdback: the tail that could still grow into a pseudonym waits for the
// next fragment, a complete pseudonym at the very end included, because the
// next byte may still glue it to a word. It is at most as long as the
// longest pseudonym, never splits a UTF-8 sequence and never cuts into a
// pseudonym that is already complete; see Restorer.Holdback and
// mapping.Tail, which also carries whether the byte in front of a fragment
// continued a word. The holdback of a block is flushed as a
// synthetic delta in front of content_block_stop, and whatever is left in
// front of message_stop and in front of an error event, because the host
// makes no final call.
//
// As on the non-streaming path, nothing here is fatal: a missing table, an
// event that does not parse or a panic pass the chunk through as it came.
func (p *pseudonymizerPlugin) InterceptStreamChunk(ctx context.Context, req pluginapi.StreamChunkInterceptRequest) (pluginapi.StreamChunkInterceptResponse, error) {
	resp := pluginapi.StreamChunkInterceptResponse{}
	if p.store == nil || p.streams == nil || req.RequestID == "" || p.cfg.shouldSkip(req.Model, req.RequestedModel, req.SourceFormat) {
		return resp, nil
	}
	if req.SourceFormat != payload.FormatClaude {
		if req.ChunkIndex == pluginapi.StreamChunkHeaderInitIndex {
			log.Warnf("pseudonymizer: stream for format %q passed through with pseudonyms, only %q is restored", req.SourceFormat, payload.FormatClaude)
		}
		return resp, nil
	}

	if req.ChunkIndex == pluginapi.StreamChunkHeaderInitIndex {
		p.streams.prune(p.store)
		p.streams.put(req.RequestID, p.newStreamState(req.RequestID))
		return resp, nil
	}
	if len(req.Body) == 0 {
		return resp, nil
	}

	st := p.streams.get(req.RequestID)
	if st == nil {
		// No header-init call was seen: the state was pruned, or the
		// stream began on an instance that had restore.stream off. Start
		// from the table, which outlives instances.
		st = p.newStreamState(req.RequestID)
		p.streams.put(req.RequestID, st)
	}
	if st.missing {
		return resp, nil
	}

	out, drop, err := st.chunk(req.Body)
	if err != nil {
		log.Warnf("pseudonymizer: stream chunk passed through: %v", err)
		return resp, nil
	}
	resp.DropChunk = drop
	if !drop {
		resp.Body = out
	}
	return resp, nil
}

// newStreamState builds the state for one stream from its table, or a
// state that passes everything through when the table is gone.
func (p *pseudonymizerPlugin) newStreamState(requestID string) *streamState {
	table, err := p.store.Get(requestID)
	if err != nil {
		log.Warnf("pseudonymizer: no mapping table for the stream, passing it through with pseudonyms")
		return &streamState{missing: true}
	}
	st := &streamState{
		restorer: table.Restorer(), holds: make(map[int]*blockHold), unknown: map[string]int{}, deny: p.deny,
		table: table, req: requestLabel(requestID),
	}
	st.gluedLeft, st.gluedRight = table.Glued()
	st.untagged = table.Untagged()
	if p.rt != nil {
		st.issued = p.rt.issued
	}
	return st
}

// chunk restores the events of one chunk. It returns the new chunk body,
// or drop == true when every event of the chunk went into the holdback and
// nothing is left to deliver. out is nil when no byte changed, so the host
// keeps the chunk as it is.
//
// An event that cannot be read passes through as it came and the chunk goes
// on; the events in front of it have already moved text into the holdback,
// and handing the whole chunk back raw would deliver that text twice, once
// raw and once from the holdback. A chunk that does not parse as events at
// all has moved nothing and is handed back whole. A panic restores the
// holdback of before the chunk for the same reason.
func (st *streamState) chunk(body []byte) (out []byte, drop bool, err error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	saved := st.snapshot()
	defer func() {
		if r := recover(); r != nil {
			st.restore(saved)
			err = fmt.Errorf("%w: %v", errStreamPanic, r)
		}
	}()

	events, errParse := payload.ParseEvents(body)
	if errParse != nil {
		return nil, false, errParse
	}
	var buf bytes.Buffer
	changed := false
	dropped := 0
	for _, ev := range events {
		raw, keep, errEvent := st.event(ev)
		if errEvent != nil {
			log.Warnf("pseudonymizer: stream event passed through: %v", errEvent)
			raw, keep = ev.Raw, true
		}
		if !keep {
			dropped++
			changed = true
			continue
		}
		if !bytes.Equal(raw, ev.Raw) {
			changed = true
		}
		buf.Write(raw)
	}
	if !changed {
		return nil, false, nil
	}
	if dropped == len(events) {
		return nil, true, nil
	}
	return buf.Bytes(), false, nil
}

// snapshot copies the holdback and the counters, so a chunk that panics can
// leave the state as it found it.
func (st *streamState) snapshot() streamSnapshot {
	holds := make(map[int]blockHold, len(st.holds))
	for i, h := range st.holds {
		holds[i] = *h
	}
	unknown := make(map[string]int, len(st.unknown))
	for k, v := range st.unknown {
		unknown[k] = v
	}
	unknownAt := make(map[string]int, len(st.unknownAt))
	for k, v := range st.unknownAt {
		unknownAt[k] = v
	}
	return streamSnapshot{holds: holds, restored: st.restored, flushed: st.flushed, unknown: unknown, unknownAt: unknownAt}
}

// restore puts a snapshot back.
func (st *streamState) restore(s streamSnapshot) {
	st.holds = make(map[int]*blockHold, len(s.holds))
	for i, h := range s.holds {
		hold := h
		st.holds[i] = &hold
	}
	st.restored, st.flushed, st.unknown, st.unknownAt = s.restored, s.flushed, s.unknown, s.unknownAt
}

// streamSnapshot is the state of a stream before a chunk, by value.
type streamSnapshot struct {
	holds     map[int]blockHold
	restored  int
	flushed   int
	unknown   map[string]int
	unknownAt map[string]int
}

// event returns the bytes to deliver for one event, and keep == false when
// the event vanishes into the holdback. Stop events are preceded by the
// flushed holdback of their block, and so is an error event: it ends the
// stream, the host makes no further call, and text that still waited for
// its next fragment would otherwise never reach the client. The two
// fragment deltas go through the holdback; every other event arrives whole
// and is restored as a whole, see whole.
func (st *streamState) event(ev payload.Event) (raw []byte, keep bool, err error) {
	switch ev.Type {
	case payload.EventContentBlockStop:
		return st.flushBefore(ev.Raw, ev.Index), true, nil
	case payload.EventMessageStop:
		return st.flushBefore(ev.Raw, -1), true, nil
	case payload.EventError:
		// The message of an error may quote the request. It is restored
		// like any whole event, and the holdback goes out in front of it
		// either way.
		out, errWhole := st.whole(ev)
		if errWhole != nil {
			log.Warnf("pseudonymizer: error event passed through: %v", errWhole)
			out = ev.Raw
		}
		return st.flushBefore(out, -1), true, nil
	}
	if !payload.Streamed(ev) {
		if ev.Type == payload.EventContentBlockStart {
			st.nameTool(ev)
		}
		out, errWhole := st.whole(ev)
		return out, true, errWhole
	}

	field, ok := payload.ReplaceableText(ev)
	if !ok {
		return ev.Raw, true, nil
	}
	text, errGet := payload.GetText(ev, field)
	if errGet != nil {
		return nil, false, errGet
	}

	hold := st.holds[ev.Index]
	if hold == nil {
		hold = &blockHold{
			tail: mapping.NewTail(st.restorer), escaped: field.Escaped, deltaType: payload.DeltaText,
			where: st.place(ev.Index, field.Escaped),
		}
		if field.Escaped {
			hold.deltaType = payload.DeltaInputJSON
		}
		st.holds[ev.Index] = hold
	}
	restored, changed := hold.tail.Push(text, field.Escaped)
	if restored == "" {
		// Everything waits for the next fragment. An empty delta would be
		// harmless but pointless; the event is dropped instead.
		return nil, false, nil
	}
	st.countBlock(hold, restored, false)
	if changed {
		st.restored++
	}
	if !changed && restored == text {
		// Nothing was held back before, nothing is held back now, and no
		// pseudonym was in it: the event goes out as it came.
		return ev.Raw, true, nil
	}
	out, errSet := payload.SetText(ev, field, restored)
	return out, true, errSet
}

// whole restores an event that arrives complete: every string of its data
// the deny list allows, the way the whole-response path does, and nothing
// is held back, because nothing of it continues in a later event. That
// covers the start of every block with whatever it already carries, a
// citation with its cited text and document title, the message deltas and
// the message of an error; the deny list keeps thinking blocks and
// signatures out, as on every other path. An event without data, an SSE
// comment, passes as it came. It returns Raw itself when nothing changed.
func (st *streamState) whole(ev payload.Event) ([]byte, error) {
	if len(ev.Data) == 0 {
		return ev.Raw, nil
	}
	out, replaced, err := payload.ReplaceData(ev, st.deny, func(_ payload.Path, text string) (string, bool) {
		restored, changed := st.restorer.Restore(text, false)
		st.count(restored, false, "event")
		return restored, changed
	})
	if err != nil {
		return nil, err
	}
	if replaced > 0 {
		st.restored++
	}
	return out, nil
}

// flushBefore returns the holdback of block index, or of every block when
// index is negative, as synthetic deltas followed by raw.
func (st *streamState) flushBefore(raw []byte, index int) []byte {
	var indexes []int
	if index >= 0 {
		if _, ok := st.holds[index]; ok {
			indexes = []int{index}
		}
	} else {
		for i := range st.holds {
			indexes = append(indexes, i)
		}
		sort.Ints(indexes)
	}
	if len(indexes) == 0 {
		return raw
	}
	var buf bytes.Buffer
	for _, i := range indexes {
		hold := st.holds[i]
		delete(st.holds, i)
		restored, changed := hold.tail.Flush(hold.escaped)
		// The block has ended: what the count still kept is decided now,
		// whether or not the holdback had anything left.
		st.countBlock(hold, restored, true)
		if restored == "" {
			continue
		}
		if changed {
			st.restored++
		}
		st.flushed++
		buf.Write(payload.SyntheticDelta(i, hold.deltaType, restored))
	}
	if buf.Len() == 0 {
		return raw
	}
	buf.Write(raw)
	return buf.Bytes()
}
