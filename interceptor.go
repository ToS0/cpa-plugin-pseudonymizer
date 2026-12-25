package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strings"

	"privacyfilter/filter"

	"github.com/ToS0/cpa-plugin-pseudonymizer/detect"
	"github.com/ToS0/cpa-plugin-pseudonymizer/mapping"
	"github.com/ToS0/cpa-plugin-pseudonymizer/payload"
	"github.com/ToS0/cpa-plugin-pseudonymizer/pseudo"
	"github.com/router-for-me/CLIProxyAPI/v7/sdk/pluginapi"
	log "github.com/sirupsen/logrus"
)

type pseudonymizerPlugin struct {
	cfg       pseudonymizerConfig
	pluginDir string
	filter    *filter.Filter

	// blocked is the error that stopped the set-up: an invalid configuration, a
	// missing secret, an unreadable term list, a refused term. The plugin
	// registers all the same and answers every request with this error
	// until the configuration is fixed and the proxy restarted. A failed
	// registration would leave the host running without the filter, and
	// the only trace would be one line in its log.
	blocked error

	// The fields below are built once at registration, see setUp; they stay
	// nil in an instance that is blocked.
	//
	// secret is the HMAC key from pseudonym.secret. layers are the detection
	// layers in order of precedence; the Composite around them is per request
	// because its Exclude is bound to that request's generator. deny is the
	// read-only deny list handed to every payload.Walk. store keeps the
	// mapping tables the return path will need, keyed by RequestID; it is
	// rt.store, shared with every other instance of this library.
	secret []byte
	// renderers is the renderer map of every generator of this plugin: the
	// defaults, with the built-in person names that equal a term left out.
	renderers map[detect.Kind]pseudo.Renderer
	// networks are the cidr terms of the list, parsed; every generator of
	// this plugin keeps their structure, see pseudo.Generator.WithNetworks.
	networks []netip.Prefix
	// terms is the term layer alone, the first of layers; the forward pass
	// asks it whether a value the model wrote carries a term inside, see
	// authorship.
	terms  detect.Detector
	layers []detect.Detector
	deny   *payload.DenyList
	store  *mapping.Store
	// streams holds the holdback state of every open streamed response; it
	// is rt.streams, or nil when restore.stream is off.
	streams *streams
	// rt is the process-wide state this instance joined at buildPlugin; see
	// runtimeState in main.go.
	rt *runtimeState
	// audit is the clear-text record of tables and restores, nil unless
	// audit.path is set; see audit.go.
	audit *auditLog
	// termCount is the size of the merged term list, for the registration log.
	termCount int
	// termLiterals are the literal values of the term list. No pseudonym
	// of a conversation may equal one of them, see mapping.Table.SetAvoid.
	termLiterals map[string]bool
	// persons are the literal person terms in the order the list loads
	// them; every table reserves their pseudonyms, see
	// mapping.Table.SetPersons. Nil when the list holds no person.
	persons *mapping.Persons
}

// isTermLiteral reports whether s is a literal of the term list.
func (p *pseudonymizerPlugin) isTermLiteral(s string) bool {
	return p.termLiterals[s]
}

var _ pluginapi.RequestInterceptor = (*pseudonymizerPlugin)(nil)

// errForwardPanic marks a recovered panic from the detection or walk step, so
// forwardReason can turn it into a message that carries no request content.
var errForwardPanic = errors.New("pseudonymizer: recovered panic on the forward path")

func (p *pseudonymizerPlugin) Identifier() string {
	return pseudonymizerProvider
}

func (p *pseudonymizerPlugin) InterceptRequestBeforeAuth(_ context.Context, req pluginapi.RequestInterceptRequest) (pluginapi.RequestInterceptResponse, error) {
	if p.blocked != nil {
		return p.blockedResponse(), nil
	}
	return p.pseudonymizeRequest(req), nil
}

// blockedResponse terminates a request with the error that stopped the
// set-up, in the same Anthropic-shaped body as forwardFailure, so the client
// shows it to the user at the first request. Skip lists do not apply: a
// plugin that could not be set up filters nothing, so nothing may pass. The
// message names files, lines and classes, never a value of the term list.
func (p *pseudonymizerPlugin) blockedResponse() pluginapi.RequestInterceptResponse {
	log.Warnf("pseudonymizer: blocking the request, the plugin is not set up: %v", p.blocked)
	headers := http.Header{}
	headers.Set("Content-Type", "application/json")
	reason := "not set up, every request is blocked until the configuration is fixed and the proxy restarted: " +
		strings.TrimPrefix(p.blocked.Error(), "pseudonymizer: ")
	return pluginapi.RequestInterceptResponse{
		Terminate:       true,
		StatusCode:      http.StatusBadRequest,
		ResponseHeaders: headers,
		ResponseBody:    errorBody(reason),
	}
}

// InterceptRequestAfterAuth walks the body a second time, because the host or
// another plugin may have rewritten it between the two hooks. It runs over the
// table the first pass bound to the request, see pseudonymizeAgain.
func (p *pseudonymizerPlugin) InterceptRequestAfterAuth(_ context.Context, req pluginapi.RequestInterceptRequest) (pluginapi.RequestInterceptResponse, error) {
	if p.blocked != nil {
		return p.blockedResponse(), nil
	}
	return p.pseudonymizeAgain(req), nil
}

// unsupportedFormatError is the refusal of a request in a client format the
// return path cannot restore. Filtering it would hand the client pseudonyms
// it can do nothing with, and forwarding it would send plain text, so it is
// answered under on_error like any other request the plugin cannot filter.
type unsupportedFormatError string

func (f unsupportedFormatError) Error() string {
	return fmt.Sprintf("requests in the format %q are not supported, only Anthropic Messages (%q) is; add the format to skip_formats to send its requests unfiltered", string(f), payload.FormatClaude)
}

// supportedFormat reports whether the return path restores format.
func supportedFormat(format string) error {
	if format != payload.FormatClaude {
		return unsupportedFormatError(format)
	}
	return nil
}

// forwardResult carries what one forward pass produced: the new body, whether
// anything changed, the mapping table the return path will need, which
// identifier the salt came from, and how many replacements happened per kind.
type forwardResult struct {
	out     []byte
	changed bool
	// table is the conversation's table, with the rows of this request
	// added; added are the rows this request put in, for the audit log.
	table   *mapping.Table
	added   []mapping.Entry
	session pseudo.Session
	counts  map[detect.Kind]int
	// kept counts, per kind, the detected values left standing because
	// the model wrote them first; see authorship.
	kept map[detect.Kind]int
	// places counts the replacements by where in the body they happened,
	// see forwardPlace.
	places map[string]int
}

// pseudonymizeRequest is the forward pass: identify the
// conversation, derive its salt, walk every string the deny list allows,
// replace every detected value by its pseudonym and keep the mapping table for
// the return path. It is composed exactly as internal/leaktest wires the four
// packages together.
func (p *pseudonymizerPlugin) pseudonymizeRequest(req pluginapi.RequestInterceptRequest) pluginapi.RequestInterceptResponse {
	resp := pluginapi.RequestInterceptResponse{}

	if p.cfg.shouldSkip(req.Model, req.RequestedModel, req.SourceFormat) {
		return resp
	}

	body := req.Body
	if len(body) == 0 {
		return resp
	}

	if err := supportedFormat(req.SourceFormat); err != nil {
		return p.forwardFailure(err)
	}

	res, err := p.runForward(req.Headers, req.Metadata, body)
	if err != nil {
		// A table opened for this request alone is dropped again, so a
		// blocked request leaves nothing behind; a table the conversation
		// already had stays.
		p.store.Discard(res.table)
		return p.forwardFailure(err)
	}

	if res.changed {
		resp.Body = res.out
	}
	// The request is bound to its conversation's table even when nothing
	// was replaced, so the return path finds the table instead of none and
	// restores what the model repeats from earlier turns. An empty
	// RequestID cannot be correlated with a response, and two requests
	// would share the key, so that case is skipped.
	if req.RequestID != "" {
		p.store.Bind(req.RequestID, res.table)
	}
	p.audit.request(req.RequestID, res, req.SourceFormat, len(body))

	log.WithFields(log.Fields{
		"source_format":  req.SourceFormat,
		"session_source": string(res.session.Source),
		"session":        tableLabel(res.table),
		"req":            requestLabel(req.RequestID),
		"caller_scoped":  res.session.Caller != "",
		"replacements":   formatCounts(res.counts),
		"replaced_at":    formatPlaces(res.places),
		"kept":           formatCounts(res.kept),
		"distinct":       len(res.added),
		"body_bytes":     len(body),
		"out_bytes":      len(res.out),
	}).Info("pseudonymizer: request pseudonymized")

	return resp
}

// pseudonymizeAgain is the forward pass in the hook after authentication.
// The body it sees is the first pass's output plus whatever the host or a
// plugin between the two hooks added, so it is walked once more, over the
// table the first pass bound to the request: that table excludes its own
// pseudonyms, so the text already rewritten stays byte for byte, and a value
// that came in between gets the pseudonym the first pass would have given
// it, same salt, same rows, and the return path finds it in the same table.
// A request the store does not know, an empty RequestID or a table that was
// dropped in between, gets the full pass, which identifies the conversation
// again and binds the request.
func (p *pseudonymizerPlugin) pseudonymizeAgain(req pluginapi.RequestInterceptRequest) pluginapi.RequestInterceptResponse {
	resp := pluginapi.RequestInterceptResponse{}

	if p.cfg.shouldSkip(req.Model, req.RequestedModel, req.SourceFormat) {
		return resp
	}
	body := req.Body
	if len(body) == 0 {
		return resp
	}
	if err := supportedFormat(req.SourceFormat); err != nil {
		return p.forwardFailure(err)
	}
	table, errGet := p.store.Get(req.RequestID)
	if errGet != nil {
		return p.pseudonymizeRequest(req)
	}

	res, err := p.runForwardBound(table, body)
	if err != nil {
		// The table has the rows and the binding of the first pass; there
		// is nothing of this pass to drop.
		return p.forwardFailure(err)
	}
	if !res.changed {
		return resp
	}
	resp.Body = res.out
	p.audit.request(req.RequestID, res, req.SourceFormat, len(body))

	log.WithFields(log.Fields{
		"source_format":  req.SourceFormat,
		"session_source": string(res.session.Source),
		"session":        tableLabel(res.table),
		"req":            requestLabel(req.RequestID),
		"replacements":   formatCounts(res.counts),
		"replaced_at":    formatPlaces(res.places),
		"kept":           formatCounts(res.kept),
		"distinct":       len(res.added),
		"body_bytes":     len(body),
		"out_bytes":      len(res.out),
	}).Info("pseudonymizer: request pseudonymized after auth")

	return resp
}

// runForward is the forward pass of a request the store does not know yet:
// it identifies the conversation, opens its table and runs the detection and
// replacement over it. It never returns an error that carries request
// content, and it turns a panic in a detection layer into an ordinary error
// so on_error decides what happens instead of the host crashing.
func (p *pseudonymizerPlugin) runForward(headers http.Header, metadata map[string]any, body []byte) (res forwardResult, err error) {
	defer recoverInto(&err, errForwardPanic)

	// The conversation identifier comes from the client, the caller scope
	// from the host; salt and table are keyed by both, so an identifier
	// another caller sends reaches a table of its own, see pseudo.Session.Key.
	session := pseudo.IdentifySession(headers, body)
	session.Caller = pseudo.CallerScope(metadata)
	key := session.Key()
	gen, err := p.generator(key)
	if err != nil {
		return res, err
	}
	// The table belongs to the conversation and outlives the request: the
	// values of earlier turns are already in it, and the values of this one
	// are added.
	table := p.store.Open(key, gen)
	p.nameTable(table, session)
	return p.forward(session, key, table, gen, body)
}

// runForwardBound is the forward pass over a table an earlier pass of the
// same request bound: the second hook of a request, see pseudonymizeAgain.
// The key is the one the table was opened under, so salt and memory are
// the first pass's; the identifier is not read again, and the result names
// the table as the source of the session.
func (p *pseudonymizerPlugin) runForwardBound(table *mapping.Table, body []byte) (res forwardResult, err error) {
	defer recoverInto(&err, errForwardPanic)

	key := table.Session()
	gen, err := p.generator(key)
	if err != nil {
		return res, err
	}
	return p.forward(pseudo.Session{Source: pseudo.SourceBound}, key, table, gen, body)
}

// generator builds the pseudonym generator of the conversation key, the
// salt derived from the secret and the key.
func (p *pseudonymizerPlugin) generator(key string) (*pseudo.Generator, error) {
	gen := pseudo.NewGenerator(p.secret, pseudo.DeriveSalt(p.secret, key), p.renderers).WithNetworks(p.networks).WithAddressTags(p.cfg.AddressTags)
	if gen == nil {
		return nil, errors.New("pseudonymizer: pseudonym generator unavailable")
	}
	return gen, nil
}

// shapedSpans returns the spans of the tokens in the shape of a hex
// pseudonym or a tagged address pseudonym in decoded text, by the rule the
// return path counts unknown tokens with, pseudo.ShapedSpans.
func shapedSpans(text string) [][2]int {
	return pseudo.ShapedSpans(text, false)
}

// forward performs detection and replacement over body with the table of
// the conversation key. The exclude is the table itself, so a value the
// plugin produced is left alone and a real value that merely looks like
// one, a node address out of the carrier-grade NAT range, is replaced. The
// hex shapes are the exception: a token in the shape of a hex pseudonym is
// left alone whether the table knows it or not, see Composite.Shaped.
func (p *pseudonymizerPlugin) forward(session pseudo.Session, key string, table *mapping.Table, gen *pseudo.Generator, body []byte) (res forwardResult, err error) {
	res.session = session
	table.SetAvoid(p.isTermLiteral)
	table.SetPersons(p.persons)
	det := detect.NewComposite(table.Knows, p.layers...)
	// Where a pseudonym of the table stands in the text, nothing that
	// overlaps it is detected: the second pass of a request and a request
	// that quotes a pseudonym must not pseudonymize the plugin's own output
	// a second time, and Knows alone sees only a candidate that equals one.
	det.Inert = table.PseudonymSpans
	// A table knows its pseudonyms only while it lives. A conversation that
	// quotes one of them from a capture, a transcript or a file meets, after
	// a pause longer than the TTL or a restart, a table that does not know
	// it: the path layer took the quote for an unknown directory and gave it
	// a pseudonym of its own, the prefix broke at the quote, and where the
	// quote came before its original in the text, the original lost its
	// pseudonym to the next attempt. The hex shape, a prefix and twelve
	// lower-case hex digits on token boundaries, is the plugin's own, so
	// these tokens stand by their shape alone, for every table and every
	// conversation; a real value of exactly that shape would leave in clear
	// text, which is the price. The address shapes are left out: real
	// Tailscale and ZeroTier addresses share the range.
	det.Shaped = shapedSpans
	// The second hook of a request walks the output of the first. Where the
	// first pass replaced a term in the first segment of a bare token, the
	// token has another shape now, and a layer that goes by the shape must
	// not find a path in what the first pass left, see Composite.Settled.
	det.Settled = session.Source == pseudo.SourceBound
	counts := make(map[detect.Kind]int)
	kept := make(map[detect.Kind]int)
	places := make(map[string]int)
	res.table = table
	res.counts = counts
	res.kept = kept
	res.places = places
	roles := payload.Roles(body)

	opts := payload.WalkOptions{
		MaxBodyBytes: p.cfg.Limits.MaxBodyBytes,
		Deny:         p.deny,
	}
	// The reading pass detects every string once and notes, in the order
	// of the conversation, which values the model wrote before anybody
	// else did; the rewriting pass below uses its matches and leaves those
	// values standing. See authorship.
	auth := newAuthorship(gen, p.store.Memory(key), table, p.terms, p.networks, roles)
	if _, _, errRead := payload.Walk(body, opts, func(path payload.Path, text string) (string, bool) {
		auth.observe(det, path, text)
		return text, false
	}); errRead != nil {
		return res, errRead
	}
	auth.decide()

	out, changed, errWalk := payload.Walk(body, opts, func(path payload.Path, text string) (string, bool) {
		matches := auth.matches(det, text)
		if len(matches) == 0 {
			return text, false
		}
		var b strings.Builder
		b.Grow(len(text))
		prev, replaced := 0, 0
		for _, m := range matches {
			// Merge guarantees a sorted, disjoint list; the check only keeps a
			// broken layer from slicing out of range.
			if m.Start < prev || m.End > len(text) || m.End < m.Start {
				continue
			}
			if auth.exempt(m) {
				// The value stays; it is written with the text around it.
				kept[m.Kind]++
				continue
			}
			b.WriteString(text[prev:m.Start])
			before := table.Len()
			pseudonym := table.Lookup(m.Kind, m.Value)
			if table.Len() > before {
				auth.seen(m)
				if e, ok := table.Original(pseudonym); ok {
					res.added = append(res.added, e)
				}
			}
			b.WriteString(pseudonym)
			prev = m.End
			counts[m.Kind]++
			replaced++
		}
		if replaced == 0 {
			return text, false
		}
		places[forwardPlace(path, roles)] += replaced
		b.WriteString(text[prev:])
		return b.String(), true
	})
	if errWalk != nil {
		return res, errWalk
	}

	res.out = out
	res.changed = changed
	return res, nil
}

// forwardFailure applies the on_error setting of this instance, see
// failureResponse.
func (p *pseudonymizerPlugin) forwardFailure(err error) pluginapi.RequestInterceptResponse {
	return failureResponse(p.cfg.OnError, err)
}

// failureResponse applies an on_error setting to a request the plugin could
// not filter. With block, and with no setting at all, the request is
// terminated with an Anthropic-shaped error body; with passthrough it goes on
// unfiltered. The ABI layer calls it too,
// for a request hook it cannot hand to an instance, because the host forwards
// the original body whenever a request hook returns an error.
//
// A plugin that is shutting down or not yet registered answers 503, so the
// client retries once the proxy is up again; every other failure answers 400.
func failureResponse(onError OnError, err error) pluginapi.RequestInterceptResponse {
	if onError == OnErrorPassthrough {
		log.Warnf("pseudonymizer: %v, forwarding the request unfiltered (on_error=passthrough)", err)
		return pluginapi.RequestInterceptResponse{}
	}

	log.Warnf("pseudonymizer: %v, blocking the request (on_error=block)", err)
	status := http.StatusBadRequest
	if errors.Is(err, errPluginShuttingDown) || errors.Is(err, errPluginNotRegistered) {
		status = http.StatusServiceUnavailable
	}
	headers := http.Header{}
	headers.Set("Content-Type", "application/json")
	return pluginapi.RequestInterceptResponse{
		Terminate:       true,
		StatusCode:      status,
		ResponseHeaders: headers,
		ResponseBody:    errorBodyFor(status, forwardReason(err)),
	}
}

// forwardReason maps an error to a short message for the client. It is
// deliberately coarse: the message reaches the caller, so it names the class of
// failure and never a value, a path or a byte of the body.
func forwardReason(err error) string {
	var format unsupportedFormatError
	switch {
	case errors.As(err, &format):
		return format.Error()
	case errors.Is(err, payload.ErrNotJSON):
		return "request body is not a JSON object"
	case errors.Is(err, payload.ErrBodyTooLarge):
		return "request body exceeds the configured size limit"
	case errors.Is(err, errForwardPanic):
		return "internal error while filtering the request"
	case errors.Is(err, errPluginShuttingDown), errors.Is(err, errPluginNotRegistered):
		return "the filter is not ready, retry in a moment"
	case errors.Is(err, errHostRequest):
		return "the proxy handed over a request the filter cannot read"
	default:
		return "failed to filter the request"
	}
}

// apiErrorDetail and apiError render the error shape of the Anthropic Messages
// API, so a terminated request looks to the client like a rejection by the
// upstream rather than a broken proxy.
type apiErrorDetail struct {
	Type    string `json:"type"`
	Message string `json:"message"`
}

type apiError struct {
	Type  string         `json:"type"`
	Error apiErrorDetail `json:"error"`
}

func errorBody(reason string) []byte {
	return errorBodyFor(http.StatusBadRequest, reason)
}

// errorBodyFor renders the error body for a status: invalid_request_error
// below 500, api_error from 500 on, as the Messages API does.
func errorBodyFor(status int, reason string) []byte {
	errType := "invalid_request_error"
	if status >= http.StatusInternalServerError {
		errType = "api_error"
	}
	out, err := json.Marshal(apiError{
		Type:  "error",
		Error: apiErrorDetail{Type: errType, Message: "pseudonymizer: " + reason},
	})
	if err != nil {
		return []byte(`{"type":"error","error":{"type":"invalid_request_error","message":"pseudonymizer: failed to filter the request"}}`)
	}
	return out
}

// formatCounts renders the per-kind replacement counts in a fixed order, so two
// identical requests produce an identical log line.
// sumCounts returns the total over the kinds.
func sumCounts(counts map[detect.Kind]int) int {
	n := 0
	for _, c := range counts {
		n += c
	}
	return n
}

func formatCounts(counts map[detect.Kind]int) string {
	if len(counts) == 0 {
		return "none"
	}
	kinds := make([]string, 0, len(counts))
	for k := range counts {
		kinds = append(kinds, string(k))
	}
	sort.Strings(kinds)
	var b strings.Builder
	for i, k := range kinds {
		if i > 0 {
			b.WriteByte(' ')
		}
		fmt.Fprintf(&b, "%s=%d", k, counts[detect.Kind(k)])
	}
	return b.String()
}
