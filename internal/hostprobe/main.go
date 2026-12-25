// Command hostprobe installs a built plugin into a real CLIProxyAPI the way
// the plugin store does, with no configuration beyond enabled: true, and
// drives it as client and upstream at once. It talks to nothing outside this
// machine and needs no network.
//
//	go run ./internal/hostprobe -host <cli-proxy-api> -plugin <library>
//
// It checks that the plugin creates its secret next to the installed library,
// that a value leaves as a pseudonym and comes back as itself, whole and
// streamed, that a restart keeps the pseudonyms, that a client format the
// plugin cannot restore is refused, and that an invalid configuration blocks
// instead of letting plain text through. Exit status 0 means all of it holds.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	clientKey = "probe-client-key"
	model     = "claude-sonnet-5-5"
)

var failed bool

// values must never reach the upstream and must all come back to the client:
// an e-mail address, a network address and a directory nobody listed. They need
// no configuration, so they show that the defaults protect.
var values = []string{
	"sophie.probe@example.org",
	strings.Join([]string{"10", "20", "30", "40"}, "."),
	"kunde-probe",
}

func sentence() string {
	return "Write to " + values[0] + " that " + values[1] + " is back, see /home/" + values[2] + "/notes.txt today."
}

// leaks reports whether text carries one of the values.
func leaks(text string) bool {
	for _, v := range values {
		if strings.Contains(text, v) {
			return true
		}
	}
	return false
}

func check(ok bool, format string, args ...any) {
	mark := "ok  "
	if !ok {
		mark, failed = "FAIL", true
	}
	fmt.Printf("%s %s\n", mark, fmt.Sprintf(format, args...))
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "hostprobe:", err)
		os.Exit(1)
	}
}

// upstream answers every Messages request with the text of the last user
// message, so what the plugin sent out is what it has to restore.
type upstream struct {
	mu   sync.Mutex
	seen []string
}

func (u *upstream) take() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	all := strings.Join(u.seen, "\n")
	u.seen = nil
	return all
}

func lastText(body []byte) string {
	var req struct {
		Messages []struct {
			Content json.RawMessage `json:"content"`
		} `json:"messages"`
	}
	if json.Unmarshal(body, &req) != nil || len(req.Messages) == 0 {
		return ""
	}
	raw := req.Messages[len(req.Messages)-1].Content
	var text string
	if json.Unmarshal(raw, &text) == nil {
		return text
	}
	var blocks []struct {
		Text string `json:"text"`
	}
	_ = json.Unmarshal(raw, &blocks)
	for _, b := range blocks {
		text += b.Text
	}
	return text
}

func (u *upstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	u.mu.Lock()
	u.seen = append(u.seen, string(body))
	u.mu.Unlock()
	text := lastText(body)
	var req struct {
		Stream bool `json:"stream"`
	}
	_ = json.Unmarshal(body, &req)
	message := map[string]any{
		"id": "msg_probe", "type": "message", "role": "assistant", "model": model,
		"content": []any{}, "stop_reason": nil, "stop_sequence": nil,
		"usage": map[string]any{"input_tokens": 1, "output_tokens": 1},
	}
	if !req.Stream {
		message["content"] = []any{map[string]any{"type": "text", "text": text}}
		message["stop_reason"] = "end_turn"
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(message)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	event := func(name string, data map[string]any) {
		data["type"] = name
		raw, _ := json.Marshal(data)
		fmt.Fprintf(w, "event: %s\ndata: %s\n\n", name, raw)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	}
	event("message_start", map[string]any{"message": message})
	event("content_block_start", map[string]any{"index": 0, "content_block": map[string]any{"type": "text", "text": ""}})
	// Five bytes at a time, so every pseudonym is split over several deltas.
	for len(text) > 0 {
		n := min(5, len(text))
		event("content_block_delta", map[string]any{"index": 0, "delta": map[string]any{"type": "text_delta", "text": text[:n]}})
		text = text[n:]
	}
	event("content_block_stop", map[string]any{"index": 0})
	event("message_delta", map[string]any{"delta": map[string]any{"stop_reason": "end_turn"}, "usage": map[string]any{"output_tokens": 1}})
	event("message_stop", map[string]any{})
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func freePort() int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

type host struct {
	binary, dir string
	upstream    string
	port        int
	cmd         *exec.Cmd
	exited      chan struct{}
	log         *syncBuffer
}

// start writes the configuration with extra lines in the plugin's block, runs
// the proxy and waits for the plugin's registration line.
func (h *host) start(extra string) {
	h.port = freePort()
	config := fmt.Sprintf(`config-version: 8
server:
  host: "127.0.0.1"
  port: %d
access:
  api-keys: ["%s"]
api-keys:
  claude:
    - name: probe
      keys:
        - api-key: "probe-upstream-key"
      base-url: "%s"
oauth:
  auth-dir: %q
observability:
  logs:
    logging-to-file: false
plugins:
  enabled: true
  dir: %q
  configs:
    pseudonymizer:
      enabled: true
%s`, h.port, clientKey, h.upstream, filepath.Join(h.dir, "auths"), filepath.Join(h.dir, "plugins"), extra)
	path := filepath.Join(h.dir, "config.yaml")
	must(os.WriteFile(path, []byte(config), 0o600))
	h.log = &syncBuffer{}
	h.cmd = exec.Command(h.binary, "-config", path)
	h.cmd.Dir = h.dir
	h.cmd.Stdout, h.cmd.Stderr = h.log, h.log
	must(h.cmd.Start())
	h.exited = make(chan struct{})
	go func(cmd *exec.Cmd, exited chan struct{}) {
		_ = cmd.Wait()
		close(exited)
	}(h.cmd, h.exited)
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		select {
		case <-h.exited:
			fmt.Println(h.log.String())
			must(fmt.Errorf("the proxy exited at start"))
		default:
		}
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", h.port), time.Second)
		if err != nil {
			continue
		}
		conn.Close()
		if strings.Contains(h.log.String(), "pseudonymizer registered") {
			return
		}
	}
	fmt.Println(h.log.String())
	h.stop()
	must(fmt.Errorf("the plugin did not register within 20 s"))
}

func (h *host) stop() {
	_ = h.cmd.Process.Kill()
	<-h.exited
}

func (h *host) post(path string, body map[string]any) (int, string) {
	raw, err := json.Marshal(body)
	must(err)
	req, err := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d%s", h.port, path), bytes.NewReader(raw))
	must(err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+clientKey)
	req.Header.Set("X-Claude-Code-Session-Id", "00000000-0000-4000-8000-000000000001")
	client := http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	must(err)
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	must(err)
	return resp.StatusCode, string(out)
}

func messages(stream bool) map[string]any {
	return map[string]any{
		"model": model, "max_tokens": 64, "stream": stream,
		"messages": []any{map[string]any{"role": "user", "content": sentence()}},
	}
}

// streamText joins the text deltas of a streamed answer.
func streamText(body string) string {
	var b strings.Builder
	for line := range strings.Lines(body) {
		data, ok := strings.CutPrefix(line, "data:")
		if !ok {
			continue
		}
		var ev struct {
			Delta struct {
				Text string `json:"text"`
			} `json:"delta"`
		}
		if json.Unmarshal([]byte(data), &ev) == nil {
			b.WriteString(ev.Delta.Text)
		}
	}
	return b.String()
}

func main() {
	binary := flag.String("host", "", "CLIProxyAPI binary")
	library := flag.String("plugin", "", "built plugin library")
	verbose := flag.Bool("v", false, "print the proxy's log")
	flag.Parse()
	if *binary == "" || *library == "" {
		flag.Usage()
		os.Exit(2)
	}
	binaryPath, err := filepath.Abs(*binary)
	must(err)

	dir, err := os.MkdirTemp("", "hostprobe-*")
	must(err)
	defer os.RemoveAll(dir)
	pluginDir := filepath.Join(dir, "plugins", runtime.GOOS, runtime.GOARCH)
	must(os.MkdirAll(pluginDir, 0o755))
	must(os.MkdirAll(filepath.Join(dir, "auths"), 0o700))
	raw, err := os.ReadFile(*library)
	must(err)
	must(os.WriteFile(filepath.Join(pluginDir, "pseudonymizer"+filepath.Ext(*library)), raw, 0o755))

	up := &upstream{}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	go func() { _ = http.Serve(listener, up) }()
	h := &host{binary: binaryPath, dir: dir, upstream: "http://" + listener.Addr().String()}

	h.start("")
	secretPath := filepath.Join(pluginDir, "pseudonym.secret")
	info, errStat := os.Stat(secretPath)
	check(errStat == nil, "the secret stands next to the installed library")
	if errStat == nil && runtime.GOOS != "windows" {
		check(info.Mode().Perm() == 0o600, "the secret has mode %04o", info.Mode().Perm())
	}

	status, answer := h.post("/v1/messages", messages(false))
	first := lastText([]byte(up.take()))
	check(status == 200 && first != "" && !leaks(first), "whole answer: status %d, the upstream got %q", status, first)
	check(strings.Contains(answer, sentence()), "whole answer: the client got the original back")

	status, answer = h.post("/v1/messages", messages(true))
	sent := up.take()
	check(status == 200 && sent != "" && !leaks(sent), "stream: status %d, the upstream got a pseudonym", status)
	check(streamText(answer) == sentence(), "stream: the client got %q", streamText(answer))

	// Host and plugin each carry a Go runtime; many calls at once are where the
	// two would get into each other's way.
	var wg sync.WaitGroup
	var restored atomic.Int32
	const parallel = 128
	for range parallel {
		wg.Go(func() {
			if status, answer := h.post("/v1/messages", messages(true)); status == 200 && streamText(answer) == sentence() {
				restored.Add(1)
			}
		})
	}
	wg.Wait()
	check(restored.Load() == parallel && !leaks(up.take()), "%d of %d parallel streams restored, nothing leaked", restored.Load(), parallel)

	status, answer = h.post("/v1/chat/completions", map[string]any{
		"model": model, "messages": []any{map[string]any{"role": "user", "content": sentence()}},
	})
	check(status == 400 && strings.Contains(answer, "skip_formats"), "OpenAI format refused: status %d, %s", status, strings.TrimSpace(answer))
	check(up.take() == "", "OpenAI format refused: nothing reached the upstream")
	if *verbose {
		fmt.Println(h.log.String())
	}
	h.stop()

	h.start("")
	status, _ = h.post("/v1/messages", messages(false))
	check(status == 200 && lastText([]byte(up.take())) == first, "after a restart the pseudonyms are the same")
	h.stop()

	h.start("      address_tags: \"perhaps\"\n")
	status, answer = h.post("/v1/messages", messages(false))
	check(status == 400 && strings.Contains(answer, "configuration is invalid"), "invalid configuration blocks: status %d", status)
	check(up.take() == "", "invalid configuration blocks: nothing reached the upstream")
	if *verbose {
		fmt.Println(h.log.String())
	}
	h.stop()

	if failed {
		os.RemoveAll(dir)
		os.Exit(1)
	}
}
