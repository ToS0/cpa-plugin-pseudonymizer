package main

/*
#include <stdint.h>
#include <stdlib.h>

typedef struct {
	void* ptr;
	size_t len;
} cliproxy_buffer;

typedef int (*cliproxy_host_call_fn)(void*, const char*, const uint8_t*, size_t, cliproxy_buffer*);
typedef void (*cliproxy_host_free_fn)(void*, size_t);

typedef struct {
	uint32_t abi_version;
	void* host_ctx;
	cliproxy_host_call_fn call;
	cliproxy_host_free_fn free_buffer;
} cliproxy_host_api;

typedef int (*cliproxy_plugin_call_fn)(char*, uint8_t*, size_t, cliproxy_buffer*);
typedef void (*cliproxy_plugin_free_fn)(void*, size_t);
typedef void (*cliproxy_plugin_shutdown_fn)(void);

typedef struct {
	uint32_t abi_version;
	cliproxy_plugin_call_fn call;
	cliproxy_plugin_free_fn free_buffer;
	cliproxy_plugin_shutdown_fn shutdown;
} cliproxy_plugin_api;

extern int PseudonymizerPluginCall(char*, uint8_t*, size_t, cliproxy_buffer*);
extern void PseudonymizerPluginFree(void*, size_t);
extern void PseudonymizerPluginShutdown(void);

static int pseudonymizer_call_host(cliproxy_host_api* api, const char* method, const uint8_t* request, size_t request_len, cliproxy_buffer* response) {
	return api->call(api->host_ctx, method, request, request_len, response);
}

static void pseudonymizer_free_host_buffer(cliproxy_host_api* api, void* ptr, size_t len) {
	api->free_buffer(ptr, len);
}
*/
import "C"

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"unsafe"

	"github.com/router-for-me/CLIProxyAPI/v7/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v7/sdk/pluginapi"
	log "github.com/sirupsen/logrus"
)

var pseudonymizerABIState = struct {
	sync.RWMutex
	host         *C.cliproxy_host_api
	plugin       *pseudonymizerPlugin
	shuttingDown bool
	inFlight     sync.WaitGroup
	// runtime is the state every plugin instance built by this library
	// shares, created by the first registration and never replaced while
	// the library is loaded; see runtimeState in main.go.
	runtime *runtimeState
	// onError is the on_error setting of the instance registered last. It
	// survives Shutdown, so a request hook that arrives while the plugin is
	// shutting down is answered as configured; before the first registration
	// it is empty, and failureResponse blocks.
	onError OnError
}{}

const maxCGoBytesLen = C.size_t(1<<31 - 1)

// The host forwards the original body whenever a request hook returns an
// error, so the two request hooks never return one: the failures below are
// answered by failureResponse under on_error instead. The other hooks keep
// returning errors, because the return path passes through on error anyway.
var (
	errPluginShuttingDown  = errors.New("pseudonymizer plugin is shutting down")
	errPluginNotRegistered = errors.New("pseudonymizer plugin is not registered")
	// errHostRequest marks a request hook payload the plugin cannot decode,
	// the case a host update that changes the RPC contract would produce.
	errHostRequest = errors.New("pseudonymizer: request from the host not readable")
)

type abiEnvelope struct {
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *abiError       `json:"error,omitempty"`
}

type abiError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type abiLifecycleRequest struct {
	ConfigYAML []byte `json:"config_yaml"`
	PluginDir  string `json:"plugin_dir,omitempty"`
}

// The host wraps every interceptor payload in an rpc_* struct that embeds
// the pluginapi type and adds host_callback_id. The two request hooks read
// that id through abiRequestInterceptRequest, so that pluginLog can write
// through the host under the request id of the call; the other hooks decode
// straight into their pluginapi types, and encoding/json ignores the extra
// member.
type abiRequestInterceptRequest struct {
	pluginapi.RequestInterceptRequest
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

type abiRegistration struct {
	SchemaVersion uint32             `json:"schema_version"`
	Metadata      pluginapi.Metadata `json:"metadata"`
	Capabilities  abiCapabilities    `json:"capabilities"`
}

// abiCapabilities carries the capability flags of the registration. The JSON
// names are fixed by the host in internal/pluginhost/rpc_schema.go.
type abiCapabilities struct {
	RequestInterceptor     bool `json:"request_interceptor"`
	ResponseInterceptor    bool `json:"response_interceptor"`
	StreamChunkInterceptor bool `json:"response_stream_interceptor"`
	RequestLifecyclePlugin bool `json:"request_lifecycle_plugin"`
}

// abiSchemaVersion is the RPC contract version this plugin declares. Version
// 3 makes the host omit OriginalRequest and RequestBody on payload chunks of
// a stream, which this plugin never reads there. It is
// pinned to the constant rather than to pluginabi.SchemaVersion so that a
// later SDK bump cannot raise it past what the host at v7.2.149 accepts.
const abiSchemaVersion uint32 = pluginabi.SchemaVersionStreamChunkOmitRequestBody

// abiHostLogRequest is the payload of host.log, see pluginLog.
type abiHostLogRequest struct {
	HostCallbackID string         `json:"host_callback_id,omitempty"`
	Level          string         `json:"level"`
	Message        string         `json:"message"`
	Fields         map[string]any `json:"fields,omitempty"`
}

const (
	logLevelInfo  = "info"
	logLevelWarn  = "warn"
	logLevelError = "error"
)

type hostCallbackIDKey struct{}

func withHostCallbackID(ctx context.Context, id string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if id = strings.TrimSpace(id); id == "" {
		return ctx
	}
	return context.WithValue(ctx, hostCallbackIDKey{}, id)
}

func hostCallbackIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	id, _ := ctx.Value(hostCallbackIDKey{}).(string)
	return id
}

// pluginLog routes logs through host.log so they follow the host's log level,
// format and output and carry the request_id. The plugin's own logrus copy is
// a separate instance inside the shared library, so it is only a fallback for
// when no host is attached (tests, or a failed host call).
func pluginLog(ctx context.Context, level, message string, fields map[string]any) {
	if hostLog(hostCallbackIDFromContext(ctx), level, message, fields) {
		return
	}
	entry := log.WithFields(log.Fields(fields))
	switch level {
	case logLevelError:
		entry.Error(message)
	case logLevelWarn:
		entry.Warn(message)
	case logLevelInfo:
		entry.Info(message)
	default:
		entry.Debug(message)
	}
}

func hostLog(callbackID, level, message string, fields map[string]any) bool {
	pseudonymizerABIState.RLock()
	host := pseudonymizerABIState.host
	pseudonymizerABIState.RUnlock()
	if host == nil || host.call == nil {
		return false
	}
	raw, errMarshal := json.Marshal(abiHostLogRequest{
		HostCallbackID: callbackID,
		Level:          level,
		Message:        message,
		Fields:         fields,
	})
	if errMarshal != nil {
		return false
	}

	method := C.CString(pluginabi.MethodHostLog)
	defer C.free(unsafe.Pointer(method))
	request := C.CBytes(raw)
	defer C.free(request)

	var response C.cliproxy_buffer
	status := C.pseudonymizer_call_host(host, method, (*C.uint8_t)(request), C.size_t(len(raw)), &response)
	if response.ptr != nil && host.free_buffer != nil {
		defer C.pseudonymizer_free_host_buffer(host, response.ptr, response.len)
	}
	if status != 0 {
		return false
	}
	if response.ptr == nil || response.len == 0 || response.len > maxCGoBytesLen {
		return true
	}
	var envelope abiEnvelope
	if errDecode := json.Unmarshal(C.GoBytes(response.ptr, C.int(response.len)), &envelope); errDecode != nil {
		return false
	}
	return envelope.OK
}

func main() {}

func inferPluginDir() string {
	sharedObjectPath := sharedLibraryPath()
	if sharedObjectPath == "" {
		return ""
	}
	return installedDir(sharedObjectPath)
}

//export cliproxy_plugin_init
func cliproxy_plugin_init(host *C.cliproxy_host_api, plugin *C.cliproxy_plugin_api) C.int {
	if host == nil || plugin == nil {
		return 1
	}
	pseudonymizerABIState.Lock()
	pseudonymizerABIState.host = host
	pseudonymizerABIState.shuttingDown = false
	pseudonymizerABIState.Unlock()

	plugin.abi_version = C.uint32_t(pluginabi.ABIVersion)
	plugin.call = C.cliproxy_plugin_call_fn(C.PseudonymizerPluginCall)
	plugin.free_buffer = C.cliproxy_plugin_free_fn(C.PseudonymizerPluginFree)
	plugin.shutdown = C.cliproxy_plugin_shutdown_fn(C.PseudonymizerPluginShutdown)
	return 0
}

//export PseudonymizerPluginCall
func PseudonymizerPluginCall(method *C.char, request *C.uint8_t, requestLen C.size_t, response *C.cliproxy_buffer) C.int {
	if response != nil {
		response.ptr = nil
		response.len = 0
	}
	if method == nil {
		writeABIResponse(response, abiErrorEnvelope("invalid_method", "method is required"))
		return 0
	}
	name := C.GoString(method)
	var requestBytes []byte
	if request != nil && requestLen > 0 {
		if requestLen > maxCGoBytesLen {
			if isRequestHook(name) {
				if raw, errFailure := requestHookFailure(fmt.Errorf("%w (payload over 2 GiB)", errHostRequest)); errFailure == nil {
					writeABIResponse(response, raw)
					return 0
				}
			}
			writeABIResponse(response, abiErrorEnvelope("request_too_large", "request payload is too large"))
			return 0
		}
		requestBytes = C.GoBytes(unsafe.Pointer(request), C.int(requestLen))
	}
	raw, errHandle := handlePseudonymizerABIMethod(context.Background(), name, requestBytes)
	if errHandle != nil {
		writeABIResponse(response, abiErrorEnvelope("plugin_error", errHandle.Error()))
		return 0
	}
	writeABIResponse(response, raw)
	return 0
}

//export PseudonymizerPluginFree
func PseudonymizerPluginFree(ptr unsafe.Pointer, _ C.size_t) {
	if ptr != nil {
		C.free(ptr)
	}
}

//export PseudonymizerPluginShutdown
func PseudonymizerPluginShutdown() {
	pseudonymizerABIState.Lock()
	pseudonymizerABIState.shuttingDown = true
	pseudonymizerABIState.plugin = nil
	pseudonymizerABIState.host = nil
	pseudonymizerABIState.Unlock()
	pseudonymizerABIState.inFlight.Wait()
}

func handlePseudonymizerABIMethod(ctx context.Context, method string, request []byte) ([]byte, error) {
	switch method {
	case pluginabi.MethodPluginRegister, pluginabi.MethodPluginReconfigure:
		return handlePseudonymizerRegister(ctx, request)
	}

	p, done, errPlugin := beginPseudonymizerPluginCall()
	if errPlugin != nil {
		if isRequestHook(method) {
			return requestHookFailure(errPlugin)
		}
		return nil, errPlugin
	}
	defer done()

	switch method {
	case pluginabi.MethodRequestInterceptBefore:
		return abiRequestHook(ctx, request, p.InterceptRequestBeforeAuth)
	case pluginabi.MethodRequestInterceptAfter:
		return abiRequestHook(ctx, request, p.InterceptRequestAfterAuth)
	case pluginabi.MethodResponseInterceptAfter:
		return abiCall(request, func(req pluginapi.ResponseInterceptRequest) (pluginapi.ResponseInterceptResponse, error) {
			return p.InterceptResponse(ctx, req)
		})
	case pluginabi.MethodResponseInterceptStreamChunk:
		return abiCall(request, func(req pluginapi.StreamChunkInterceptRequest) (pluginapi.StreamChunkInterceptResponse, error) {
			return p.InterceptStreamChunk(ctx, req)
		})
	case pluginabi.MethodRequestComplete:
		return abiCall(request, func(done pluginapi.RequestCompletion) (struct{}, error) {
			return struct{}{}, p.HandleRequestComplete(ctx, done)
		})
	default:
		return abiErrorEnvelope("unknown_method", "unknown method: "+method), nil
	}
}

// abiCall decodes the request into Req, runs fn and wraps its result into an
// OK envelope. A decode error or an error from fn is returned as is; the
// caller turns it into an error envelope.
func abiCall[Req, Resp any](request []byte, fn func(Req) (Resp, error)) ([]byte, error) {
	var req Req
	if errDecode := json.Unmarshal(request, &req); errDecode != nil {
		return nil, errDecode
	}
	resp, errCall := fn(req)
	if errCall != nil {
		return nil, errCall
	}
	return abiOKEnvelope(resp)
}

func isRequestHook(method string) bool {
	return method == pluginabi.MethodRequestInterceptBefore || method == pluginabi.MethodRequestInterceptAfter
}

// abiRequestHook serves the two request hooks. Unlike abiCall it does not
// return a decode error or an error of the hook to the host, which would
// forward the original body; requestHookFailure answers both under on_error.
func abiRequestHook(ctx context.Context, request []byte, hook func(context.Context, pluginapi.RequestInterceptRequest) (pluginapi.RequestInterceptResponse, error)) ([]byte, error) {
	var req abiRequestInterceptRequest
	if errDecode := json.Unmarshal(request, &req); errDecode != nil {
		return requestHookFailure(fmt.Errorf("%w (%s)", errHostRequest, decodeErrorClass(errDecode)))
	}
	resp, errHook := hook(withHostCallbackID(ctx, req.HostCallbackID), req.RequestInterceptRequest)
	if errHook != nil {
		return requestHookFailure(errHook)
	}
	return abiOKEnvelope(resp)
}

// requestHookFailure answers a request hook the plugin could not serve with
// the on_error setting of the instance registered last, see failureResponse.
func requestHookFailure(err error) ([]byte, error) {
	pseudonymizerABIState.RLock()
	onError := pseudonymizerABIState.onError
	pseudonymizerABIState.RUnlock()
	return abiOKEnvelope(failureResponse(onError, err))
}

// decodeErrorClass names what kind of decode error the host's payload caused,
// with the byte offset or the field path and the JSON kind, never a byte of
// the payload, because the message goes to the log.
func decodeErrorClass(err error) string {
	var syntax *json.SyntaxError
	var mismatch *json.UnmarshalTypeError
	switch {
	case errors.As(err, &syntax):
		return fmt.Sprintf("syntax error at byte %d", syntax.Offset)
	case errors.As(err, &mismatch):
		return fmt.Sprintf("JSON %s at %q, want %s", mismatch.Value, mismatch.Field, mismatch.Type)
	default:
		return "decode failed"
	}
}

// handlePseudonymizerRegister serves plugin.register and plugin.reconfigure.
// It never reports an error to the host, because the host drops a plugin whose
// registration fails, and the proxy would run on without a filter. A
// configuration that does not build leaves a working previous instance in force;
// if there is none, the plugin registers in the blocking state, as it does when
// the set-up fails, see setUp. The reason is logged either way.
func handlePseudonymizerRegister(ctx context.Context, request []byte) ([]byte, error) {
	var req abiLifecycleRequest
	errDecode := json.Unmarshal(request, &req)
	// The host re-registers the plugin on every configuration reload, with
	// requests in flight on the previous instance. Every instance joins the
	// same runtime state, so a request that began on the old instance stores
	// its table where the new instance's return path looks for it; see
	// runtimeState. The state is created here once and only read after.
	pseudonymizerABIState.Lock()
	if pseudonymizerABIState.runtime == nil {
		pseudonymizerABIState.runtime = newRuntimeState()
	}
	rt := pseudonymizerABIState.runtime
	pseudonymizerABIState.Unlock()

	var plugin pluginapi.Plugin
	errBuild := errDecode
	if errBuild == nil {
		plugin, errBuild = buildPlugin(req.ConfigYAML, req.PluginDir, rt)
	}
	if errBuild != nil {
		pseudonymizerABIState.RLock()
		previous := pseudonymizerABIState.plugin
		pseudonymizerABIState.RUnlock()
		if previous != nil && previous.blocked == nil {
			pluginLog(ctx, logLevelError, "pseudonymizer: new configuration rejected, still using the previous valid one: "+errBuild.Error(), map[string]any{
				"error": errBuild.Error(),
			})
			return abiOKEnvelope(newABIRegistration(pluginMetadata(), capabilitiesFor(previous)))
		}
		pluginLog(ctx, logLevelError, "pseudonymizer registered in blocking state, every request is refused until the configuration is fixed and the proxy restarted: "+errBuild.Error(), map[string]any{
			"error": errBuild.Error(),
		})
		blocked := &pseudonymizerPlugin{cfg: defaultConfig(), rt: rt, blocked: errInvalidConfig}
		plugin = pluginapi.Plugin{Metadata: pluginMetadata(), Capabilities: capabilitiesFor(blocked)}
	}
	p, ok := plugin.Capabilities.RequestInterceptor.(*pseudonymizerPlugin)
	if !ok || p == nil {
		return nil, fmt.Errorf("pseudonymizer plugin registration returned invalid interceptor")
	}
	pseudonymizerABIState.Lock()
	pseudonymizerABIState.plugin = p
	pseudonymizerABIState.shuttingDown = false
	pseudonymizerABIState.onError = p.cfg.OnError
	pseudonymizerABIState.Unlock()
	return abiOKEnvelope(newABIRegistration(plugin.Metadata, plugin.Capabilities))
}

// newABIRegistration is the answer to plugin.register: the schema version
// this plugin speaks, its metadata, and which hooks the instance serves. The
// host calls only what is announced here.
func newABIRegistration(metadata pluginapi.Metadata, caps pluginapi.Capabilities) abiRegistration {
	return abiRegistration{
		SchemaVersion: abiSchemaVersion,
		Metadata:      metadata,
		Capabilities: abiCapabilities{
			RequestInterceptor:     caps.RequestInterceptor != nil,
			ResponseInterceptor:    caps.ResponseInterceptor != nil,
			StreamChunkInterceptor: caps.StreamChunkInterceptor != nil,
			RequestLifecyclePlugin: caps.RequestLifecyclePlugin != nil,
		},
	}
}

func beginPseudonymizerPluginCall() (*pseudonymizerPlugin, func(), error) {
	pseudonymizerABIState.Lock()
	defer pseudonymizerABIState.Unlock()
	if pseudonymizerABIState.shuttingDown {
		return nil, nil, errPluginShuttingDown
	}
	if pseudonymizerABIState.plugin == nil {
		return nil, nil, errPluginNotRegistered
	}
	pseudonymizerABIState.inFlight.Add(1)
	return pseudonymizerABIState.plugin, pseudonymizerABIState.inFlight.Done, nil
}

func abiOKEnvelope(v any) ([]byte, error) {
	raw, errMarshal := json.Marshal(v)
	if errMarshal != nil {
		return nil, errMarshal
	}
	return json.Marshal(abiEnvelope{OK: true, Result: raw})
}

func abiErrorEnvelope(code, message string) []byte {
	raw, _ := json.Marshal(abiEnvelope{OK: false, Error: &abiError{Code: code, Message: message}})
	return raw
}

func writeABIResponse(response *C.cliproxy_buffer, raw []byte) {
	if response == nil || len(raw) == 0 {
		return
	}
	ptr := C.CBytes(raw)
	if ptr == nil {
		return
	}
	response.ptr = ptr
	response.len = C.size_t(len(raw))
}
