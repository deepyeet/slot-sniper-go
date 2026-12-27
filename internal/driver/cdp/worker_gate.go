package cdp

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/chromedp/cdproto/fetch"
	"github.com/chromedp/cdproto/network"
	cdpruntime "github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/cdproto/target"
)

const (
	// workerGateWrapperTimeout is the JS-side fail-closed timeout for a
	// single dedicated-worker gate decision. It exceeds the host's 2s
	// fetchGateTimeout budget so normal host timeouts deliver an explicit
	// denial while a hung/dropped sidecar still fails closed in JS.
	workerGateWrapperTimeout = 5 * time.Second

	// maxWorkerBindingPayloadBytes bounds one Runtime.bindingCalled
	// JSON payload parsed on the Go side.
	maxWorkerBindingPayloadBytes = 64 << 10
)

var (
	errWorkerPayloadTooLarge = errors.New("cdp: worker gate payload too large")
	errWorkerPayloadInvalid  = errors.New("cdp: invalid worker gate payload")
	errWorkerSecretMismatch  = errors.New("cdp: worker gate secret mismatch")
)

// workerGateSession tracks the per-worker cryptographic binding state
// for one dedicated worker target attached on the sidecar.
type workerGateSession struct {
	sessionID     target.SessionID
	targetID      target.ID
	bindingName   string // random 128-bit suffix, deleted from self immediately after capture
	resolverName  string // random 128-bit suffix, non-writable/non-configurable/non-enumerable
	sessionSecret string // 128-bit hex shared secret locked inside the bootstrap closure
}

func newWorkerGateSession(sessionID target.SessionID, targetID target.ID) (*workerGateSession, error) {
	bTok, err := randomHex16()
	if err != nil {
		return nil, err
	}
	rTok, err := randomHex16()
	if err != nil {
		return nil, err
	}
	sec, err := randomHex16()
	if err != nil {
		return nil, err
	}
	return &workerGateSession{
		sessionID:     sessionID,
		targetID:      targetID,
		bindingName:   "__ssg_b_" + bTok,
		resolverName:  "__ssg_r_" + rTok,
		sessionSecret: sec,
	}, nil
}

func randomHex16() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("cdp: generate random token: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// workerGatePayload is the JSON object emitted by the dedicated-worker
// bootstrap closure through Runtime.addBinding.
type workerGatePayload struct {
	Secret string `json:"s"`
	ID     string `json:"id"`
	Kind   string `json:"k"`
	Method string `json:"m"`
	URL    string `json:"u"`
}

// isHex32 reports whether s is exactly 32 lowercase hexadecimal digits
// (a 128-bit random request token from crypto.getRandomValues).
func isHex32(s string) bool {
	if len(s) != 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// parseWorkerGatePayload validates a binding payload from a dedicated
// worker and translates it into a pausedRequest so it flows through the
// exact same decidePaused / gate.CheckNetwork policy as CDP Fetch.
//
// Secret verification runs BEFORE any gate check: a forged binding call
// without the closure's sessionSecret returns errWorkerSecretMismatch
// and never reaches gate.CheckNetwork (preventing permit-burn DoS).
func parseWorkerGatePayload(raw string, expectedSecret string) (pausedRequest, string, error) {
	if len(raw) > maxWorkerBindingPayloadBytes {
		return pausedRequest{}, "", errWorkerPayloadTooLarge
	}
	var p workerGatePayload
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		return pausedRequest{}, "", fmt.Errorf("%w: %v", errWorkerPayloadInvalid, err)
	}
	if len(expectedSecret) == 0 || subtle.ConstantTimeCompare([]byte(p.Secret), []byte(expectedSecret)) != 1 {
		return pausedRequest{}, "", errWorkerSecretMismatch
	}
	if !isHex32(p.ID) {
		return pausedRequest{}, "", fmt.Errorf("%w: invalid request token", errWorkerPayloadInvalid)
	}
	var resType network.ResourceType
	switch strings.ToLower(strings.TrimSpace(p.Kind)) {
	case "http_request":
		resType = network.ResourceTypeFetch
	case "websocket":
		resType = network.ResourceTypeWebSocket
	default:
		return pausedRequest{}, p.ID, fmt.Errorf("%w: unsupported kind %q", errWorkerPayloadInvalid, p.Kind)
	}
	return pausedRequest{
		requestID:    fetch.RequestID(p.ID),
		method:       p.Method,
		rawURL:       p.URL,
		resourceType: resType,
	}, p.ID, nil
}

// workerBindingExecutor implements requestExecutor for dedicated-worker
// JS gate decisions by invoking the worker's tamper-resistant resolver
// via Runtime.evaluate on the worker's sidecar session.
type workerBindingExecutor struct {
	sc      *sidecarClient
	session *workerGateSession
}

func (e workerBindingExecutor) continueRequest(ctx context.Context, id fetch.RequestID) error {
	return e.resolve(ctx, string(id), true)
}

func (e workerBindingExecutor) failRequest(ctx context.Context, id fetch.RequestID) error {
	return e.resolve(ctx, string(id), false)
}

// sidecarEvaluateResult is a forward-compatible subset of CDP's
// Runtime.evaluate return object (avoids cdproto strict enum
// UnmarshalJSON failures on newer Chrome versions).
type sidecarEvaluateResult struct {
	Result *struct {
		Type  string          `json:"type"`
		Value json.RawMessage `json:"value"`
	} `json:"result"`
	ExceptionDetails *struct {
		Text string `json:"text"`
	} `json:"exceptionDetails"`
}

func (e workerBindingExecutor) resolve(ctx context.Context, id string, allow bool) error {
	expr, err := buildWorkerResolveExpr(e.session.resolverName, e.session.sessionSecret, id, allow)
	if err != nil {
		return err
	}
	params := cdpruntime.Evaluate(expr).
		WithSilent(true).
		WithReturnByValue(true).
		WithAllowUnsafeEvalBlockedByCSP(true)
	var out sidecarEvaluateResult
	if err := e.sc.call(ctx, e.session.sessionID, cdpruntime.CommandEvaluate, params, &out); err != nil {
		return err
	}
	if out.ExceptionDetails != nil {
		return fmt.Errorf("cdp: worker gate resolve exception: %s", out.ExceptionDetails.Text)
	}
	return nil
}

// buildWorkerResolveExpr builds the Runtime.evaluate expression that
// settles one pending dedicated-worker gate check. Every argument is
// JSON-encoded, and the global object is obtained via sloppy-mode `this`
// so shadowing `self` or `globalThis` cannot hijack resolution.
func buildWorkerResolveExpr(resolverName, sessionSecret, reqID string, allow bool) (string, error) {
	if !isHex32(reqID) {
		return "", fmt.Errorf("%w: invalid request token", errWorkerPayloadInvalid)
	}
	rJSON, err := json.Marshal(resolverName)
	if err != nil {
		return "", err
	}
	sJSON, err := json.Marshal(sessionSecret)
	if err != nil {
		return "", err
	}
	idJSON, err := json.Marshal(reqID)
	if err != nil {
		return "", err
	}
	okLit := "false"
	if allow {
		okLit = "true"
	}
	return fmt.Sprintf("((function(){return this;})()||self)[%s](%s,%s,%s)",
		string(rJSON), string(sJSON), string(idJSON), okLit), nil
}

// buildWorkerGateBootstrap returns the self-executing JS bootstrap
// evaluated inside a paused dedicated worker BEFORE its script starts.
//
// Security properties:
//   - Captures the CDP binding function and immediately deletes its
//     global property so worker code cannot forge binding calls.
//   - Embeds a per-worker 128-bit sessionSecret inside the closure; the
//     host verifies it before invoking gate.CheckNetwork, and the
//     resolver verifies both sessionSecret and a per-request 128-bit
//     random token (crypto.getRandomValues) before approving.
//   - Captures all intrinsics (Function.prototype.call/apply, Promise,
//     Map, WeakMap, Set, JSON.stringify, URL, Request, crypto, timers)
//     before worker code executes so prototype pollution cannot bypass
//     or tamper with serialization or resolution.
//   - Snapshots Request/URL/method ONCE before gating (defeats stateful
//     toString/getter TOCTOU attacks).
//   - Replaces and locks (writable:false, configurable:false) across
//     both the global object and its prototype chain:
//   - fetch                 -> async gated (http_request)
//   - XMLHttpRequest        -> async gated on send (http_request);
//     sync XHR and open(user/pass) blocked
//   - WebSocket             -> async-gating proxy (websocket)
//   - EventSource           -> async-gating proxy (GET http_request)
//   - Cache.prototype.add/addAll -> async gated (http_request)
//   - navigator.sendBeacon  -> async gated if present (POST http_request)
//   - importScripts         -> blocked fail-closed (synchronous)
//   - WebSocketStream       -> blocked fail-closed (if present)
//   - WebTransport          -> blocked fail-closed (if present)
//   - RTCPeerConnection     -> blocked fail-closed (if present)
//   - Returns "ok"; any setup exception or non-"ok" result causes the
//     host to fail closed and never resume the worker.
func buildWorkerGateBootstrap(bindingName, resolverName, sessionSecret, baseHref string, timeout time.Duration) string {
	bJSON, _ := json.Marshal(bindingName)
	rJSON, _ := json.Marshal(resolverName)
	sJSON, _ := json.Marshal(sessionSecret)
	baseJSON, _ := json.Marshal(baseHref)
	ms := timeout.Milliseconds()
	if ms <= 0 {
		ms = workerGateWrapperTimeout.Milliseconds()
	}
	return workerGateBootstrapTemplate + "(" +
		string(bJSON) + "," +
		string(rJSON) + "," +
		string(sJSON) + "," +
		string(baseJSON) + "," +
		strconv.FormatInt(ms, 10) + ");"
}

const workerGateBootstrapTemplate = `(function(bindingName, resolverName, sessionSecret, baseHref, timeoutMs) {
  "use strict";
  var G = (typeof self !== "undefined" && self) ? self : globalThis;
  var sendBinding = G[bindingName];
  if (typeof sendBinding !== "function") {
    throw new Error("cdp worker gate: binding missing");
  }
  try { delete G[bindingName]; } catch (_) {}
  try {
    if (bindingName in G) {
      Object.defineProperty(G, bindingName, {
        value: undefined, writable: false, configurable: false, enumerable: false
      });
    }
  } catch (_) {}

  // Capture intrinsics before any worker script executes.
  var fnCall = Function.prototype.call;
  var fnApply = Function.prototype.apply;
  var call = fnCall.bind(fnCall);
  var apply = fnCall.bind(fnApply);

  var defineProperty = Object.defineProperty;
  var getOwnPropertyDescriptor = Object.getOwnPropertyDescriptor;
  var getPrototypeOf = Object.getPrototypeOf;
  var hasOwn = Object.prototype.hasOwnProperty;
  var jsonStringify = JSON.stringify;
  var OrigPromise = Promise;
  var promiseThen = OrigPromise.prototype.then;
  var OrigMap = Map;
  var mapGet = OrigMap.prototype.get;
  var mapSet = OrigMap.prototype.set;
  var mapDelete = OrigMap.prototype.delete;
  var OrigWeakMap = WeakMap;
  var wmGet = OrigWeakMap.prototype.get;
  var wmSet = OrigWeakMap.prototype.set;
  var OrigSet = Set;
  var setAdd = OrigSet.prototype.add;
  var setHas = OrigSet.prototype.has;
  var setForEach = OrigSet.prototype.forEach;
  var OrigURL = URL;
  var OrigRequest = Request;
  var OrigTypeError = TypeError;
  var OrigError = Error;
  var OrigDOMException = typeof DOMException === "function" ? DOMException : OrigError;
  var OrigEvent = Event;
  var OrigCloseEvent = typeof CloseEvent === "function" ? CloseEvent : OrigEvent;
  var OrigMessageEvent = typeof MessageEvent === "function" ? MessageEvent : OrigEvent;
  var OrigEventTarget = EventTarget;
  var etAdd = OrigEventTarget.prototype.addEventListener;
  var etRemove = OrigEventTarget.prototype.removeEventListener;
  var etDispatch = OrigEventTarget.prototype.dispatchEvent;
  var OrigUint8Array = Uint8Array;
  var origCrypto = G.crypto;
  var origGetRandomValues = origCrypto && origCrypto.getRandomValues
    ? origCrypto.getRandomValues.bind(origCrypto) : null;
  if (!origGetRandomValues) {
    throw new OrigError("cdp worker gate: crypto.getRandomValues unavailable");
  }
  var origSetTimeout = G.setTimeout.bind(G);
  var origClearTimeout = G.clearTimeout.bind(G);

  function findGetter(obj, prop) {
    var cur = obj;
    while (cur) {
      var d = getOwnPropertyDescriptor(cur, prop);
      if (d && d.get) return d.get;
      cur = getPrototypeOf(cur);
    }
    return null;
  }

  function findSetter(obj, prop) {
    var cur = obj;
    while (cur) {
      var d = getOwnPropertyDescriptor(cur, prop);
      if (d && d.set) return d.set;
      cur = getPrototypeOf(cur);
    }
    return null;
  }

  var mapSizeGet = findGetter(OrigMap.prototype, "size");
  var reqURLGet = findGetter(OrigRequest.prototype, "url");
  var reqMethodGet = findGetter(OrigRequest.prototype, "method");
  var urlHrefGet = findGetter(OrigURL.prototype, "href");
  var urlProtoGet = findGetter(OrigURL.prototype, "protocol");
  if (!mapSizeGet || !reqURLGet || !reqMethodGet || !urlHrefGet || !urlProtoGet) {
    throw new OrigError("cdp worker gate: required getters unavailable");
  }

  // Do NOT access G.location during bootstrap: on a waitForDebuggerOnStart-
  // paused Chromium dedicated worker, invoking WorkerGlobalScope.location
  // hangs until resume. Instead resolve relative URLs against baseHref
  // supplied by the host from Target.attachedToTarget targetInfo.url.
  // Empty or blob: bases make relative resolution throw TypeError as native.
  var validBase = "";
  if (typeof baseHref === "string" && baseHref !== "") {
    try {
      var bParsed = new OrigURL(baseHref);
      validBase = "" + call(urlHrefGet, bParsed);
    } catch (_) {
      validBase = "";
    }
  }

  function resolveURL(raw) {
    var parsed = validBase ? new OrigURL("" + raw, validBase) : new OrigURL("" + raw);
    return {
      href: "" + call(urlHrefGet, parsed),
      protocol: "" + call(urlProtoGet, parsed)
    };
  }

  function findDescriptor(obj, prop) {
    var cur = obj;
    while (cur && cur !== Object.prototype) {
      var d = getOwnPropertyDescriptor(cur, prop);
      if (d) return { owner: cur, desc: d };
      cur = getPrototypeOf(cur);
    }
    return null;
  }

  // Lock a property on both the global prototype chain and G itself so
  // worker script cannot recover the original via delete or prototype lookup.
  function lockGlobal(prop, value) {
    var proto = getPrototypeOf(G);
    while (proto && proto !== Object.prototype) {
      if (call(hasOwn, proto, prop)) {
        var desc = getOwnPropertyDescriptor(proto, prop);
        if (desc && desc.configurable) {
          defineProperty(proto, prop, {
            value: value, writable: false, configurable: false, enumerable: !!desc.enumerable
          });
        } else if (desc && desc.writable) {
          proto[prop] = value;
        }
      }
      proto = getPrototypeOf(proto);
    }
    defineProperty(G, prop, {
      value: value, writable: false, configurable: false, enumerable: true
    });
  }

  function hasPropOnChain(obj, prop) {
    var cur = obj;
    while (cur && cur !== Object.prototype) {
      if (call(hasOwn, cur, prop)) return true;
      cur = getPrototypeOf(cur);
    }
    return false;
  }

  var HEX = "0123456789abcdef";
  function randomToken() {
    var buf = new OrigUint8Array(16);
    origGetRandomValues(buf);
    var out = "";
    for (var i = 0; i < 16; i++) {
      var b = buf[i];
      out += HEX[(b >> 4) & 15] + HEX[b & 15];
    }
    return out;
  }

  var MAX_PENDING = 256;
  var pending = new OrigMap();

  function gateRequest(kind, method, rawURL) {
    return new OrigPromise(function(resolve) {
      if (call(mapSizeGet, pending) >= MAX_PENDING) {
        resolve(false);
        return;
      }
      var id = randomToken();
      var timer = origSetTimeout(function() {
        if (call(mapDelete, pending, id)) {
          resolve(false);
        }
      }, timeoutMs);
      call(mapSet, pending, id, { resolve: resolve, timer: timer });
      try {
        // Construct JSON from primitive strings so Object.prototype.toJSON
        // tampering cannot forge or rewrite the gated payload.
        var payload = '{"s":' + jsonStringify("" + sessionSecret) +
          ',"id":' + jsonStringify("" + id) +
          ',"k":' + jsonStringify("" + kind) +
          ',"m":' + jsonStringify("" + method) +
          ',"u":' + jsonStringify("" + rawURL) + '}';
        sendBinding(payload);
      } catch (_) {
        if (call(mapDelete, pending, id)) {
          origClearTimeout(timer);
          resolve(false);
        }
      }
    });
  }

  function resolveGate(sec, id, ok) {
    if (sec !== sessionSecret) {
      return;
    }
    var entry = call(mapGet, pending, id);
    if (!entry) {
      return;
    }
    call(mapDelete, pending, id);
    origClearTimeout(entry.timer);
    entry.resolve(ok === true);
  }

  defineProperty(G, resolverName, {
    value: resolveGate,
    writable: false,
    configurable: false,
    enumerable: false
  });

  // 1. fetch
  var origFetch = G.fetch;
  if (typeof origFetch === "function") {
    var gatedFetch = function fetch(input, init) {
      var hasInit = arguments.length >= 2 && init !== undefined;
      return new OrigPromise(function(resolve, reject) {
        var frozenReq;
        var urlStr;
        var methodStr;
        try {
          frozenReq = hasInit ? new OrigRequest(input, init) : new OrigRequest(input);
          urlStr = "" + call(reqURLGet, frozenReq);
          methodStr = "" + call(reqMethodGet, frozenReq);
        } catch (err) {
          reject(err);
          return;
        }
        call(promiseThen, gateRequest("http_request", methodStr, urlStr), function(allowed) {
          if (!allowed) {
            reject(new OrigTypeError("Failed to fetch"));
            return;
          }
          try {
            var p = call(origFetch, G, frozenReq);
            call(promiseThen, p, resolve, reject);
          } catch (err) {
            reject(err);
          }
        }, function() {
          reject(new OrigTypeError("Failed to fetch"));
        });
      });
    };
    lockGlobal("fetch", gatedFetch);
  }

  // 2. XMLHttpRequest
  var OrigXHR = G.XMLHttpRequest;
  if (typeof OrigXHR === "function" && OrigXHR.prototype) {
    var origOpen = OrigXHR.prototype.open;
    var origSend = OrigXHR.prototype.send;
    var origAbort = OrigXHR.prototype.abort;
    var xhrMeta = new OrigWeakMap();

    var gatedOpen = function open(method, url, async, user, password) {
      var m = "" + method;
      var u = "" + url;
      var isAsync = arguments.length < 3 ? true : !!async;
      var prev = call(wmGet, xhrMeta, this);
      var nextGen = prev ? prev.gen + 1 : 1;
      if (!isAsync) {
        call(wmSet, xhrMeta, this, { async: false, gen: nextGen, aborted: true, sent: false });
        throw new OrigTypeError("Synchronous XMLHttpRequest is blocked by network gate");
      }
      if (arguments.length >= 4 &&
          ((user !== undefined && user !== null && "" + user !== "") ||
           (password !== undefined && password !== null && "" + password !== ""))) {
        call(wmSet, xhrMeta, this, { async: false, gen: nextGen, aborted: true, sent: false });
        throw new OrigTypeError("XMLHttpRequest credentials are blocked by network gate");
      }
      var resolved = resolveURL(u).href;
      call(wmSet, xhrMeta, this, {
        method: m, url: resolved, async: true, gen: nextGen, aborted: false, sent: false
      });
      return call(origOpen, this, m, resolved, true);
    };

    var gatedAbort = function abort() {
      var meta = call(wmGet, xhrMeta, this);
      if (meta) {
        meta.aborted = true;
      }
      return call(origAbort, this);
    };

    var gatedSend = function send(body) {
      var meta = call(wmGet, xhrMeta, this);
      if (!meta || !meta.async) {
        throw new OrigTypeError("XMLHttpRequest blocked by network gate");
      }
      if (meta.sent) {
        throw new OrigDOMException("XMLHttpRequest already sent", "InvalidStateError");
      }
      meta.sent = true;
      meta.aborted = false;
      var xhr = this;
      var myGen = meta.gen;
      var hasBody = arguments.length >= 1;
      function failXHR() {
        var cur = call(wmGet, xhrMeta, xhr);
        if (!cur || cur.gen !== myGen || cur.aborted) return;
        try { call(origAbort, xhr); } catch (_) {}
        try { call(etDispatch, xhr, new OrigEvent("error")); } catch (_) {}
        try { call(etDispatch, xhr, new OrigEvent("loadend")); } catch (_) {}
      }
      call(promiseThen, gateRequest("http_request", meta.method, meta.url), function(allowed) {
        var cur = call(wmGet, xhrMeta, xhr);
        if (!cur || cur.gen !== myGen || cur.aborted) return;
        if (!allowed) {
          failXHR();
          return;
        }
        try {
          if (hasBody) {
            call(origSend, xhr, body);
          } else {
            call(origSend, xhr);
          }
        } catch (_) {
          failXHR();
        }
      }, failXHR);
    };

    defineProperty(OrigXHR.prototype, "open", {
      value: gatedOpen, writable: false, configurable: false, enumerable: true
    });
    defineProperty(OrigXHR.prototype, "send", {
      value: gatedSend, writable: false, configurable: false, enumerable: true
    });
    defineProperty(OrigXHR.prototype, "abort", {
      value: gatedAbort, writable: false, configurable: false, enumerable: true
    });
    lockGlobal("XMLHttpRequest", OrigXHR);
  }

  // 3. WebSocket (async-gating proxy; real socket never constructed until approved)
  var OrigWS = G.WebSocket;
  if (typeof OrigWS === "function" && OrigWS.prototype) {
    var origWSSend = OrigWS.prototype.send;
    var origWSClose = OrigWS.prototype.close;
    var origWSReadyStateGet = findGetter(OrigWS.prototype, "readyState");
    var origWSBufferedGet = findGetter(OrigWS.prototype, "bufferedAmount");
    var origWSProtocolGet = findGetter(OrigWS.prototype, "protocol");
    var origWSExtensionsGet = findGetter(OrigWS.prototype, "extensions");
    var origWSBinaryTypeGet = findGetter(OrigWS.prototype, "binaryType");
    var origWSBinaryTypeSet = findSetter(OrigWS.prototype, "binaryType");
    var wsState = new OrigWeakMap();

    function emitWS(proxy, st, type, ev) {
      var handler = st["on" + type];
      if (typeof handler === "function") {
        try { call(handler, proxy, ev); } catch (_) {}
      }
      try { call(etDispatch, st.et, ev); } catch (_) {}
    }

    var GatedWebSocket = function WebSocket(url, protocols) {
      if (!(this instanceof GatedWebSocket)) {
        throw new OrigTypeError("Failed to construct 'WebSocket': Please use the 'new' operator");
      }
      var urlStr = "" + url;
      var parsed = resolveURL(urlStr);
      var proto = parsed.protocol;
      if (proto !== "ws:" && proto !== "wss:" && proto !== "http:" && proto !== "https:") {
        throw new OrigDOMException("The URL's scheme must be ws, wss, http, or https.", "SyntaxError");
      }
      var resolved = parsed.href;
      var hasProtocols = arguments.length >= 2 && protocols !== undefined;
      var snapProtocols;
      if (hasProtocols) {
        if (typeof protocols === "string") {
          snapProtocols = protocols;
        } else if (protocols && typeof protocols.length === "number") {
          snapProtocols = [];
          for (var i = 0; i < protocols.length; i++) {
            snapProtocols[i] = "" + protocols[i];
          }
        } else {
          snapProtocols = "" + protocols;
        }
      }
      var proxy = this;
      var st = {
        url: resolved,
        real: null,
        state: 0,
        closed: false,
        binaryType: "blob",
        et: new OrigEventTarget(),
        onopen: null,
        onmessage: null,
        onerror: null,
        onclose: null
      };
      call(wmSet, wsState, proxy, st);

      function failWS() {
        if (st.closed) return;
        st.closed = true;
        st.state = 3;
        emitWS(proxy, st, "error", new OrigEvent("error"));
        emitWS(proxy, st, "close", new OrigCloseEvent("close", { code: 1006, reason: "", wasClean: false }));
      }

      call(promiseThen, gateRequest("websocket", "GET", resolved), function(allowed) {
        if (st.closed) return;
        if (!allowed) {
          failWS();
          return;
        }
        var real;
        try {
          real = hasProtocols ? new OrigWS(resolved, snapProtocols) : new OrigWS(resolved);
        } catch (_) {
          failWS();
          return;
        }
        if (st.binaryType !== "blob" && origWSBinaryTypeSet) {
          try { call(origWSBinaryTypeSet, real, st.binaryType); } catch (_) {}
        }
        st.real = real;
        call(etAdd, real, "open", function() {
          emitWS(proxy, st, "open", new OrigEvent("open"));
        });
        call(etAdd, real, "message", function(ev) {
          emitWS(proxy, st, "message", new OrigMessageEvent("message", {
            data: ev.data, origin: ev.origin, lastEventId: ev.lastEventId, ports: ev.ports
          }));
        });
        call(etAdd, real, "error", function() {
          emitWS(proxy, st, "error", new OrigEvent("error"));
        });
        call(etAdd, real, "close", function(ev) {
          st.closed = true;
          st.state = 3;
          emitWS(proxy, st, "close", new OrigCloseEvent("close", {
            code: ev.code, reason: ev.reason, wasClean: ev.wasClean
          }));
        });
      }, failWS);
    };

    var wsConsts = [["CONNECTING", 0], ["OPEN", 1], ["CLOSING", 2], ["CLOSED", 3]];
    for (var ci = 0; ci < wsConsts.length; ci++) {
      var ck = wsConsts[ci][0];
      var cv = wsConsts[ci][1];
      defineProperty(GatedWebSocket, ck, { value: cv, writable: false, configurable: false, enumerable: true });
      defineProperty(GatedWebSocket.prototype, ck, { value: cv, writable: false, configurable: false, enumerable: true });
    }
    defineProperty(GatedWebSocket.prototype, "url", {
      get: function() { var s = call(wmGet, wsState, this); return s ? s.url : ""; },
      configurable: false, enumerable: true
    });
    defineProperty(GatedWebSocket.prototype, "readyState", {
      get: function() {
        var s = call(wmGet, wsState, this);
        if (!s) return 3;
        return s.real && origWSReadyStateGet ? call(origWSReadyStateGet, s.real) : s.state;
      },
      configurable: false, enumerable: true
    });
    defineProperty(GatedWebSocket.prototype, "bufferedAmount", {
      get: function() {
        var s = call(wmGet, wsState, this);
        return s && s.real && origWSBufferedGet ? call(origWSBufferedGet, s.real) : 0;
      },
      configurable: false, enumerable: true
    });
    defineProperty(GatedWebSocket.prototype, "protocol", {
      get: function() {
        var s = call(wmGet, wsState, this);
        return s && s.real && origWSProtocolGet ? call(origWSProtocolGet, s.real) : "";
      },
      configurable: false, enumerable: true
    });
    defineProperty(GatedWebSocket.prototype, "extensions", {
      get: function() {
        var s = call(wmGet, wsState, this);
        return s && s.real && origWSExtensionsGet ? call(origWSExtensionsGet, s.real) : "";
      },
      configurable: false, enumerable: true
    });
    defineProperty(GatedWebSocket.prototype, "binaryType", {
      get: function() {
        var s = call(wmGet, wsState, this);
        if (!s) return "blob";
        return s.real && origWSBinaryTypeGet ? call(origWSBinaryTypeGet, s.real) : s.binaryType;
      },
      set: function(v) {
        var s = call(wmGet, wsState, this);
        if (!s) return;
        s.binaryType = "" + v;
        if (s.real && origWSBinaryTypeSet) {
          call(origWSBinaryTypeSet, s.real, s.binaryType);
        }
      },
      configurable: false, enumerable: true
    });
    var wsHandlers = ["onopen", "onmessage", "onerror", "onclose"];
    for (var hi = 0; hi < wsHandlers.length; hi++) {
      (function(name) {
        defineProperty(GatedWebSocket.prototype, name, {
          get: function() { var s = call(wmGet, wsState, this); return s ? s[name] : null; },
          set: function(fn) {
            var s = call(wmGet, wsState, this);
            if (s) s[name] = typeof fn === "function" ? fn : null;
          },
          configurable: false, enumerable: true
        });
      })(wsHandlers[hi]);
    }
    defineProperty(GatedWebSocket.prototype, "send", {
      value: function send(data) {
        var s = call(wmGet, wsState, this);
        if (!s || !s.real) {
          throw new OrigDOMException("Failed to execute 'send' on 'WebSocket': Still in CONNECTING state.", "InvalidStateError");
        }
        return call(origWSSend, s.real, data);
      },
      writable: false, configurable: false, enumerable: true
    });
    defineProperty(GatedWebSocket.prototype, "close", {
      value: function close(code, reason) {
        var s = call(wmGet, wsState, this);
        if (!s) return;
        if (s.real) {
          return apply(origWSClose, s.real, arguments);
        }
        if (!s.closed) {
          s.closed = true;
          s.state = 3;
          emitWS(this, s, "close", new OrigCloseEvent("close", {
            code: typeof code === "number" ? code : 1000,
            reason: reason !== undefined ? "" + reason : "",
            wasClean: true
          }));
        }
      },
      writable: false, configurable: false, enumerable: true
    });
    defineProperty(GatedWebSocket.prototype, "addEventListener", {
      value: function addEventListener() {
        var s = call(wmGet, wsState, this);
        if (s) return apply(etAdd, s.et, arguments);
      },
      writable: false, configurable: false, enumerable: true
    });
    defineProperty(GatedWebSocket.prototype, "removeEventListener", {
      value: function removeEventListener() {
        var s = call(wmGet, wsState, this);
        if (s) return apply(etRemove, s.et, arguments);
      },
      writable: false, configurable: false, enumerable: true
    });
    defineProperty(GatedWebSocket.prototype, "dispatchEvent", {
      value: function dispatchEvent(ev) {
        var s = call(wmGet, wsState, this);
        return s ? call(etDispatch, s.et, ev) : false;
      },
      writable: false, configurable: false, enumerable: true
    });
    lockGlobal("WebSocket", GatedWebSocket);
  }

  // 4. EventSource (async-gating proxy; GET http_request)
  var OrigES = G.EventSource;
  if (typeof OrigES === "function" && OrigES.prototype) {
    var origESClose = OrigES.prototype.close;
    var origESReadyStateGet = findGetter(OrigES.prototype, "readyState");
    var esState = new OrigWeakMap();

    function emitES(proxy, st, type, ev) {
      if (type === "open" || type === "message" || type === "error") {
        var handler = st["on" + type];
        if (typeof handler === "function") {
          try { call(handler, proxy, ev); } catch (_) {}
        }
      }
      try { call(etDispatch, st.et, ev); } catch (_) {}
    }

    function attachESType(proxy, st, real, type) {
      if (call(setHas, st.boundTypes, type)) return;
      call(setAdd, st.boundTypes, type);
      call(etAdd, real, type, function(ev) {
        if (type === "open" || type === "error") {
          emitES(proxy, st, type, new OrigEvent(type));
        } else {
          emitES(proxy, st, type, new OrigMessageEvent(type, {
            data: ev.data, origin: ev.origin, lastEventId: ev.lastEventId
          }));
        }
      });
    }

    var GatedEventSource = function EventSource(url, init) {
      if (!(this instanceof GatedEventSource)) {
        throw new OrigTypeError("Failed to construct 'EventSource': Please use the 'new' operator");
      }
      var resolved = resolveURL(url).href;
      var withCreds = !!(init && init.withCredentials);
      var proxy = this;
      var st = {
        url: resolved,
        withCredentials: withCreds,
        real: null,
        state: 0,
        closed: false,
        et: new OrigEventTarget(),
        types: new OrigSet(),
        boundTypes: new OrigSet(),
        onopen: null,
        onmessage: null,
        onerror: null
      };
      call(setAdd, st.types, "open");
      call(setAdd, st.types, "message");
      call(setAdd, st.types, "error");
      call(wmSet, esState, proxy, st);

      function failES() {
        if (st.closed) return;
        st.closed = true;
        st.state = 2;
        emitES(proxy, st, "error", new OrigEvent("error"));
      }

      call(promiseThen, gateRequest("http_request", "GET", resolved), function(allowed) {
        if (st.closed) return;
        if (!allowed) {
          failES();
          return;
        }
        var real;
        try {
          real = new OrigES(resolved, { withCredentials: withCreds });
        } catch (_) {
          failES();
          return;
        }
        st.real = real;
        call(setForEach, st.types, function(t) {
          attachESType(proxy, st, real, t);
        });
      }, failES);
    };

    var esConsts = [["CONNECTING", 0], ["OPEN", 1], ["CLOSED", 2]];
    for (var ei = 0; ei < esConsts.length; ei++) {
      var ek = esConsts[ei][0];
      var ev = esConsts[ei][1];
      defineProperty(GatedEventSource, ek, { value: ev, writable: false, configurable: false, enumerable: true });
      defineProperty(GatedEventSource.prototype, ek, { value: ev, writable: false, configurable: false, enumerable: true });
    }
    defineProperty(GatedEventSource.prototype, "url", {
      get: function() { var s = call(wmGet, esState, this); return s ? s.url : ""; },
      configurable: false, enumerable: true
    });
    defineProperty(GatedEventSource.prototype, "withCredentials", {
      get: function() { var s = call(wmGet, esState, this); return s ? s.withCredentials : false; },
      configurable: false, enumerable: true
    });
    defineProperty(GatedEventSource.prototype, "readyState", {
      get: function() {
        var s = call(wmGet, esState, this);
        if (!s) return 2;
        return s.real && origESReadyStateGet ? call(origESReadyStateGet, s.real) : s.state;
      },
      configurable: false, enumerable: true
    });
    var esHandlers = ["onopen", "onmessage", "onerror"];
    for (var ehi = 0; ehi < esHandlers.length; ehi++) {
      (function(name) {
        defineProperty(GatedEventSource.prototype, name, {
          get: function() { var s = call(wmGet, esState, this); return s ? s[name] : null; },
          set: function(fn) {
            var s = call(wmGet, esState, this);
            if (s) s[name] = typeof fn === "function" ? fn : null;
          },
          configurable: false, enumerable: true
        });
      })(esHandlers[ehi]);
    }
    defineProperty(GatedEventSource.prototype, "close", {
      value: function close() {
        var s = call(wmGet, esState, this);
        if (!s) return;
        s.closed = true;
        s.state = 2;
        if (s.real) {
          call(origESClose, s.real);
        }
      },
      writable: false, configurable: false, enumerable: true
    });
    defineProperty(GatedEventSource.prototype, "addEventListener", {
      value: function addEventListener(type) {
        var s = call(wmGet, esState, this);
        if (!s) return;
        var t = "" + type;
        call(setAdd, s.types, t);
        if (s.real) {
          attachESType(this, s, s.real, t);
        }
        return apply(etAdd, s.et, arguments);
      },
      writable: false, configurable: false, enumerable: true
    });
    defineProperty(GatedEventSource.prototype, "removeEventListener", {
      value: function removeEventListener() {
        var s = call(wmGet, esState, this);
        if (s) return apply(etRemove, s.et, arguments);
      },
      writable: false, configurable: false, enumerable: true
    });
    defineProperty(GatedEventSource.prototype, "dispatchEvent", {
      value: function dispatchEvent(ev) {
        var s = call(wmGet, esState, this);
        return s ? call(etDispatch, s.et, ev) : false;
      },
      writable: false, configurable: false, enumerable: true
    });
    lockGlobal("EventSource", GatedEventSource);
  }

  // 5. Cache.prototype.add and addAll (network-fetching CacheStorage methods).
  // Touch only the Cache interface constructor (never the G.caches getter).
  if (hasPropOnChain(G, "Cache") && typeof G.Cache === "function" && G.Cache.prototype) {
    var cacheProto = G.Cache.prototype;
    var origCacheAdd = cacheProto.add;
    var origCacheAddAll = cacheProto.addAll;
    if (typeof origCacheAdd === "function") {
      defineProperty(cacheProto, "add", {
        value: function add(request) {
          var selfCache = this;
          return new OrigPromise(function(resolve, reject) {
            var frozenReq;
            var urlStr;
            var methodStr;
            try {
              frozenReq = new OrigRequest(request);
              urlStr = "" + call(reqURLGet, frozenReq);
              methodStr = "" + call(reqMethodGet, frozenReq);
            } catch (err) {
              reject(err);
              return;
            }
            call(promiseThen, gateRequest("http_request", methodStr, urlStr), function(allowed) {
              if (!allowed) {
                reject(new OrigTypeError("Failed to fetch"));
                return;
              }
              try {
                call(promiseThen, call(origCacheAdd, selfCache, frozenReq), resolve, reject);
              } catch (err) {
                reject(err);
              }
            }, function() {
              reject(new OrigTypeError("Failed to fetch"));
            });
          });
        },
        writable: false, configurable: false, enumerable: true
      });
    }
    if (typeof origCacheAddAll === "function") {
      defineProperty(cacheProto, "addAll", {
        value: function addAll(requests) {
          var selfCache = this;
          return new OrigPromise(function(resolve, reject) {
            var frozen = [];
            try {
              if (requests == null) {
                throw new OrigTypeError("Failed to execute 'addAll' on 'Cache'");
              }
              for (var item of requests) {
                frozen[frozen.length] = new OrigRequest(item);
              }
            } catch (err) {
              reject(err);
              return;
            }
            if (frozen.length === 0) {
              try {
                call(promiseThen, call(origCacheAddAll, selfCache, frozen), resolve, reject);
              } catch (err) {
                reject(err);
              }
              return;
            }
            var remaining = frozen.length;
            var settled = false;
            for (var idx = 0; idx < frozen.length; idx++) {
              (function(req) {
                var u = "" + call(reqURLGet, req);
                var m = "" + call(reqMethodGet, req);
                call(promiseThen, gateRequest("http_request", m, u), function(allowed) {
                  if (settled) return;
                  if (!allowed) {
                    settled = true;
                    reject(new OrigTypeError("Failed to fetch"));
                    return;
                  }
                  remaining--;
                  if (remaining === 0) {
                    settled = true;
                    try {
                      call(promiseThen, call(origCacheAddAll, selfCache, frozen), resolve, reject);
                    } catch (err) {
                      reject(err);
                    }
                  }
                }, function() {
                  if (!settled) {
                    settled = true;
                    reject(new OrigTypeError("Failed to fetch"));
                  }
                });
              })(frozen[idx]);
            }
          });
        },
        writable: false, configurable: false, enumerable: true
      });
    }
  }

  // 6. navigator.sendBeacon (if exposed in this worker environment).
  // Do NOT invoke the G.navigator accessor getter during bootstrap on a
  // paused worker (like G.location, WorkerGlobalScope attribute getters may
  // block before worker script initialization). Patch WorkerNavigator.prototype
  // directly when present, and wrap an accessor-backed G.navigator lazily so
  // any own sendBeacon is still locked before first use.
  function makeGatedBeacon(origBeacon) {
    return function sendBeacon(url, data) {
      var nav = this;
      var hasData = arguments.length >= 2;
      var resolved;
      try {
        resolved = resolveURL(url).href;
      } catch (_) {
        return false;
      }
      call(promiseThen, gateRequest("http_request", "POST", resolved), function(allowed) {
        if (!allowed) return;
        try {
          if (hasData) {
            call(origBeacon, nav, resolved, data);
          } else {
            call(origBeacon, nav, resolved);
          }
        } catch (_) {}
      }, function() {});
      return true;
    };
  }

  function wrapBeaconOnObject(navObj) {
    if (!navObj || typeof navObj.sendBeacon !== "function") return;
    var existing = getOwnPropertyDescriptor(navObj, "sendBeacon");
    if (existing && !existing.configurable && !existing.writable) return;
    var gated = makeGatedBeacon(navObj.sendBeacon);
    var p = getPrototypeOf(navObj);
    while (p && p !== Object.prototype) {
      if (call(hasOwn, p, "sendBeacon")) {
        var pd = getOwnPropertyDescriptor(p, "sendBeacon");
        if (pd && pd.configurable) {
          defineProperty(p, "sendBeacon", {
            value: gated, writable: false, configurable: false, enumerable: !!pd.enumerable
          });
        }
      }
      p = getPrototypeOf(p);
    }
    defineProperty(navObj, "sendBeacon", {
      value: gated, writable: false, configurable: false, enumerable: true
    });
  }

  if (hasPropOnChain(G, "WorkerNavigator") && typeof G.WorkerNavigator === "function" &&
      G.WorkerNavigator.prototype && call(hasOwn, G.WorkerNavigator.prototype, "sendBeacon")) {
    var wnDesc = getOwnPropertyDescriptor(G.WorkerNavigator.prototype, "sendBeacon");
    if (wnDesc && typeof wnDesc.value === "function" && wnDesc.configurable) {
      defineProperty(G.WorkerNavigator.prototype, "sendBeacon", {
        value: makeGatedBeacon(wnDesc.value), writable: false, configurable: false, enumerable: !!wnDesc.enumerable
      });
    }
  }
  var navInfo = findDescriptor(G, "navigator");
  if (navInfo) {
    if (navInfo.desc.get && navInfo.desc.configurable) {
      var origNavGet = navInfo.desc.get;
      var navWrapped = false;
      var lazyNavGet = function navigator() {
        var navObj = call(origNavGet, this);
        if (!navWrapped && navObj) {
          navWrapped = true;
          try { wrapBeaconOnObject(navObj); } catch (_) {}
        }
        return navObj;
      };
      defineProperty(navInfo.owner, "navigator", {
        get: lazyNavGet, configurable: false, enumerable: !!navInfo.desc.enumerable
      });
    } else if (navInfo.desc.value && typeof navInfo.desc.value === "object") {
      wrapBeaconOnObject(navInfo.desc.value);
    }
  }

  // 7. Block synchronous / auxiliary network APIs fail-closed.
  // Use hasPropOnChain (hasOwnProperty) rather than G[apiName] so we never
  // trigger lazy attribute getters while the worker is paused.
  lockGlobal("importScripts", function importScripts() {
    throw new OrigTypeError("importScripts is blocked by network gate");
  });
  var blockedAPIs = ["WebSocketStream", "WebTransport", "RTCPeerConnection"];
  for (var bi = 0; bi < blockedAPIs.length; bi++) {
    (function(apiName) {
      if (hasPropOnChain(G, apiName)) {
        lockGlobal(apiName, function() {
          throw new OrigTypeError(apiName + " is blocked by network gate");
        });
      }
    })(blockedAPIs[bi]);
  }

  return "ok";
})`
