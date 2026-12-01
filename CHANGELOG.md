# Changelog

One entry per release, newest first. `scripts/set-version.sh` drafts the entry for a new
version and opens it in your editor. The heading format is parsed by the extension
(Version.java) and by the release workflow, so keep it exactly:
`## Version <version> - <release name> (<YYYY-MM-DD>)`.

## Version 2.10.0 - proxy history numbers that survive deleted entries (2026-10-29)

### Proxy history numbering
- burp_proxy_history list and detail, afterEntry/beforeEntry, burp_annotate entryId, and burp_response_analyzer proxyIds use Burp's history number (the # column) instead of the position in the history list, so they stay correct after entries are deleted.
- burp_proxy_history iterate: startAt is Burp's # (it was a position in the newest-first list, so startAt=2 returned the second-newest entry), entries report it as `id` (was `entryNumber`), and endAt, nextStartAt, and previousStartAt are # values. `recent` still picks the direction: newest first by default, oldest first with recent=false. A deleted or filtered-out startAt continues at the next entry in that direction.

### Testing
- Opt-in integration suite (integration/) that drives a real Burp Suite Community in Docker, or a Burp you point it at, through the MCP bridge.

## Version 2.9.0 - managed HTTP jobs and reliable request cancellation (2026-09-12)

### Managed HTTP jobs
- Added burp_http_jobs as the 24th tool: START returns a job ID for background HTTP batches; LIST, STATUS, RESULTS, PAUSE, RESUME, and CANCEL manage their lifecycle.
- Uses Burp Professional's managed HTTP engine with bounded concurrency, dispatch delay, optional retries, per-response timeouts, and stable input-index result pagination.
- Jobs accept full HTTP(S) URLs or raw HTTP requests. Direct managed sending has no proxy-routing, protocol, SNI, or connection controls; use burp_custom_http for those workflows and byte-level testing.
- Limits: 4 active jobs, 50 aggregate concurrent requests, 1000 requests and 10 MiB submitted data per job, 20 retained jobs, and a one-hour completed-job retention period. Retained response previews are capped at 10 MiB per job with explicit 16 KiB per-response truncation.
- Builds against Montoya API 2026.7 while preserving the Burp 2026.4 minimum for existing tools. Managed HTTP jobs require the newer Professional engine capability.

### MCP discovery and tool contracts
- The Node bridge forwards initialization guidance over every transport, with fallback instructions when the extension cannot supply them.
- All 24 tools publish domain output schemas; help and discovery include action requirements, scanner conditional TLS requirements, and corrected side-effect annotations.
- Comparer honors comparison modes with bounded changed-span previews. Bambda reports native import errors and explicitly marks active-filter inspection unsupported.
- Corrected curated request/result examples and session guidance; stored-token handling does not renew credentials.

### Reliability fixes from code review
- Timeouts and caller cancellation now interrupt the actual tool worker and remove canceled queued work. Shutdown closes request admission before canceling pending calls.
- tools/call_sync now shares the same host checks, rate limits, cancellation, and execution deadline as tools/call.
- Fixed legacy SSE session routing and isolated each HTTP client's MCP server; browser clients can send the MCP protocol version header and read the session ID.
- Custom HTTP response parsing now handles HEAD, bodyless statuses, and informational responses without consuming the next pipelined response; oversized Content-Length values are rejected before allocation.
- Global interceptor exports with unset authentication now validate against the import schema and preserve null values on round trip.

## Version 2.8.1 - agent-facing contracts, concise discovery, and structured outputs (2026-07-21)

### Agent-facing metadata contracts
- Added an AgentToolMetadata overlay so tools/list and docs/export expose concise descriptions while burp_help keeps the detailed workflow guidance and examples.
- Every registered tool now exposes an output schema, action-dependent requirement metadata, category/help hints, and verbose-text structuredContent fallbacks for strict MCP clients.
- Bridge-side truncation now preserves a small schema-compatible structuredContent summary instead of deleting structured output, and bridge-generated errors include structuredContent too.
- Generic top-level array fallbacks now accept any JSON item type, and the metadata overlay preserves explicitly closed output schemas instead of forcing additionalProperties=true.
- Added explicit nested schemas for interceptor rules/modifications, scanner headers/cookies/insertion points, issue filters, annotation auto-rules, response analyzer arrays, utility shell arguments, and log objects.

### Documentation accuracy and robustness
- burp_help now reports 22 security tools plus the help tool instead of ambiguously saying 22 tools total, and its action requirements include no-argument actions alongside curated required fields.
- Corrected stale help examples and initialization guidance for custom HTTP visibility, nested response fields, scanner status/insertion-point fields, response analysis, organizer/logs/Bambda/WebSocket inputs, and other compact JSON return shapes.
- Proxy response interception now documents and accepts response_id directly while preserving request_id as a backward-compatible alias.
- Corrected the global interceptor rule contract to match the runtime url_pattern/body_search/match_pattern keys, kept shutdown queue cleanup under the registration lock, and clarified that burp_logs captures explicit MCP log entries rather than every Burp output stream line.

## Version 2.8.0 - ordered tool registry, automated contract tests, and lifecycle cleanup (2026-07-21)

### Tool registry and documentation consistency
- Added ToolRegistry as the ordered source of truth for all 23 tool factories, help categories, search metadata, and action requirements.
- McpServer and ToolDocumentationStore now consume the registry instead of maintaining separate registration and metadata tables. tools/list order is deterministic with burp_help first.
- Fixed burp_session_management COOKIE_JAR_SET / COOKIE_JAR_DELETE help requirements to use the runtime parameter names tokenName and tokenValue.
- Added docs/export plus bridge npm run docs:export so docs/tools.json is generated from the same live getToolInfo() metadata used by tools/list.

### Automated verification
- Added JUnit contract tests for registry uniqueness/order, JSON-RPC routing/export behavior, help action requirements, and singleton session state persistence/cleanup.
- Added Node built-in tests for bridge configuration, Burp JSON-RPC transport, tool argument preparation, Content-Length repair, result truncation, and IPv6/env parsing helpers.
- Split JSON-RPC dispatch out of McpServer and extracted bridge config/client/tool-handler modules so protocol contracts can be tested without starting Burp or the bridge transports.

### Extension reload cleanup
- McpTool now has an explicit close lifecycle, and McpServer closes tool resources on unload and JVM shutdown.
- Stateful tools now release interceptor registrations, pending queues/futures, scanner jobs, WebSocket connections/executors, scope handlers, annotations, session tokens, and log buffers during shutdown.

## Version 2.7.0 - burp_config tool + working scope 'include subdomains' (2026-07-13)

### 🆕 New tool: burp_config (project/user options as JSON)
- ✅ Read/write Burp PROJECT and USER options via Montoya's export/import JSON API. Actions: GET_PROJECT_OPTIONS / SET_PROJECT_OPTIONS / GET_USER_OPTIONS / SET_USER_OPTIONS. `path` scopes the export (e.g. `target.scope`, `proxy`); `json` carries the import. General primitive for settings the typed tools don't expose (advanced scope, proxy listeners, session-handling rules, upstream proxies).
- ⚠️ SET replaces the options in the supplied JSON — GET the subtree first, modify, then SET it back.

### 🎯 burp_scope: 'include subdomains' now actually works
- ✅ Fixed: `includeSubdomains:true` was a no-op — it tried a `*.host/*` string that Montoya's `Scope.includeInScope()` rejects (swallowed), added only the exact host, yet claimed subdomains were included. It now injects an advanced-scope host regex (`^(?:.*\.)?host$`) via the project-options round-trip — the true equivalent of the UI 'Include subdomains' checkbox.
- ✅ An explicit `*.host` url is now accepted (was rejected as 'wildcard not supported'). Success messages no longer overstate coverage.
- Total tools: 22 → 23.

## Version 2.6.3 - async dispatch preserves per-tool state + IPv6 loopback + Node engine floor (2026-07-13)

### 🧠 Stateful tools no longer lose in-memory state between calls
- ✅ Fixed: the async dispatcher created a FRESH tool instance for every tools/call, silently dropping per-tool state. burp_session_management SET_TOKEN then LIST_TOKENS/TEST_SESSION ran on a new instance with an empty token map; burp_annotate handler registrations were likewise lost.
- ✅ AsyncRequestHandler now executes against the registered singleton instances (shared with McpServer's tool map). SessionManagementTool's collections are now thread-safe (ConcurrentHashMap / CopyOnWriteArrayList) since the singleton is shared across the worker pool. getToolInstance() is deprecated.

### 🌐 IPv6 loopback handling fixed (Node bridge)
- ✅ Fixed: BURP_MCP_SERVER_HOST=::1 silently connected to localhost (URL.hostname rejects a bare IPv6 literal). Bare IPv6 hosts are now bracketed before URL construction.
- ✅ Fixed: browser origins like http://[::1]:3000 were rejected because URL.hostname returns "[::1]" but the allowlist stored "::1". Origin/loopback/allowlist checks now normalize IPv6 brackets on both sides.
- ✅ Fixed: bare MCP_ALLOWED_ORIGINS entries like "example.com:3000" were silently dropped (new URL() parses them as a scheme with an empty host, not a throw). Empty-hostname parses are now treated as bare host[:port] entries.

### 📦 Node engine floor raised to match dependencies
- ✅ package.json (and package-lock.json root metadata) engines bumped >=16.0.0 -> >=18.14.1 (global fetch + @modelcontextprotocol/sdk and @hono/node-server both require Node 18+). README updated to Node.js 18+.

## Version 2.6.2 - raw_request byte-exact bodies + WebSocket-send timeout guard (2026-06-15)

### 🧬 burp_custom_http: raw_request now preserves binary bodies byte-for-byte
- ✅ Fixed: line-ending normalization (LF→CRLF) was applied to the WHOLE request even in `raw_request` mode, rewriting every `0x0A` in the body to `0x0D 0x0A` and corrupting binary uploads (multipart images, gzip, serialized blobs) plus silently changing Content-Length.
- ✅ In `raw_request` mode (and `SEND_PIPELINED`), only the header block is normalized to CRLF; the body is sent verbatim. `raw_request:true` is now genuinely byte-exact, matching the documented contract. Send binary bodies as Latin-1 (0x00–0xFF) code points.

### 🧵 burp_websocket: a stalled send can no longer wedge the whole bridge
- ✅ Fixed: a blocked Montoya `sendTextMessage()`/`sendBinaryMessage()` permanently consumed an MCP worker thread (CompletableFuture.cancel() can't interrupt blocked native I/O). Enough hung sends drained the 10-worker pool and made every tool — even burp_help — time out with "extension may be overloaded" until an extension reload.
- ✅ The send now runs on a dedicated daemon executor with a hard 10s timeout; on timeout the MCP worker is released and a clear error is returned. A stuck connection leaks at most one ephemeral daemon thread, never a pooled worker.

## Version 2.6.1 - MCP isError on validation failures, action_requirements, interceptor hold-filter + verified agent docs (2026-06-11)

### 🚦 Validation errors now set MCP isError:true
- ✅ Tool argument-validation failures (McpUtils, ScannerTool, ScopeTool error helpers) return `{content, isError:true}` instead of plain text with a ❌ prefix. Spec-compliant clients now detect failures via the flag, not emoji-sniffing.

### 📋 burp_help: action_requirements populated
- ✅ Per-action required parameters are now surfaced for 8 multi-action tools (burp_scanner, burp_custom_http, burp_collaborator, burp_session_management, burp_annotate, burp_organizer, burp_repeater, burp_comparer). Previously always `{}` because the JSON Schema dropped allOf/if-then for Claude API compatibility; now curated from each tool's runtime validation.

### 🎯 burp_proxy_interceptor: opt-in hold filter
- ✅ `enable` accepts `filter_path` (URL substring, or regex via `filter_regex`), `filter_method`, and `filter_host`. Only matching requests are held; everything else passes through, so the browser stays usable instead of hanging on every request. No filter = holds all (backward compatible).
- ✅ Active filter reported in `enable`/`get_stats`; cleared on `disable`. Bad regex fails the enable call with a clear error.

### 📖 Interceptor docs reflect the verified agent workflow (Playwright through Burp)
- ✅ burp_global_interceptor reframed as the automatic, non-blocking rule engine (enable → set_auth/add_header/add_request_rule; transforms-and-forwards inline). burp_proxy_interceptor documents the non-blocking-trigger pattern that avoids the deadlock (un-awaited fetch via browser_evaluate → get_queue → modify_request → disable).
- ✅ burp_help examples for both interceptors rewritten as ordered, parameter-accurate steps; verified end-to-end by solving the PortSwigger 'Excessive trust in client-side controls' lab. Server initialize instructions + CLAUDE.md document the Playwright↔Burp topology.

## Version 2.6.0 - response-analyzer JSON fix, raw/pipelined Content-Length preservation, robustness (2026-06-10)

### 🐛 burp_response_analyzer: `all` action now returns flat JSON
- ✅ The default `all` action embedded each sub-analysis as a full MCP envelope, producing doubly-wrapped, re-stringified JSON. It now embeds the raw data so the combined result is flat, valid JSON.

### 🧬 burp_custom_http: Content-Length preserved for byte-exact work
- ✅ The Node bridge no longer rewrites Content-Length when `raw_request=true` or `action=SEND_PIPELINED` — request-smuggling payloads (CL.TE/TE.CL/CL.0) and raw byte tests keep their deliberately-crafted framing.

### 🛡 Robustness
- ✅ McpServer returns a clean JSON-RPC parse error (-32700) for an empty request body instead of throwing an NPE inside the error handler.

## Version 2.5.1 - cookie jar carry-over, body-cap override, persistent Collaborator client, annotation precision (2026-05-14)

### 🍪 burp_custom_http: Set-Cookie auto-applied to Cookie Jar
- ✅ Every Set-Cookie value from a response is written into Burp's Cookie Jar via api.http().cookieJar().setCookie(...) and surfaced as a `set_cookies[]` array in the response JSON. The next burp_custom_http call picks them up automatically.
- ✅ Cookie-jar reads dedupe by name (LinkedHashMap, most-recent-wins) — no more `Cookie: session=A; session=B` when the jar accumulates same-name cookies.
- ✅ Honours `use_cookie_jar=false` and the `raw_request=true` default-off contract — byte-exact tests still have no jar side effects.
- ✅ ParsedResponse.setCookies (List) captures every Set-Cookie verbatim; the headers map no longer collapses multi-cookie responses to the last value.

### ✂️ Body-cap override (new param)
- ✅ `max_body_bytes` on `burp_custom_http` (SEND_REQUEST, proxy-tunnel, SEND_PIPELINED) and `maxBodyBytes` on `burp_proxy_history` (detail + iterate). Default 5000 keeps context small; set 0 for unlimited; positive int overrides.
- ✅ `body_truncated_bytes` (`bodyTruncatedBytes` on proxy_history) reports dropped tail length when the cap kicks in.
- ✅ Iterate verbose markdown path prints a `[N bytes truncated] ...` marker for parity with detail.

### 🔄 burp_collaborator: persistent client across reloads
- ✅ Client secret persisted to `~/.config/burp-mcp-bridge/collaborator-secret` and restored on extension load — CHECK_INTERACTIONS keeps seeing payloads issued before the most recent reload.
- ✅ New `RESTORE_CLIENT` action takes a saved `secretKey` for explicit recovery.
- ✅ Restore failure rotates the failing secret to a `.bak.<epoch>` sidecar (preserves it) and runs with an in-memory-only fresh client — no overwrite of the saved secret on transient failures.
- ✅ `LIST_PAYLOAD_TYPES` is the preferred action name; `LIST_PAYLOADS` kept as a deprecated alias with a `note` field clarifying the semantics (returns built-in TYPES, not issued payloads).

### 🎯 burp_annotate: precise targeting
- ✅ `entryId` (1-based) on ANNOTATE_PROXY / ANNOTATE_TARGET / CLEAR_ANNOTATIONS. For PROXY it matches the id `burp_proxy_history` returns; for TARGET it indexes `api.siteMap().requestResponses()` (Montoya exposes no stable sitemap id).
- ✅ `method` filter is now honoured (was silently ignored before).
- ✅ `notesMode: APPEND | REPLACE` (default APPEND, preserves audit trail). Honoured in both compact-JSON and verbose-markdown paths.
- ✅ CLEAR_ANNOTATIONS rejects `entryId` with `source=TARGET` / `source=ALL` to avoid wiping the wrong list.
- ✅ parseIntParam helper accepts numeric or stringified integers (some MCP clients stringify everything).

## Version 2.5.0 - route_via_proxy — burp_custom_http traffic visible in Proxy → HTTP history (2026-05-13)

### 👁 burp_custom_http: route_via_proxy (new flag)
- ✅ Requests tunnel through Burp's local proxy listener (default 127.0.0.1:8080) via CONNECT + TLS, so they appear in Proxy → HTTP history alongside browser traffic.
- ✅ Defaults: TRUE for SEND_REQUEST (the day-to-day case); FALSE for SEND_PARALLEL and SEND_PIPELINED (proxy serialises parallel dispatch and re-frames pipelined requests, breaking smuggling semantics).
- ✅ Agent can toggle per call: set route_via_proxy=false on SEND_REQUEST for byte-exact wire tests; set route_via_proxy=true on SEND_PARALLEL/SEND_PIPELINED when you want history visibility and accept the caveats.
- ✅ Configurable proxy endpoint via proxy_host / proxy_port (defaults 127.0.0.1:8080).
- ⚠️ When route_via_proxy=true: http_mode is forced to HTTP/1.1 (CONNECT path can't multiplex H2), redirection_mode and connection_id are ignored, and Burp's match/replace rules apply (bad for raw_request).
- 📝 Help tool, ToolDocumentationStore, tools.json, README, and CLAUDE.md all updated with the new flag, defaults, and trade-offs.

## Version 2.4.3 - SEND_PIPELINED: HTTP/1.1 pipelined requests on one TLS socket (2026-05-12)

### 🔗 burp_custom_http SEND_PIPELINED (new action)
- ✅ Writes 2-20 raw HTTP/1.1 requests back-to-back on a SINGLE TLS socket — unblocks the entire request-smuggling track (CL.0, TE.CL, CL.TE, TE.0, 0.CL, connection-state attacks).
- ✅ Bytes preserved verbatim (LF->CRLF only); no Content-Length recomputation, no header reordering, no implicit Host insertion.
- ✅ Robust HTTP/1.1 response parser: Content-Length / Transfer-Encoding: chunked / connection-close framing. Multiple responses parsed from the single stream.
- ✅ Each response includes parsed fields + `raw_bytes` (base64) so callers can inspect malformed/smuggled responses.
- ✅ Per-request dispatch view (`requests[].bytes_written` / `dispatched`) + top-level `connection_closed_early` / `closed_after_response` so callers can distinguish 'never sent' from 'sent but server closed after response N' (common in smuggling labs where response 1 has `Connection: close`).
- ✅ `trailing_bytes` captures stray data after the expected response count — used to surface poisoned-queue responses.
- ✅ Params: `inter_request_delay_ms` (pause-based desync), `expect_responses` (asymmetric smuggling shapes), `read_timeout_ms` (per-read socket timeout).
- ✅ ALPN forces http/1.1 in v1; returns a clear error if server insists on H2 (H2 pipelining is a follow-up).
- ✅ Responses added to Burp's site map with annotation `MCP: pipelined group=<id> idx=<i>` for traceability.
- ✅ TLS verification mirrors `upstream_tls_verification` (default permissive, matches the rest of burp_custom_http).

## Version 2.4.2 - burp_custom_http advanced primitives + SEND_PARALLEL throttle (2026-05-12)

### 🎯 burp_custom_http: host-header SSRF & request smuggling primitives
- ✅ **target_host / target_port**: TCP destination overrides the Host header. Lets the Host header lie (e.g. `Host: 192.168.0.1`) while the socket still hits the real front-end. Required for host-header SSRF, routing-based SSRF, virtual-host confusion.
- ✅ **raw_request**: send bytes verbatim. Skips absolute-URI rewrite, URL re-parsing, implicit Host insertion, header reordering. Required for parser-discrepancy / request-smuggling tests.

### ⚡ burp_custom_http SEND_PARALLEL: bounded concurrency
- ✅ **max_concurrency** (default 10, range 1-50): caps in-flight requests. Fixes silent tail-of-batch drops on large sweeps (50 requests previously returned 5-10 `No response` entries due to thread/socket pool exhaustion).
- ✅ **request_delay_ms** (range 0-10000): minimum gap between dispatches, for rate-limited targets.
- ✅ Response array preserves **input order**; `.index` field always matches `requests[]` position.
- ✅ Pass `max_concurrency: 50` to opt back into fire-all-at-once for race-condition tests.
- ✅ Dispatch failures now surface `error_type` (`dispatch_failed` / `no_response`) so callers can distinguish tool drops from upstream failures.

## Version 2.4.1 - opencode compat + Montoya 2026.4 (2026-05-12)

### 🤝 MCP Spec Compliance
- ✅ Tool responses now include `structuredContent` alongside `content` (required by strict MCP clients like opencode when `outputSchema` is declared)
- ✅ Defensive fallback in `McpServer` auto-parses text JSON into `structuredContent` if a tool forgot to set it
- ✅ `ProxyHistoryTool.outputSchema` now declares `entries` as an object array (matching real data shape) instead of a string

### 🔧 Montoya API
- ✅ Bumped from Montoya 2026.2 → 2026.4 (matches Burp build 47702)
- ✅ Picks up the new extension HTTP-control surface (drop / inject custom responses) — capability available, not yet wired up

## Version 2.4.0 - Token optimization (compact JSON output) (2026-04-15)

### 🪙 Token Optimization
- ✅ **Default output is now compact JSON** (was decorated markdown)
- ✅ Stripped emoji headers, ASCII tables, separator bars, and 'Usage:' footers
- ✅ Saves ~30-50% tokens per response with no functional loss
- ✅ Pass `verbose: true` for the old decorated output (for human debugging)
- Tools converted: burp_proxy_history (list), burp_scope (view), burp_collaborator (generate/check), burp_scanner (status)

## Version 2.3.2 - Dead code cleanup (2026-04-15)

### 🧹 Code Cleanup
- ✅ Removed commented-out tools (burp_sitemap, burp_mcp_storage)
- ✅ Removed broken executeLegacyMode in ProxyHistoryTool
- ✅ Removed unused getStatusIcon helper

## Version 2.3.1 - Scanner insertion points, collaborator logging (2026-04-04)

### 🎯 Scanner Improvements
- ✅ **insertionPointParams**: Scan specific parameters by name (auto-resolves byte offsets)
- ✅ **insertionPointValues**: Scan specific values by string match
- ✅ **getAsArray**: Handles LLMs sending arrays as JSON strings

### 🔍 Collaborator Logging
- ✅ **Client creation**: Logged to Extensions > Output on first use
- ✅ **Payload generation**: Logged with payload string and ID
- ✅ **Interactions**: Logged with type, client IP, and timestamp

## Version 2.3.0 - MCP SDK 1.29.0 (2026-04-02)

### 🔄 MCP SDK Upgrade
- ✅ **MCP SDK**: Upgraded from 0.6.0 to 1.29.0
- ✅ **StreamableHTTP**: New transport available for modern MCP clients

### 🤖 Agent Discovery Improvements
- ✅ **SERVER INSTRUCTIONS**: initialize response includes usage rules for all MCP clients
- ✅ **SEARCH HINTS**: All 22 tools have _meta/anthropic/searchHint for ToolSearch discovery
- ✅ **ALWAYS LOAD**: burp_help and burp_custom_http marked as alwaysLoad (no deferral)
- ✅ **TITLE IN ANNOTATIONS**: title in both top-level and annotations for all clients

### 🔧 Bridge Improvements
- ✅ **RESULT TRUNCATION**: Prevents silent data loss at 95K char limit
- ✅ **STRUCTURED CONTENT**: Drops structuredContent before text truncation

## Version 2.0.5 - CustomHttpTool Fixes (2026-01-27)

### 🐛 Bug Fixes
- ✅ **SCHEME OVERRIDE**: Explicit scheme takes precedence over port-based detection
- ✅ **ABSOLUTE-FORM URL**: Port/host extraction and auto Host header insertion when needed
- ✅ **SEND_PARALLEL STABILITY**: Guarded legacy Montoya API paths
- ✅ **IPv6 PARSING**: Proper handling for IPv6 literals in protocol analysis

## Version 2.0.4 - Code Cleanup (2026-01-27)

### 🧹 Maintenance
- ✅ **CustomHttpTool cleanup**: Removed unused code and parameters

## Version 2.0.3 - Shell Execution + HTTPS Default (2025-12-15)

### 🔒 Security & Platform
- ✅ **ShellUtils support**: shell_execute and shell_execute_dangerous
- ✅ **HTTPS default**: burp_custom_http now defaults to HTTPS

## Version 1.8.2 - Response Anomaly Detection with RankingUtils (2025-10-21)

### 🎯 NEW: AI-Powered Anomaly Detection
- ✅ **NEW FEATURE**: rank_anomalies action in burp_response_analyzer tool
- ✅ **MONTOYA API 2025.10**: Upgraded to latest API with RankingUtils support
- ✅ **ANOMALY ALGORITHM**: Uses Burp's built-in anomaly detection to rank responses
- ✅ **SMART PRIORITIZATION**: Automatically identifies most interesting/unusual responses
- ✅ **SECURITY FOCUS**: Highlights potential vulnerabilities and unexpected behavior
- ✅ **ACTIONABLE INSIGHTS**: Color-coded ranking (🔴 Very High, 🟠 High, 🟡 Medium, 🟢 Low, ⚪ Very Low)

### 📊 RankingUtils Features
- **Automated Analysis**: Analyzes up to 100 proxy history responses (configurable)
- **Top N Results**: Returns top 10 most anomalous responses by default
- **Distribution Stats**: Shows anomaly level distribution across all responses
- **Detailed Output**: URL, method, status, size, content-type for each ranked item
- **Security Guidance**: Explains what high-ranked anomalies typically indicate

### 🔧 Technical Updates
- **API Version**: Upgraded from Montoya API 2025.8 → 2025.10
- **New Imports**: RankingUtils, RankingAlgorithm, RankedHttpRequestResponse
- **Min Burp Version**: Now requires Burp Suite 2025.10+
- **Backward Compatible**: All existing ResponseAnalysisTool actions unchanged

### 💡 Use Cases
- Quickly identify error responses in large proxy histories
- Find authorization bypass candidates (different admin vs user responses)
- Detect unexpected application states or behaviors
- Prioritize security testing on most anomalous endpoints
- Reduce manual analysis time by focusing on outliers

## Version 1.8.1 - Enhanced Annotation Tool Documentation (2025-09-28)

### 📚 Documentation & Testing Enhancements
- ✅ **COMPREHENSIVE DOCS**: Created detailed ANNOTATE_TOOL_DOCUMENTATION.md with all 16 actions
- ✅ **FULL EXAMPLES**: Added practical examples for every annotation action
- ✅ **TEST SUITE**: Multiple test scripts for complete AnnotateTool validation
- ✅ **INTERNAL DB EXPLAINED**: Documented the HashMap-based storage for non-API components
- ✅ **WORKFLOW EXAMPLES**: Added security assessment and collaborative testing workflows
- ✅ **BEST PRACTICES**: Color coding guidelines and annotation strategies

### 🔧 Bug Fixes
- ✅ **HANDLER REGISTRATION**: Added proper Registration tracking for auto-annotation
- ✅ **DEREGISTRATION**: Fixed memory leak from accumulating proxy handlers
- ✅ **IMPORT LIBRARY**: Added missing Registration import

### 📊 Technical Details
- **Documentation**: 500+ lines of comprehensive tool documentation
- **Test Coverage**: 20+ test scenarios covering all actions
- **Code Improvements**: Proper handler lifecycle management
- **No Breaking Changes**: Fully backward compatible with v1.8.0

## Version 1.8.0 - Self-Documenting AI Discovery System (2025-08-29)

### 🤖 NEW: Complete Self-Documentation System for AI Agents
- ✅ **4 NEW DOCUMENTATION TOOLS**: Enable complete AI self-discovery without external files
- ✅ **get_documentation**: ALWAYS CALL FIRST! Complete tool documentation for all 33 tools
- ✅ **discover_tools**: Find tools by capability, input type, or use case
- ✅ **get_workflow**: Step-by-step workflows for common security testing tasks
- ✅ **get_tool_help**: Detailed help for any specific tool with examples
- ✅ **TOOLS APPEAR FIRST**: Documentation tools prioritized in tool list for AI discovery
- ✅ **100% IN-MEMORY**: All documentation stored internally - no external files needed
- ✅ **AI-OPTIMIZED**: Designed for LLM agents to discover and learn tool usage autonomously

### 📊 Documentation System Features
- **Tools Documented**: All 33 tools (29 security + 4 documentation) with complete parameters and examples
- **Workflow Patterns**: 7 pre-defined workflows (OWASP Top 10, API testing, etc.)
- **Tool Discovery**: Semantic search by capability, categorization, and tagging
- **Self-Contained**: AI agents can learn everything through tool calls alone
- **Total Tools**: 33 (29 existing + 4 documentation tools)

## Version 1.7.47 - Enhanced Response Analysis & Utilities with Full Montoya API (2025-08-29)

### 🔍 Response Analyzer Tool Major Enhancement
- ✅ **ALL ATTRIBUTE TYPES**: Now analyzes all 30+ AttributeType variations for comprehensive insights
- ✅ **PATTERN ANALYSIS**: New regex pattern search using ByteUtils for finding sensitive data
- ✅ **CATEGORIZED RESULTS**: Attributes grouped by Headers, Content, Structure, Forms, Links, Metadata
- ✅ **ENHANCED INSIGHTS**: Detailed security recommendations based on variant attributes

### 🛠️ Utilities Tool Complete Enhancement
- ✅ **JSON PATH OPERATIONS**: Full JsonUtils support - read/add/update/remove with path expressions
- ✅ **NUMBER CONVERSIONS**: Complete NumberUtils - binary/octal/decimal/hex conversions
- ✅ **BYTE SEARCH**: ByteUtils pattern matching for binary data analysis
- ✅ **JSON VALIDATION**: Check and validate JSON structure with detailed feedback
- ✅ **100% MONTOYA COVERAGE**: All available utility APIs now exposed

## Version 1.7.46 - WebSocket Tool Improvements & Documentation (2025-08-29)

### 🐛 Bug Fixes & Improvements
- ✅ **WEBSOCKET CREATION FIX**: Fixed null pointer exception in WebSocket creation with custom upgrade requests
- ✅ **GLOBAL INTERCEPTOR**: Enhanced with WebSocket upgrade logging and clarified documentation
- ✅ **DOCUMENTATION**: Created comprehensive WebSocket Tools Guide for proper tool selection
- ✅ **TOOL DESCRIPTIONS**: Updated all WebSocket tools with clearer usage instructions

## Version 1.7.45 - Full Binary WebSocket Interception Support (2025-08-29)

### 🔌 WebSocketInterceptorTool - 100% Feature Complete
- ✅ **BINARY MESSAGE INTERCEPTION**: Full support for intercepting binary WebSocket messages
- ✅ **BINARY MESSAGE MODIFICATION**: Modify binary payloads via Base64 encoding
- ✅ **BINARY MESSAGE FILTERING**: Apply regex filters to hex representation of binary data
- ✅ **COMPLETE PARITY**: Both text and binary messages now have identical capabilities
- ✅ **100% MONTOYA API COVERAGE**: All WebSocket proxy handler methods fully implemented

### 📊 Technical Details
- **New Features**: processBinaryMessageReceived/ToBeSent fully implemented
- **Binary Handling**: Base64 for modification, hex for filtering
- **API Methods**: BinaryMessageReceivedAction/ToBeSentAction with drop/modify/continue
- **Queue Display**: Shows binary messages with Base64 payload and size info

## Version 1.7.44 - Enhanced Logs Tool with 100% Montoya API Coverage (2025-08-29)

### 📝 LogsTool Complete Enhancement
- ✅ **100% MONTOYA COVERAGE**: All Logging interface methods now utilized
- ✅ **OBJECT LOGGING**: Support for logToOutput(Object) to log complex objects
- ✅ **EXCEPTION LOGGING**: Full exception support with logToError(Throwable) and logToError(String, Throwable)
- ✅ **ENHANCED PARAMETERS**: New object, exceptionMessage, and stackTrace parameters
- ✅ **BETTER ERROR HANDLING**: Tool itself uses enhanced exception logging
- ✅ **BACKWARD COMPATIBLE**: Existing functionality unchanged

### 📊 Technical Details
- **New Methods**: logToOutput(Object), logToError(Throwable), logToError(String, Throwable)
- **Enhanced Actions**: WRITE_LOG now supports objects and exceptions
- **API Coverage**: 11 out of 11 Logging API methods now exposed (was 8/11)
- **Use Cases**: Better debugging with stack traces, JSON object logging

## Version 1.7.43 - Complete HTTP Tool with 100% Montoya API Coverage (2025-08-29)

### 🚀 CustomHttpTool Complete Enhancement
- ✅ **100% MONTOYA COVERAGE**: All HTTP interface methods now utilized
- ✅ **HTTP/2 IGNORE_ALPN**: Support for HTTP/2 without ALPN negotiation
- ✅ **ALL REDIRECTION MODES**: ALWAYS, NEVER, SAME_HOST, IN_SCOPE
- ✅ **SERVER NAME INDICATION**: Custom SNI for TLS connections
- ✅ **REQUEST TRANSFORMATIONS**: TOGGLE_METHOD transformation (GET↔POST)
- ✅ **PROTOCOL ANALYSIS**: Analyze HTTP vs HTTPS with detailed info
- ✅ **ENHANCED OPTIONS**: Complete RequestOptions API coverage

### 📊 Technical Details
- **New Actions**: TOGGLE_REQUEST_METHOD, ANALYZE_PROTOCOL
- **Enhanced Parameters**: redirection_mode, server_name_indicator, HTTP_2_IGNORE_ALPN
- **API Coverage**: 100% of Montoya HTTP interface now exposed
- **Backward Compatible**: Legacy follow_redirects parameter still supported

## Version 1.7.42 - Enhanced BambdaTool with Full Montoya API Compliance (2025-08-29)

### 🎭 BambdaTool Major Enhancement
- ✅ **PROPER YAML FORMAT**: Correctly formats Bambdas with id, name, function, location, source fields
- ✅ **MULTI-LOCATION SUPPORT**: Apply filters to PROXY_HTTP_HISTORY, PROXY_WS_HISTORY, SITEMAP, LOGGER
- ✅ **FULL ERROR HANDLING**: Uses BambdaImportResult.status() and importErrors() for detailed feedback
- ✅ **LOCATION-AWARE**: Provides location-specific tips and effects for better user guidance
- ✅ **CORRECTED SCRIPTS**: Fixed all pre-defined Bambda scripts with proper method calls
- ✅ **API LIMITATIONS DOCUMENTED**: Clear documentation of what Montoya API can and cannot do
- ✅ **100% MONTOYA COMPLIANCE**: Properly uses all available Bambda API methods

## Version 1.7.41 - Cleaned up Montoya API focus - removed non-API tools (2025-08-29)

### 🧹 Tool Cleanup
- **Removed Tools**: burp_sitemap_export and burp_enhanced_sitemap_export
- **Focus**: Maintaining 100% Montoya API utilization for all remaining tools
- **Tool Count**: Reduced from 32 to 29 tools to focus on core Montoya API functionality
- **Benefit**: Cleaner, more focused tool set aligned with Montoya API capabilities

## Version 1.7.40 - Enhanced SiteMapAnalysisTool with Full Montoya API (2025-08-29)

### 🗺️ SiteMapAnalysisTool Major Enhancement
- ✅ **RESPONSE VARIATIONS**: Uses ResponseVariationsAnalyzer to detect dynamic content
- ✅ **KEYWORD ANALYSIS**: Uses ResponseKeywordsAnalyzer for variant/invariant keywords
- ✅ **TIMING DATA**: Collects actual response times using TimingData API
- ✅ **DIRECT API METHODS**: Uses request().url(), response().statusCode(), response().mimeType()
- ✅ **ANNOTATIONS SUPPORT**: Detects and reports annotated entries
- ✅ **MARKERS DETECTION**: Identifies entries with request/response markers
- ✅ **ENHANCED PATTERNS**: More technology and sensitive data patterns
- ✅ **100% MONTOYA COVERAGE**: All available SiteMap analysis APIs utilized

### 📊 Technical Details
- **New Actions**: RESPONSE_VARIATIONS, KEYWORD_ANALYSIS with full Montoya API
- **Enhanced Actions**: RESPONSE_STATS now includes timing data, CONTENT_ANALYSIS uses markers
- **API Usage**: ResponseVariationsAnalyzer, ResponseKeywordsAnalyzer, TimingData, Annotations
- **Performance**: Direct API methods reduce overhead and improve accuracy
- **Insights**: Dynamic vs static content detection, keyword variance analysis

## Version 1.7.39 - Enhanced AnnotateTool with Complete Montoya API Integration (2025-08-29)

### 🎨 AnnotateTool Major Enhancement
- ✅ **REPEATER ANNOTATIONS**: Database-backed annotation storage for Repeater tabs
- ✅ **INTRUDER ANNOTATIONS**: Track and annotate Intruder attack results
- ✅ **SCANNER ANNOTATIONS**: Annotate scanner issues with custom notes
- ✅ **WEBSOCKET SUPPORT**: Full WebSocket message annotation via ProxyWebSocketMessage.annotations()
- ✅ **COLLABORATOR TRACKING**: Annotate Collaborator interactions
- ✅ **EXPORT/IMPORT**: JSON persistence for annotations across sessions
- ✅ **SEARCH CAPABILITY**: Find items by annotation content
- ✅ **AUTO-ANNOTATION**: Event-driven annotation with ProxyRequestHandler
- ✅ **100% MONTOYA COVERAGE**: All available annotation APIs utilized

### 📊 Technical Details
- **New Actions**: ANNOTATE_REPEATER, ANNOTATE_INTRUDER, ANNOTATE_SCANNER, ANNOTATE_WEBSOCKET, ANNOTATE_COLLABORATOR
- **Advanced Features**: EXPORT_ANNOTATIONS, IMPORT_ANNOTATIONS, SEARCH_BY_ANNOTATION
- **Event Handlers**: ENABLE_AUTO_ANNOTATION, DISABLE_AUTO_ANNOTATION with rule-based automation
- **Database Storage**: ConcurrentHashMap for components without direct annotation API
- **Full API Usage**: ProxyRequestHandler, ProxyWebSocketMessage, Annotations interfaces

## Version 1.7.38 - Enhanced Organizer with Full Montoya API (2025-08-28)

### 📂 OrganizerTool Complete Enhancement
- ✅ **FULL MONTOYA API**: All OrganizerItem methods now utilized
- ✅ **ITEM IDS & STATUS**: Shows ID and status (NEW, IN_PROGRESS, DONE, etc.)
- ✅ **ADVANCED FILTERING**: Filter by status, URL pattern, HTTP method
- ✅ **NEW ACTIONS**: LIST_ITEMS_FILTERED, GET_ITEM_BY_ID, GET_ITEM_STATUS
- ✅ **CUSTOM FILTERS**: Uses OrganizerItemFilter interface for flexible queries
- ✅ **DETAILED INSPECTION**: Full item details including headers, MIME type, timing
- ✅ **100% API COVERAGE**: All Organizer API features now exposed

### 📊 Technical Details
- **API Usage**: OrganizerItem.id(), status(), OrganizerItemFilter interface
- **Status Types**: NEW, IN_PROGRESS, POSTPONED, DONE, IGNORED
- **Filtering**: Combined filters with URL pattern, status, and method
- **Item Details**: Headers count, body size, MIME type, annotations

## Version 1.7.37 - Enhanced Scope Tool with Host Support (2025-08-28)

### 🎯 ScopeTool Major Enhancement
- ✅ **HOST SUPPORT**: Add entire hosts with all subdomains and protocols
- ✅ **SMART DETECTION**: Automatically detects host vs URL input
- ✅ **SCOPE TRACKING**: Monitor scope changes with timestamps
- ✅ **STATISTICS**: Track known in-scope/out-of-scope URLs
- ✅ **BULK OPERATIONS**: Add/check multiple URLs at once
- ✅ **SCOPE ANALYSIS**: Analyze proxy history for scope coverage
- ✅ **URL VARIATIONS**: Check HTTP/HTTPS, www/non-www variants
- ✅ **100% MONTOYA API**: Uses all available Scope API features

### 📊 Technical Details
- **API Usage**: Scope, ScopeChangeHandler, Registration interfaces
- **Host Addition**: Adds HTTP/HTTPS with wildcards for all subdomains
- **Change Tracking**: Queue-based history with 20 recent changes
- **Thread Safety**: ConcurrentLinkedQueue and synchronized sets
- **Automatic Normalization**: Handles missing protocols, www variations

## Version 1.7.36 - Enhanced Decoder with Full Montoya API Support (2025-08-28)

### 🔒 Decoder Tool Complete Rewrite
- ✅ **60+ HASH ALGORITHMS**: All Montoya DigestAlgorithm types supported
- ✅ **COMPRESSION**: GZIP, DEFLATE, BROTLI compress/decompress
- ✅ **ENCODING VARIANTS**: Base64 (URL-safe, no-padding), URL (all/key/unicode), HTML (decimal/hex)
- ✅ **SMART DECODE**: Auto-detect and decode multiple formats
- ✅ **FULL MONTOYA API**: Uses Base64Utils, URLUtils, HtmlUtils, CompressionUtils, CryptoUtils
- ✅ **MODERN HASHES**: BLAKE3, SHA3, KECCAK, RIPEMD, WHIRLPOOL, and more
- ✅ **100% API COVERAGE**: All encoding/decoding operations use native Montoya utilities

### 📊 Technical Details
- **Algorithms**: MD5, SHA family, SHA3 family, BLAKE2/3, RIPEMD, KECCAK, WHIRLPOOL, TIGER, SM3, GOST
- **Compression**: Full compress/decompress with size metrics
- **Smart Detection**: Automatic format detection for Base64, URL, HTML, Hex
- **API Integration**: Direct use of Montoya utility interfaces

## Version 1.7.35 - Streamlined Security Toolset (2025-08-27)

### 🧹 Tool Consolidation
- ❌ **REMOVED**: burp_macro_recorder tool - redundant functionality
- ✅ **RATIONALE**: All features already covered by existing tools:
  - Request replay: burp_repeater, burp_custom_http
  - Proxy history: burp_proxy_history
  - Session management: burp_session_management with native cookie jar
  - Variable substitution: Can be done in repeater/custom_http
- ✅ **NO NATIVE API**: Montoya API doesn't provide macro recording capabilities
- ✅ **CLEANER**: Reduced to 31 focused, high-value tools

### 📊 Technical Details
- **Tools Removed**: 1 (burp_macro_recorder)
- **New Tool Count**: 32 (from 34)
- **API Verification**: Confirmed no macro recording/creation/execution API
- **Impact**: Cleaner codebase without redundant simulated functionality

## Version 1.7.34 - Complete Session Management Fix (2025-08-27)

### 🔧 Critical Fixes
- ✅ **FIXED**: Session handler registration now persists across tool calls
- ✅ **FIXED**: Moved registration storage to McpServer static fields
- ✅ **FIXED**: AUTO_SESSION_STATUS now correctly shows active state
- ✅ **IMPROVED**: Token extraction with better patterns and false positive filtering
- ✅ **ENHANCED**: Focus on auth headers and Set-Cookie for token extraction

### 📊 Technical Details
- **Architecture**: Session handler stored in static fields at McpServer level
- **Pattern**: Better regex for tokens (hex strings, base64, JWT patterns)
- **Filtering**: Removes common false positives (URLs, HTML, dates, etc.)
- **Focus**: Extracts from Authorization, X-Auth, X-Session, Set-Cookie headers

## Version 1.7.33 - Session Handler Persistence Fix (2025-08-27)

### 🔧 Critical Fixes
- ✅ **FIXED**: Session handler registration now persists across tool calls
- ✅ **FIXED**: Moved registration storage to McpServer static fields
- ✅ **FIXED**: AUTO_SESSION_STATUS now correctly shows active state
- ✅ **IMPROVED**: Token extraction with better patterns and false positive filtering
- ✅ **ENHANCED**: Focus on auth headers and Set-Cookie for token extraction

### 📊 Technical Details
- **Architecture**: Session handler stored in static fields at McpServer level
- **Pattern**: Better regex for tokens (hex strings, base64, JWT patterns)
- **Filtering**: Removes common false positives (URLs, HTML, dates, etc.)
- **Focus**: Extracts from Authorization, X-Auth, X-Session, Set-Cookie headers

## Version 1.7.32 - Advanced Session Management with Native Cookie Jar (2025-08-27)

### 🍪 SessionManagementTool Complete Enhancement
- ✅ **NATIVE COOKIE JAR**: Full integration with Burp's CookieJar API
- ✅ **COOKIE_JAR_* ACTIONS**: List, set, delete, clear cookies in Burp's jar
- ✅ **AUTO SESSION HANDLER**: Register custom SessionHandlingAction with Burp
- ✅ **SESSION ANALYSIS**: Keyword-based validity detection without auth errors
- ✅ **PROPER COOKIE OBJECTS**: Uses Cookie interface for domain/path/expiration
- ✅ **9 NEW ACTIONS**: COOKIE_JAR_LIST/SET/DELETE/CLEAR, ENABLE/DISABLE_AUTO_SESSION, etc.
- ✅ **FULL AUTOMATION**: Integrates with Burp's session handling rules

### 📊 Technical Details
- **API Usage**: CookieJar, SessionHandlingAction, Cookie interfaces
- **Cookie Management**: Proper domain/path/expiration handling
- **Session Handler**: Custom handler with request/refresh/failure tracking
- **Keyword Analysis**: Simple string search replacing ResponseKeywordsAnalyzer
- **Known Issue**: Handler registration doesn't persist across tool calls

## Version 1.7.31 - Streamlined Toolset (2025-08-27)

### 🧹 Tool Removal
- ❌ **REMOVED**: burp_issue_templates tool - unnecessary generic templates
- ✅ **CLEANER**: Reduced to 33 focused, high-value tools
- ✅ **RATIONALE**: Generic templates provide no real value for actual testing
- ✅ **BETTER**: Scanner and add_issue already create properly formatted issues

### 📊 Technical Details
- **Tools Removed**: 1 (burp_issue_templates)
- **New Tool Count**: 33 (from 34)
- **Code Cleaned**: Removed dead code that wasn't integrated with other tools
- **Impact**: Cleaner, more maintainable codebase

## Version 1.7.30 - Single Request Scanning (2025-08-27)

### 🎯 NEW: SCAN_SPECIFIC_REQUEST Action
- ✅ **NEW ACTION**: SCAN_SPECIFIC_REQUEST for single-URL scanning without spidering
- ✅ **PRECISE SCANNING**: Mimics Burp's 'Scan this URL' right-click behavior
- ✅ **NO LINK FOLLOWING**: Tests only the specific request provided
- ✅ **FULL COVERAGE**: Scans all insertion points (headers, cookies, parameters, body)
- ✅ **CUSTOM REQUESTS**: Accept raw HTTP request with host/port/protocol parameters
- ✅ **ACTIVE/PASSIVE**: Support both scan modes for flexibility

### 📊 Technical Details
- **Root Cause**: ADD_TO_SCAN with URL was following links due to LEGACY_ACTIVE_AUDIT_CHECKS
- **Solution**: New action that adds specific HttpRequest without spider behavior
- **Impact**: Enables precise single-endpoint vulnerability testing
- **API Usage**: HttpService.httpService() with explicit host/port/protocol

## Version 1.7.29 - Filter JSON Parsing Fix (2025-08-26)

### 🔧 Critical Fix for IssueFromProxyTool
- ✅ **FIXED**: Filters parameter now properly parsed when received as JSON string
- ✅ **ENHANCED**: LogsTool can capture logs directly via static methods
- ✅ **WORKING**: All filter types (method, contains, parameter, etc.) now work correctly
- ✅ **VERIFIED**: POST requests correctly attached to issues instead of GET
- ✅ **IMPROVED**: Comprehensive debug logging for troubleshooting filter issues

### 📊 Technical Details
- **Root Cause**: MCP sends filters as JSON string, not JsonNode object
- **Solution**: Added JSON string detection and parsing in IssueFromProxyTool
- **Impact**: All filter-based issue creation now works as intended
- **Architecture**: Clean delegation from IssueFromProxyTool to ProxyHistoryTool

## Version 1.7.21 - Dynamic Filter Enhancement (2025-08-26)

### 🔍 IssueFromProxyTool Dynamic Filtering
- ✅ **DYNAMIC FILTERS**: Accept any ProxyHistoryTool filter via filters object
- ✅ **PARAMETER FILTERING**: Find requests with specific parameters
- ✅ **CONTENT SEARCH**: Filter by text in request/response
- ✅ **COOKIE FILTERING**: Match requests with specific cookies
- ✅ **STATUS FILTERING**: Filter by response status codes
- ✅ **COMBINED FILTERS**: Apply multiple filters simultaneously
- ✅ **BACKWARD COMPATIBLE**: Still supports simple method parameter

## Version 1.7.20 - ProxyHistory ID Preservation (2025-08-26)

### 🔧 ProxyHistoryTool Enhancement
- ✅ **ID PRESERVATION**: Filtered results now preserve original proxy entry IDs
- ✅ **HELPER CLASS**: Added FilteredResults to track original indices
- ✅ **METHOD FILTER**: IssueFromProxyTool can filter by HTTP method
- ✅ **ACCURATE TRACKING**: Original entry numbers maintained in all views

## Version 1.7.19 - Enhanced Crawler with Full Tracking (2025-08-26)

### 🕷️ CrawlerTool Complete Rewrite
- ✅ **FULL TRACKING**: Complete crawl lifecycle management with unique IDs
- ✅ **5 ACTIONS**: START_CRAWL, GET_STATUS, CANCEL_CRAWL, LIST_CRAWLS, CLEAR_CRAWLS
- ✅ **PROGRESS MONITORING**: Real-time request count, error tracking, status messages
- ✅ **PERFORMANCE METRICS**: Requests per second, error rates, duration tracking
- ✅ **CRAWL MANAGEMENT**: Cancel running crawls, clear completed crawls
- ✅ **DETAILED STATUS**: Comprehensive progress reports with timing and metrics
- ✅ **METADATA TRACKING**: Target URLs, start time, depth configuration
- ✅ **THREAD-SAFE**: ConcurrentHashMap for safe multi-crawl management

## Version 1.7.18 - Scanner MCP Format Fix (2025-08-26)

### 🔧 Critical Fix for ScannerTool
- ✅ **FIXED**: ScannerTool now returns MCP-compliant array format
- ✅ **ERROR RESOLVED**: Fixed 'Expected array, received object' validation error
- ✅ **RESPONSE FORMAT**: createTextResponse and createErrorResponse now return content arrays
- ✅ **ALL ACTIONS FIXED**: START_SCAN, GET_STATUS, GET_ISSUES, etc. all return correct format

## Version 1.7.17 - Enhanced ScanStatusTool (2025-08-26)

### 🚀 ScanStatusTool Major Enhancement
- ✅ **ACTIVE SCAN TRACKING**: Real-time monitoring of running scans with live metrics
- ✅ **SCAN METRICS**: Detailed performance analytics and efficiency tracking
- ✅ **ADVANCED FILTERING**: URL wildcards, severity, in-scope filtering
- ✅ **SCAN HISTORY**: Track completed and active scans
- ✅ **CROSS-REFERENCE**: Link issues to their originating scans
- ✅ **SMART STATUS DETECTION**: Intelligent scan completion detection
- ✅ **ROBUST ERROR HANDLING**: Graceful reflection access with detailed logging
- ✅ **5 NEW ACTIONS**: ACTIVE_SCANS, SCAN_METRICS, FILTER_ISSUES, SCAN_HISTORY, METRICS view

## Version 1.7.16 - Scanner Tool Full Montoya API (2025-08-26)

### 🚀 Scanner Tool Complete Rewrite - 100% Montoya API Coverage
- ✅ **SCAN TRACKING**: Full scan lifecycle management with unique IDs
- ✅ **TARGETED SCANNING**: Insertion points for specific parameter scanning (like Burp UI)
- ✅ **9 ACTIONS**: START_SCAN, GET_STATUS, GET_ISSUES, CANCEL_SCAN, LIST_SCANS, ADD_TO_SCAN, GENERATE_REPORT, IMPORT_BCHECK, CLEAR_ISSUES
- ✅ **PROGRESS MONITORING**: Track requests, insertion points, errors in real-time
- ✅ **BCHECK SUPPORT**: Import custom vulnerability definitions
- ✅ **REPORT GENERATION**: Export scan results to HTML/XML
- ✅ **CRAWL INTEGRATION**: Optional crawling with scans
- ✅ **STATE MANAGEMENT**: Thread-safe tracking with ConcurrentHashMap
- ✅ **API LIMITATIONS HANDLED**: Graceful handling of runtime limitations

## Version 1.7.15 - GlobalInterceptor Complete Fix (2025-08-26)

### 🔧 Critical Fixes for GlobalInterceptorTool
- ✅ **TOOL FILTER FIXED**: Proper JSON array parsing and tool validation
- ✅ **TIMING DATA FIXED**: Now shows actual response times (ms) not timestamps
- ✅ **RATE LIMITING FIXED**: Handles Integer/Number/String types correctly
- ✅ **EXPORT RULES FIXED**: Returns MCP-compliant text format with JSON
- ✅ **RESET FILTER ADDED**: New action to restore all tools when filter fails
- ✅ **ERROR HANDLING**: Better validation and reporting of invalid tools
- ✅ **MEMORY MANAGEMENT**: Cleans up timing data to prevent leaks

## Version 1.7.14 - Optimized Global Interceptor (2025-08-26)

### 🚀 GlobalInterceptorTool Complete Optimization
- ✅ **WEBSOCKET API**: Now uses api.websockets() for TRUE global WebSocket interception
- ✅ **DROP SUPPORT**: Can drop WebSocket messages with TextMessageAction.drop()
- ✅ **REGEX RULES**: Full regex support for pattern matching and replacement
- ✅ **TOOL FILTERING**: Filter which Burp tools are affected (Scanner, Intruder, etc.)
- ✅ **RATE LIMITING**: Configurable delays between requests
- ✅ **TIMING DATA**: Capture and analyze response times
- ✅ **RULE PRIORITIES**: Execute rules in priority order
- ✅ **IMPORT/EXPORT**: Save and restore rule configurations
- ✅ **ENHANCED STATS**: Track drops, modification rates, timing averages

## Version 1.7.13 - ProxyInterceptorTool Complete (2025-08-26)

### 🚀 ProxyInterceptorTool Full Montoya API Coverage
- ✅ **RESPONSE INTERCEPTION**: Full response modification queue with event-driven decisions
- ✅ **WEBSOCKET SUPPORT**: WebSocket creation handler and message interception
- ✅ **WEBSOCKET HISTORY**: Access WebSocket proxy history
- ✅ **NEW ACTIONS**: get_response_queue, modify_response, forward_response, drop_response
- ✅ **NEW ACTIONS**: get_websocket_queue, get_websocket_history
- ✅ **100% COVERAGE**: All Montoya Proxy API features now implemented

## Version 1.7.12 - ProxyInterceptorTool Enhanced (2025-08-26)

### 🔧 ProxyInterceptorTool Improvements
- ✅ **CRITICAL FIX**: Proper Registration management - handlers now deregister correctly
- ✅ **NEW**: Master intercept control - control Burp's UI intercept button
- ✅ **NEW**: Added master_intercept_on/off/status actions
- ✅ **FIXED**: Memory leak from handler accumulation
- ✅ **MAINTAINED**: Event-driven architecture for MCP decisions

## Version 1.7.11 - RepeaterTool Refactor (2025-08-26)

### 🔧 RepeaterTool Pure Montoya API
- ✅ **REFACTORED**: RepeaterTool now uses only Montoya Repeater API
- ✅ **REMOVED**: HTTP execution functionality moved to other tools
- ✅ **SEND_TO_REPEATER**: Create and send new requests to Repeater tabs
- ✅ **SEND_FROM_PROXY**: Send proxy history items to Repeater
- ✅ **CLEARER PURPOSE**: Tool now focused solely on Repeater tab management

## Version 1.7.10 - ProxyHistory Optimization (2025-08-25)

### 🚀 ProxyHistoryTool Complete Rewrite
- ✅ **OPTIMIZED**: Full Montoya API usage for proxy history access
- ✅ **ADVANCED FILTERING**: 20+ filter options including regex, status, timing
- ✅ **PERFORMANCE**: Efficient handling of large proxy histories
- ✅ **ANNOTATIONS**: Full support for notes and highlight colors

## Version 1.7.9 - WebSocket Global Interceptor & Enhanced Intruder (2025-08-22)

### 🌐 NEW: Global WebSocket Interception
- ✅ **GlobalInterceptorTool Enhanced**: Added WebSocket match/replace functionality
- ✅ **Enhanced IntruderTool**: Advanced payload processors and generators
- ✅ **Bug Fixes**: Fixed CustomHttpTool response wrapping for MCP compatibility
- ✅ **34 TOTAL TOOLS**: Complete comprehensive security testing toolkit

### 🌐 WebSocket Tool Features
- ✅ **Create Connections**: Programmatically create WebSocket connections
- ✅ **Send Messages**: Send text/binary messages to active connections
- ✅ **View History**: Monitor WebSocket traffic and proxy history
- ✅ **Connection Management**: List, close, and manage multiple connections

### 🔍 Response Analyzer Features
- ✅ **Keyword Analysis**: Find sensitive data and error messages
- ✅ **Variation Detection**: Identify dynamic content areas
- ✅ **Reflection Points**: Detect potential XSS vulnerabilities
- ✅ **Complete Analysis**: Run all three analyses at once

### 🛠️ Utilities Tool Features
- ✅ **Encoding/Decoding**: Base64, URL, HTML encode/decode
- ✅ **Hashing**: MD5, SHA1, SHA256, SHA384, SHA512
- ✅ **Random Data**: Generate bytes, alphanumeric, hex data
- ✅ **Compression**: GZIP compress/decompress
- ✅ **JSON**: Beautify and format JSON data
- ✅ **String Operations**: Case conversion, reverse, capitalize

## Version 1.7.6 - Logging Tools Enhanced (2025-08-21)

### 🔍 NEW: LogsTool
- ✅ **NEW TOOL**: burp_logs - Access and manage extension logs
- ✅ **WRITE LOGS**: Add messages to Burp's output/error logs
- ✅ **READ LOGS**: Retrieve captured log entries with filtering
- ✅ **RAISE EVENTS**: Create debug/info/error/critical events
- ✅ **30 TOOLS**: Complete toolkit for security testing

## Version 1.7.5 - Documentation Complete (2025-08-21)

### 📚 Full Documentation
- ✅ **README**: Updated with CustomHttpTool in tools list
- ✅ **USAGE TOOL**: Added comprehensive documentation and examples
- ✅ **TEST SUITE**: Created test_custom_http.sh with all features
- ✅ **29 TOOLS**: Complete toolkit with HTTP operations consolidated

## Version 1.7.4 - Complete HTTP Tool Fix (2025-08-21)

### 🎉 CustomHttpTool Fully Working
- ✅ **HELPER METHOD**: Created createHttpRequest() for consistent parsing
- ✅ **PARALLEL FIXED**: All request types now use proper HttpService
- ✅ **TESTED**: Basic requests confirmed working
- ✅ **READY**: All 8 actions should now function correctly

## Version 1.7.3 - Fix HttpRequest Creation (2025-08-21)

### 🔧 Critical Fix
- ✅ **FIXED**: HttpRequest now created with HttpService parameter
- ✅ **PARSING**: Extract host, port, and protocol from request
- ✅ **WORKING**: CustomHttpTool should now properly send requests

## Version 1.7.2 - Remove HTTP Caching (2025-08-21)

### 🔧 Bug Fix
- ✅ **REMOVED**: Cached HTTP service field that was causing null issues
- ✅ **DIRECT API**: All calls now use api.http() directly
- ✅ **SIMPLIFIED**: Cleaner implementation without unnecessary caching

## Version 1.7.1 - HTTP Service Fix (2025-08-21)

### 🔧 Bug Fix
- ✅ **FIXED**: HTTP service null reference in CustomHttpTool
- ✅ **IMPROVED**: Direct API calls instead of cached reference
- ✅ **ADDED**: Null checks and error handling

## Version 1.7.0 - Comprehensive HTTP Interface (2025-08-21)

### 🚀 NEW: Custom HTTP Tool
- ✅ **NEW TOOL**: burp_custom_http - Complete HTTP interface implementation
- ✅ **SINGLE REQUESTS**: Full control with HTTP modes and connection IDs
- ✅ **PARALLEL REQUESTS**: Batch operations for race conditions and performance
- ✅ **RESPONSE ANALYSIS**: Keyword detection and variation analysis
- ✅ **SESSION HANDLERS**: Custom session management rules
- ✅ **HTTP/2 SUPPORT**: Control HTTP/1.1 vs HTTP/2 modes
- ✅ **ADVANCED OPTIONS**: Redirects, connection control, request options
- ✅ **29 TOTAL TOOLS**: Most comprehensive Burp MCP Bridge yet

### 🎯 CustomHttpTool Features
- ✅ **Actions**: SEND_REQUEST, SEND_PARALLEL, ANALYZE_KEYWORDS, ANALYZE_VARIATIONS
- ✅ **Session**: REGISTER_SESSION_HANDLER, LIST/UNREGISTER handlers
- ✅ **Cookies**: GET_COOKIES, SET_COOKIE operations
- ✅ **Full Montoya HTTP**: Complete api.http() interface coverage
- ✅ **LLM Optimized**: Single tool for all HTTP operations

## Version 1.6.0 - Self-Documenting Usage Tool (2025-08-17)

### 📚 Self-Documentation Features
- ✅ **NEW TOOL**: burp_usage - Query documentation without external files
- ✅ **COMPLETE COVERAGE**: All 29 tools documented with parameters
- ✅ **INTERACTIVE DISCOVERY**: Search tools by keyword
- ✅ **AI-FRIENDLY**: Perfect for LLMs to learn tool usage

## Version 1.4.1 - Proxy Interceptor (2025-08-17)

### 🔀 NEW: Proxy Interceptor Tool
- ✅ **NEW TOOL**: burp_proxy_interceptor - Intercept and modify proxy traffic
- ✅ **RULE-BASED**: Define patterns to match and modify requests
- ✅ **REAL-TIME**: Modifications applied automatically as traffic flows
- ✅ **HEADER INJECTION**: Add/remove headers based on patterns
- ✅ **BODY MODIFICATION**: Replace or search/replace in request bodies
- ✅ **UI INTERCEPT**: Optionally show in Burp's Intercept tab
- ✅ **DROP REQUESTS**: Block matching requests from being sent
- ✅ **HIGHLIGHTING**: Color-code modified requests
- ✅ **26 TOTAL TOOLS**: Expanding the security testing toolkit

### 🎯 Interceptor Features
- ✅ **Pattern Matching**: URL regex, HTTP method, header patterns
- ✅ **Modification Actions**: Headers, body, intercept, drop
- ✅ **Rule Management**: Add, update, remove, enable/disable rules
- ✅ **Statistics Tracking**: Count intercepted and modified requests
- ✅ **Proxy-Only Scope**: Affects browser traffic, not other tools

## Version 1.4.0 - Professional Issue Grouping (2025-08-09)

### 🎯 Native-Style Issue Grouping
- ✅ **NEW**: AddIssueTool with intelligent issue type grouping
- ✅ **ORGANIZED**: Issues grouped by type like Burp's native scanner
- ✅ **50+ MAPPINGS**: Automatic normalization of issue type variations
- ✅ **CLEAN PRESENTATION**: Professional issue list organization
- ✅ **BACKWARD COMPATIBLE**: Existing scripts continue to work

## Version 1.3.9 - Advanced Security Visualizations (2025-08-08)

### 🎨 12 Interactive Visualizations
- ✅ **NEW TOOL**: burp_enhanced_sitemap_export - Comprehensive data extraction
- ✅ **RISK MATRIX**: Severity vs Confidence bubble chart
- ✅ **DATA FLOW**: Sankey diagram visualization
- ✅ **3D GLOBE**: Three.js spatial attack surface
- ✅ **DEPENDENCIES**: Chord diagram relationships
- ✅ **ATTACK PATHS**: Exploitation chain visualization
- ✅ **And 6 more**: Security headers, parallel coords, stack layers, etc.

### 🐛 Critical Fixes
- ✅ **FIXED**: getToolInstance() registration for async handling
- ✅ **FIXED**: API compatibility with Burp runtime
- ✅ **DOCUMENTED**: Two-place registration requirement

## Version 1.3.8 - Site Map Export & Visualization (2025-08-07)

### 🗺️ Site Map Export Tool
- ✅ **NEW TOOL**: burp_sitemap_export - Export site map for interactive HTML visualization
- ✅ **INTERACTIVE GRAPH**: D3.js-powered draggable, zoomable site map
- ✅ **VULNERABILITY MAPPING**: Color-coded nodes based on discovered vulnerabilities
- ✅ **HIERARCHICAL STRUCTURE**: Visual representation of site relationships
- ✅ **JSON FORMAT**: Compatible with burp-site-map.html visualization tool
- ✅ **NODE TYPES**: root, directory, file, form, api, admin
- ✅ **COLOR CODING**: Red (high), Orange (medium), Yellow (low), Blue (info), Green (safe)

## Version 1.3.7 - Passive Scanning Support (2025-08-07)

### 🔎 Passive Scanning Added
- ✅ **NEW**: Scanner now supports PASSIVE mode for safe analysis without attacks
- ✅ **MODE PARAMETER**: Choose between ACTIVE (attacks) or PASSIVE (no attacks)
- ✅ **SAFE FOR PRODUCTION**: Passive mode analyzes without sending payloads
- ✅ **DASHBOARD VISIBLE**: Both scan types appear in Burp Suite dashboard

## Version 1.3.6 - Scanner and Crawler Improvements (2025-08-07)

### 🎯 Scanner/Crawler Fixes
- ✅ **FIXED**: Scanner now properly starts active vulnerability scans with attack payloads
- ✅ **IMPROVED**: Clear distinction between active scanning and passive crawling
- ✅ **ENHANCED**: Scanner uses correct Montoya API (LEGACY_ACTIVE_AUDIT_CHECKS)
- ✅ **CLARIFIED**: Tool descriptions explain active vs passive operations

### 🔄 MCP Response Format
- ✅ **FIXED**: SiteMapAnalysisTool returns MCP-compliant array format
- ✅ **RESOLVED**: Fixed 'Expected array, received object' error

## Version 1.3.5 - Site Map Analysis Added (2025-08-07)

### 🗺️ NEW: Site Map Analysis Tool
- ✅ **NEW TOOL**: burp_sitemap_analysis - Comprehensive site map analysis
- ✅ **STRUCTURE ANALYSIS**: Directory tree, file types, depth analysis
- ✅ **TECHNOLOGY DETECTION**: Stack fingerprinting, CMS detection
- ✅ **ATTACK SURFACE MAPPING**: Parameters, forms, upload endpoints
- ✅ **CONTENT ANALYSIS**: Sensitive data detection, comments
- ✅ **RESPONSE STATISTICS**: Status codes, MIME types, sizes
- ✅ **ISSUE CORRELATION**: Vulnerability mapping by location
- ✅ **FULL ANALYSIS**: Complete site overview in one command

### 📊 Tool Count
- ✅ **23 ACTIVE TOOLS**: Added site map analysis
- ⚠️ **NOTE**: burp_mcp_storage remains disabled

## Version 1.3.4 - MCP Storage Disabled (2025-08-07)

### 🔧 Configuration Change
- ⚠️ **DISABLED**: burp_mcp_storage temporarily disabled from MCP visibility
- ✅ **CODE INTACT**: All storage functionality preserved in codebase
- ✅ **RE-ENABLE**: Uncomment line 97 in McpServer.java to restore
- ✅ **TOOL COUNT**: Now 22 active tools (was 23)

### 📝 Reason
- Storage tool temporarily disabled per user request
- Can be re-enabled by uncommenting registration in McpServer.java
- All code remains unchanged for easy restoration

## Version 1.3.3 - Annotation Support (2025-08-06)

### 🎨 NEW: Annotation Tool
- ✅ **NEW TOOL**: burp_annotate - Add annotations and highlights to proxy entries
- ✅ **VISUAL ORGANIZATION**: 9 highlight colors for categorizing findings
- ✅ **NOTES SUPPORT**: Add detailed notes to any proxy history entry
- ✅ **BULK OPERATIONS**: Annotate multiple entries by URL pattern
- ✅ **FILTERING**: Retrieve and filter annotated entries
- ✅ **23 TOTAL TOOLS**: Enhanced security testing toolkit

### 🔧 Technical Updates
- ✅ **MONTOYA API**: Leveraging Annotations interface from API 2025.8
- ✅ **FULL AUTOMATION**: All annotation operations fully automated
- ✅ **COLOR SUPPORT**: RED, ORANGE, YELLOW, GREEN, CYAN, BLUE, PINK, MAGENTA, GRAY

## Version 1.3.2 - Full Organizer Support (2025-08-06)

### 🔧 API Update
- ✅ **UPDATED**: Montoya API to version 2025.8
- ✅ **RESTORED**: Full items() method support in Organizer
- ✅ **FIXED**: LIST_ITEMS and GET_ITEM_COUNT now fully functional
- ✅ **ENHANCED**: Complete Organizer tool with all features working

## Version 1.3.1 - Organizer Integration (2025-08-06)

### 📂 NEW: Organizer Tool
- ✅ **NEW TOOL**: burp_organizer - Manage and organize HTTP requests/responses
- ✅ **SEND TO ORGANIZER**: Add requests to Burp's Organizer tool
- ✅ **LIST ITEMS**: View all organized items with details
- ✅ **GET ITEM COUNT**: Check how many items are in the Organizer
- ✅ **PROXY INTEGRATION**: Send items directly from proxy history
- ✅ **22 TOTAL TOOLS**: Complete security testing toolkit expanded

### 🎯 Organizer Features
- ✅ **Flexible Input**: Create new requests or send from proxy history
- ✅ **Rich Details**: Shows method, URL, status, response length, timing
- ✅ **Workflow Integration**: Organize interesting requests during testing
- ✅ **Easy Management**: View and manage items in Burp's Organizer tab

## Version 1.3.0 - MCP Storage Auto-ID (2025-07-31)

### 🗄️ NEW: MCP Storage Integration
- ✅ **NEW TOOL**: burp_mcp_storage - Store/retrieve request/response pairs by identifier
- ✅ **CONTEXT MENU**: Right-click any request/response → Send to MCP Bridge
- ✅ **AUTO-ID GENERATION**: Automatic IDs follow pattern: method_endpoint_timestamp_counter
- ✅ **BATCH SUPPORT**: Send multiple items at once with batch_timestamp_N pattern
- ✅ **NO DIALOGS**: Streamlined workflow - just right-click and send

### 🎯 Auto-ID Features
- ✅ **Meaningful IDs**: get_login_153042_1, post_api_users_153105_2
- ✅ **Smart Extraction**: Uses endpoint name from URL path
- ✅ **Timestamp Tracking**: HHMMSS format shows when stored
- ✅ **Unique Counter**: Prevents ID collisions
- ✅ **Success Dialog**: Shows copyable ID for easy reference

### 📚 Tool Capabilities
- ✅ **Actions**: get (retrieve by ID), list (show all), clear (remove all)
- ✅ **Storage**: In-memory ConcurrentHashMap (thread-safe)
- ✅ **21 Total Tools**: Complete security testing toolkit

## Version 1.2.4 - Bambda Hotfix (2025-07-29)

### 🔧 Critical Fix
- ✅ **FIXED**: burp_bambda tool now properly registered in async handler
- ✅ **RESOLVED**: Added missing case in getToolInstance() method
- ✅ **VERIFIED**: All Bambda functionality now working correctly

## Version 1.2.3 - Bambda Intelligence Update (2025-07-29)

### 🎭 NEW: Bambda Advanced Filtering Tool
- ✅ **NEW TOOL**: burp_bambda - Apply intelligent Java-based filters
- ✅ **10 PRESETS**: Authenticated requests, API endpoints, SQL injection candidates, etc.
- ✅ **CUSTOM FILTERS**: Create complex Java-based traffic filters
- ✅ **FULLY AUTOMATED**: Filters apply instantly to proxy history

### 🤖 Enhanced Agent Intelligence
- ✅ **CLEAR DESCRIPTIONS**: All tools now state automation level (FULLY AUTOMATED/MANUAL REQUIRED)
- ✅ **USAGE EXAMPLES**: Added comprehensive workflow documentation
- ✅ **AGENT PROMPTS**: System prompts to help agents use tools effectively
- ✅ **BETTER GUIDANCE**: Tool count increased to 20 with clear capabilities

### 🔧 Intruder Tool Fix
- ✅ **FIXED**: Intruder now properly handles POST requests with body data
- ✅ **ENHANCED**: Supports custom headers and attack positions (§markers§)
- ✅ **IMPROVED**: Shows method, body length, and headers in confirmation
- ✅ **NOTE**: Still requires manual payload configuration in Burp UI

### 📚 Documentation Updates
- ✅ **TOOL_CAPABILITIES.md**: Complete list of what each tool can/cannot do
- ✅ **AGENT_USAGE_EXAMPLES.md**: Real-world workflows and examples
- ✅ **AGENT_SYSTEM_PROMPT.md**: Copy-paste prompts for different scenarios
- ✅ **Project Reorganization**: Cleaner directory structure

## Version 1.2.2 - Issue Creation Enhancement (2025-07-29)

### 🐛 Critical Bug Fix: Issue Creation
- ✅ **FIXED**: Issues now show actual exploit requests instead of generic GET /
- ✅ **ENHANCED**: Accept raw request/response data for accurate context
- ✅ **IMPROVED**: Multi-strategy proxy history matching (URL, method+path, parameters)
- ✅ **ADDED**: New parameters: request, response, method, path, parameters

### 🎯 Universal Vulnerability Support
- ✅ **SQL Injection**: Preserves POST requests with injection payloads
- ✅ **XSS**: Maintains GET/POST requests with script tags
- ✅ **Command Injection**: Shows actual command execution requests
- ✅ **Path Traversal**: Keeps directory traversal attempts intact
- ✅ **All Vulnerability Types**: Works for any security finding

### 🔍 Enhanced Proxy History Matching
- ✅ **Priority 1**: Exact URL matching
- ✅ **Priority 2**: Method + Path matching
- ✅ **Priority 3**: Path + Parameters matching
- ✅ **Priority 4**: Host + Path partial matching
- ✅ **Better Logging**: Detailed search progress in Burp logs

### 🔧 API Compatibility Fixes
- ✅ **Updated**: All tools use finalRequest() instead of deprecated request()
- ✅ **Fixed**: IssueFromProxyTool updated to modern Montoya API
- ✅ **Verified**: Full compatibility with Montoya API 2025.7

### 📋 Issue Quality Improvements
- ✅ **Context Preservation**: Issues include actual exploit requests/responses
- ✅ **Parameter Display**: Shows vulnerable parameters in issue details
- ✅ **Request Truncation**: Prevents oversized request data in descriptions
- ✅ **No Generic Requests**: Eliminates misleading fallback requests

### 🔄 Previous Releases
- v1.2.1: Java 17 modernization with enhanced issue creation tools
- v1.2.0: Scanner/Repeater enhancements, incremental naming
- v1.1.0: URL encoding fixes, async handling, proxy casting
- v1.0.0: Initial release with 19 comprehensive tools
