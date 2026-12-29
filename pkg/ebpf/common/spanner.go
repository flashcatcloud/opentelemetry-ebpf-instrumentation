// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon // import "go.opentelemetry.io/obi/pkg/ebpf/common"

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"github.com/hashicorp/golang-lru/v2/expirable"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/internal/largebuf"
	"go.opentelemetry.io/obi/pkg/internal/sqlprune"
)

func HTTPRequestTraceToSpan(parseCtx *EBPFParseContext, trace *HTTPRequestTrace) request.Span {
	// From C, assuming 0-ended strings
	method := cstr(trace.Method[:])
	path := cstr(trace.Path[:])
	rawQuery := cstr(trace.RawQuery[:])
	pattern := cstr(trace.Pattern[:])
	scheme := cstr(trace.Scheme[:])
	origHost := cstr(trace.Host[:])

	var jsonRPC *request.JSONRPC
	var subType int
	if trace.IsJsonrpc {
		jsonRPC = &request.JSONRPC{
			Method:  pattern,
			Version: request.JSONRPCVersionV1,
			// net/rpc's readRequestHeader parsed a `Service.Method` header.
			ServiceQualified: true,
		}
		pattern = path
		subType = request.HTTPSubtypeJSONRPC
	}

	if pattern != "" {
		pattern = stripPattern(pattern)
		if pattern == "/" {
			pattern = ""
		}
	}

	peer := ""
	hostname := ""
	hostPort := 0

	if trace.Conn.S_port != 0 || trace.Conn.D_port != 0 {
		peer, hostname = (*BPFConnInfo)(unsafe.Pointer(&trace.Conn)).reqHostInfo()

		hostPort = int(trace.Conn.D_port)
	}

	schemeHost := ""
	if scheme != "" || origHost != "" {
		schemeHost = strings.Join([]string{scheme, origHost}, request.SchemeHostSeparator)
	}

	fullPath := path
	if rawQuery != "" {
		fullPath = path + "?" + rawQuery
	}

	span := request.Span{
		Type:           request.EventType(trace.Type),
		Method:         method,
		Path:           path,
		FullPath:       fullPath,
		Route:          pattern,
		Peer:           peer,
		PeerPort:       int(trace.Conn.S_port),
		Host:           hostname,
		HostPort:       hostPort,
		ContentLength:  trace.ContentLength,
		ResponseLength: trace.ResponseLength,
		RequestStart:   int64(trace.GoStartMonotimeNs),
		Start:          int64(trace.StartMonotimeNs),
		End:            int64(trace.EndMonotimeNs),
		Status:         int(trace.Status),
		ProtoVersion:   request.HTTPProtoVersion(int(trace.ProtoMajor), int(trace.ProtoMinor)),
		TraceID:        trace.Tp.TraceId,
		SpanID:         trace.Tp.SpanId,
		ParentSpanID:   trace.Tp.ParentId,
		TraceFlags:     trace.Tp.Flags,
		Pid: request.PidInfo{
			HostPID:   app.PID(trace.Pid.HostPid),
			UserPID:   app.PID(trace.Pid.UserPid),
			Namespace: trace.Pid.Ns,
		},
		Statement: schemeHost,
		JSONRPC:   jsonRPC,
		SubType:   subType,
	}

	if parseCtx != nil && parseCtx.payloadExtraction.Enabled() && (!span.IsClientSpan() || !parseCtx.defersGoHTTPClientRequests()) {
		span = enrichedGoHTTPSpan(parseCtx, trace.Conn, &span)
	}

	return span
}

func enrichedGoHTTPSpan(parseCtx *EBPFParseContext, conn BpfConnectionInfoT, span *request.Span) request.Span {
	if req, requestBuffer, ok := parseGoRequestLargeBuffer(parseCtx, conn, span); ok {
		resp := &http.Response{Header: http.Header{}}

		hasResponse := false
		b, ok := extractTCPLargeBuffer(parseCtx, span.TraceID, span.SpanID, packetTypeResponse, directionByPacketType(packetTypeResponse, span.IsClientSpan()), conn, ProtocolTypeHTTP)
		if !ok {
			// try empty trace and span IDs which is normal for HTTP 1.1
			b, ok = extractTCPLargeBuffer(parseCtx, [16]byte{}, [8]byte{}, packetTypeResponse, directionByPacketType(packetTypeResponse, span.IsClientSpan()), conn, ProtocolTypeHTTP)
		}
		if ok {
			if looksLikeHTTP1Response(b) {
				var err error
				resp, err = httpSafeParseResponse(b, req)
				if err != nil {
					slog.Debug("error while parsing http request or response, falling back to manual HTTP info parsing", "respErr", err)
				} else {
					hasResponse = true
				}
			} else {
				r2, ok := parseHTTP2Response(b, req, span)

				if ok {
					resp = r2
					hasResponse = true
				}
			}
		}

		if !hasResponse || req == nil || resp == nil {
			return *span
		}

		defer req.Body.Close()
		defer resp.Body.Close()

		if req.ContentLength > 0 {
			recoverRequestBody(req, requestBuffer)
		}

		return postProcessHTTPSpan(parseCtx, span, req, resp)
	}

	return *span
}

func deferredGoHTTPClientRequestHandler(parseCtx *EBPFParseContext) func(pendingGoHTTPClientKey, *pendingGoHTTPClientRequest) {
	return func(_ pendingGoHTTPClientKey, pending *pendingGoHTTPClientRequest) {
		if pending == nil || !pending.emitted.CompareAndSwap(false, true) ||
			parseCtx.discardPendingGoHTTPClients.Load() {
			return
		}

		span := HTTPRequestTraceToSpan(parseCtx, &pending.trace)
		span = enrichedGoHTTPSpan(parseCtx, pending.trace.Conn, &span)
		parseCtx.emitExtraSpans(span)
	}
}

func parseGoRequestLargeBuffer(
	parseCtx *EBPFParseContext,
	conn BpfConnectionInfoT,
	span *request.Span,
) (*http.Request, *largebuf.LargeBuffer, bool) {
	sortConnectionInfo(&conn)

	buffer, ok := extractTCPLargeBuffer(parseCtx, span.TraceID, span.SpanID, packetTypeRequest,
		directionByPacketType(packetTypeRequest, span.IsClientSpan()), conn, ProtocolTypeHTTP)
	if !ok {
		// try empty trace and span IDs which is normal for HTTP 1.1
		buffer, ok = extractTCPLargeBuffer(parseCtx, [16]byte{}, [8]byte{}, packetTypeRequest,
			directionByPacketType(packetTypeRequest, span.IsClientSpan()), conn, ProtocolTypeHTTP)
	}

	if !ok {
		return nil, nil, false
	}

	if looksLikeHTTP1Request(buffer) {
		reqReader := buffer.NewReader()
		req, err := http.ReadRequest(bufio.NewReader(&reqReader))
		if err != nil {
			slog.Debug("error parsing HTTP request from large buffer for enrichment", "error", err)
			return nil, buffer, false
		}
		return req, buffer, true
	}

	if req, ok := parseHTTP2Request(buffer, span); ok {
		return req, buffer, true
	}

	return nil, buffer, false
}

func goHTTPClientConnectionKey(conn BpfConnectionInfoT, traceID [16]uint8, spanID [8]uint8) pendingGoHTTPClientKey {
	key := pendingGoHTTPClientKey{
		traceID: traceID,
		spanID:  spanID,
		conn:    conn,
	}
	sortConnectionInfo(&key.conn)
	return key
}

func (ctx *EBPFParseContext) goClientPayloadExtractionEnabled(cfg *config.EBPFTracer) bool {
	return cfg != nil && ctx.emitSpans != nil &&
		cfg.BufferSizes.HTTP > 0 &&
		cfg.GoHTTPClientBufferTimeout > 0 &&
		cfg.MaxTransactionTime > 0 &&
		cfg.PayloadExtraction.HTTP.ClientEnabled()
}

func (ctx *EBPFParseContext) defersGoHTTPClientRequests() bool {
	// this value is set in NewEBPFParseContext if goClientPayloadExtractionEnabled was
	// successfully called on the config. We use this as a check where the config is not
	// present.
	return ctx.goHTTPClientMaxPendingTime > 0
}

func (ctx *EBPFParseContext) deferGoHTTPClientRequest(trace *HTTPRequestTrace) bool {
	if trace == nil || ctx.pendingGoHTTPClientRequests == nil ||
		ctx.discardPendingGoHTTPClients.Load() {
		return false
	}

	key := goHTTPClientConnectionKey(trace.Conn, trace.Tp.TraceId, trace.Tp.SpanId)
	direction := directionByPacketType(packetTypeRequest, true)

	switch {
	case containsTCPLargeBuffer(
		ctx,
		trace.Tp.TraceId,
		trace.Tp.SpanId,
		packetTypeRequest,
		direction,
		key.conn,
		ProtocolTypeHTTP,
	):
		// Retain the complete span identity for correlated buffers.

	case containsTCPLargeBuffer(
		ctx,
		[16]uint8{},
		[8]uint8{},
		packetTypeRequest,
		direction,
		key.conn,
		ProtocolTypeHTTP,
	):
		// Fall back to connection reuse for HTTP/1 buffers without trace context.
		key.traceID = [16]uint8{}
		key.spanID = [8]uint8{}

	default:
		return false
	}

	// This flushes a previous uncorrelated HTTP/1 request on connection reuse.
	// Correlated requests remain independent through their span IDs.
	if ctx.pendingGoHTTPClientRequests.Contains(key) {
		ctx.pendingGoHTTPClientRequests.Remove(key)
		return false
	}

	ctx.pendingGoHTTPClientRequests.Add(key, &pendingGoHTTPClientRequest{
		trace:     *trace,
		createdAt: time.Now(),
	})
	return true
}

func (ctx *EBPFParseContext) refreshPendingGoHTTPClientRequest(conn BpfConnectionInfoT, traceID [16]uint8, spanID [8]uint8) {
	if ctx.pendingGoHTTPClientRequests == nil || ctx.discardPendingGoHTTPClients.Load() {
		return
	}

	key := goHTTPClientConnectionKey(conn, traceID, spanID)
	pending, ok := ctx.pendingGoHTTPClientRequests.Get(key)
	if !ok || pending == nil || pending.emitted.Load() {
		return
	}

	if time.Since(pending.createdAt) >= ctx.goHTTPClientMaxPendingTime {
		ctx.pendingGoHTTPClientRequests.Remove(key)
		return
	}

	ctx.pendingGoHTTPClientRequests.Add(key, pending)
	if pending.emitted.Load() {
		ctx.pendingGoHTTPClientRequests.Remove(key)
	}
}

func stripPattern(p string) string {
	if p != "" && p[0] == '/' {
		return p
	}

	for _, s := range []string{"GET ", "PUT ", "POST ", "PATCH ", "DELETE ", "OPTIONS ", "HEAD "} {
		if strings.HasPrefix(p, s) {
			return p[len(s):]
		}
	}

	return ""
}

func SQLRequestTraceToSpan(trace *SQLRequestTrace) request.Span {
	if request.EventType(trace.Type) != request.EventTypeSQLClient {
		slog.With("component", "goexec.spanner").Warn("unknown trace type", "type", trace.Type)
		return request.Span{}
	}

	// From C, assuming 0-ended strings
	sql := cstr(trace.Sql[:])

	method, tables := sqlprune.SQLParseOperationAndTables(sql)
	path := sqlprune.SQLTargetCollection(method, tables)

	peer := ""
	peerPort := 0
	host := ""
	hostPort := 0

	if trace.Conn.S_port != 0 || trace.Conn.D_port != 0 {
		peer, host = (*BPFConnInfo)(unsafe.Pointer(&trace.Conn)).reqHostInfo()
		peerPort = int(trace.Conn.S_port)
		hostPort = int(trace.Conn.D_port)
	}

	hostname := cstr(trace.Hostname[:])
	dbNamespace := ""
	if trace.SubType == uint8(request.DBOracle) {
		connectHost, connectPort, connectNamespace := oracleConnectTarget(hostname)
		if connectHost != "" {
			hostname = connectHost
		}
		if connectPort != 0 {
			hostPort = connectPort
		}
		dbNamespace = connectNamespace
	} else if idx := strings.LastIndex(hostname, ":"); idx != -1 {
		hostname = hostname[:idx]
	}

	subType := trace.SubType

	// if we didn't detect the type in Go, try heuristic detect
	if subType == uint8(request.DBGeneric) {
		switch hostPort {
		case 5432:
			subType = uint8(request.DBPostgres)
		case 3306:
			subType = uint8(request.DBMySQL)
		case 1434:
			subType = uint8(request.DBMSSQL)
		}
	}

	return request.Span{
		Type:          request.EventType(trace.Type),
		SubType:       int(subType),
		Method:        method,
		Path:          path,
		Peer:          peer,
		PeerPort:      peerPort,
		Host:          host,
		HostName:      hostname,
		HostPort:      hostPort,
		ContentLength: 0,
		RequestStart:  int64(trace.StartMonotimeNs),
		Start:         int64(trace.StartMonotimeNs),
		End:           int64(trace.EndMonotimeNs),
		Status:        int(trace.Status),
		TraceID:       trace.Tp.TraceId,
		SpanID:        trace.Tp.SpanId,
		ParentSpanID:  trace.Tp.ParentId,
		TraceFlags:    trace.Tp.Flags,
		Pid: request.PidInfo{
			HostPID:   app.PID(trace.Pid.HostPid),
			UserPID:   app.PID(trace.Pid.UserPid),
			Namespace: trace.Pid.Ns,
		},
		Statement:      sql,
		DBQuerySummary: sqlprune.SQLQuerySummary(method, tables),
		DBNamespace:    dbNamespace,
	}
}

func oracleConnectTarget(connect string) (string, int, string) {
	connect = strings.TrimSpace(connect)
	if connect == "" {
		return "", 0, ""
	}

	if target := strings.TrimPrefix(connect, "//"); target != connect {
		hostPort, service, _ := strings.Cut(target, "/")
		host, port := splitOracleHostPort(hostPort)
		return host, port, service
	}

	host := oracleDescriptorValue(connect, "HOST")
	port, _ := strconv.Atoi(oracleDescriptorValue(connect, "PORT"))
	service := oracleDescriptorValue(connect, "SERVICE_NAME")
	if service == "" {
		service = oracleDescriptorValue(connect, "SID")
	}
	if host != "" || port != 0 || service != "" {
		return host, port, service
	}

	host, port = splitOracleHostPort(connect)
	return host, port, ""
}

func splitOracleHostPort(target string) (string, int) {
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return target, 0
	}
	port, _ := strconv.Atoi(portText)
	return host, port
}

func oracleDescriptorValue(descriptor, key string) string {
	upper := strings.ToUpper(descriptor)
	marker := "(" + key + "="
	start := strings.Index(upper, marker)
	if start < 0 {
		return ""
	}
	value := descriptor[start+len(marker):]
	if end := strings.IndexByte(value, ')'); end >= 0 {
		value = value[:end]
	}
	return strings.TrimSpace(value)
}

func TuxedoRequestTraceToSpan(trace *TuxedoRequestTrace) request.Span {
	eventType := request.EventTypeTuxedoClient
	if trace.Type == EventTypeTuxedoServer {
		eventType = request.EventTypeTuxedoServer
	}
	return request.Span{
		Type:         eventType,
		Method:       cstr(trace.Service[:]),
		RequestStart: int64(trace.StartMonotimeNs),
		Start:        int64(trace.StartMonotimeNs),
		End:          int64(trace.EndMonotimeNs),
		Status:       int(trace.Status),
		TraceID:      trace.Tp.TraceId,
		SpanID:       trace.Tp.SpanId,
		ParentSpanID: trace.Tp.ParentId,
		TraceFlags:   trace.Tp.Flags,
		Pid: request.PidInfo{
			HostPID:   app.PID(trace.Pid.HostPid),
			UserPID:   app.PID(trace.Pid.UserPid),
			Namespace: trace.Pid.Ns,
		},
	}
}

type ibmmqEnvCacheKey struct {
	hostPID uint32
	ns      uint32
}

type ibmmqEnvInfo struct {
	channel string
	host    string
	port    int
}

var ibmmqEnvCache = expirable.NewLRU[ibmmqEnvCacheKey, ibmmqEnvInfo](4096, nil, 5*time.Minute)

func IBMMQRequestTraceToSpan(trace *IBMMQRequestTrace) request.Span {
	method := request.MessagingPublish
	if trace.Type == EventTypeIBMMQConsumer {
		method = request.MessagingProcess
	}

	rawQueue := strings.TrimSpace(cstr(trace.Queue[:]))
	qmgr := strings.TrimSpace(cstr(trace.Qmgr[:]))
	channel := strings.TrimSpace(cstr(trace.Channel[:]))
	connName := strings.TrimSpace(cstr(trace.ConnName[:]))

	queue, dstQMgr := normalizeIBMMQDestination(rawQueue)
	if qmgr == "" {
		qmgr = dstQMgr
	}

	host, port := parseIBMMQConnName(connName)
	if (host == "" || channel == "") && trace.Pid.HostPid != 0 {
		envInfo := lookupIBMMQServerEnv(trace.Pid.HostPid, trace.Pid.Ns)
		if host == "" {
			host, port = envInfo.host, envInfo.port
		}
		if channel == "" {
			channel = envInfo.channel
		}
	}

	msgID := formatIBMMQMessageID(trace.MsgId[:])
	if qmgr == "" {
		qmgr = extractIBMMQQMgrFromMsgID(trace.MsgId[:])
	}

	var msgInfo *request.MessagingInfo
	if msgID != "" || qmgr != "" || channel != "" {
		msgInfo = &request.MessagingInfo{
			MessageID:    msgID,
			QueueManager: qmgr,
			Channel:      channel,
		}
	}

	return request.Span{
		Type:          request.EventTypeIBMMQClient,
		Method:        method,
		Path:          queue,
		Host:          host,
		HostPort:      port,
		ContentLength: int64(trace.BodySize),
		RequestStart:  int64(trace.StartMonotimeNs),
		Start:         int64(trace.StartMonotimeNs),
		End:           int64(trace.EndMonotimeNs),
		Status:        int(trace.Status),
		TraceID:       trace.Tp.TraceId,
		SpanID:        trace.Tp.SpanId,
		ParentSpanID:  trace.Tp.ParentId,
		TraceFlags:    trace.Tp.Flags,
		MessagingInfo: msgInfo,
		Pid: request.PidInfo{
			HostPID:   app.PID(trace.Pid.HostPid),
			UserPID:   app.PID(trace.Pid.UserPid),
			Namespace: trace.Pid.Ns,
		},
	}
}

func normalizeIBMMQDestination(raw string) (queue, qmgr string) {
	if rest, ok := strings.CutPrefix(raw, "queue://"); ok {
		if slash := strings.IndexByte(rest, '/'); slash >= 0 {
			qmgr = strings.TrimSpace(rest[:slash])
			rest = rest[slash+1:]
		}
		return strings.TrimSpace(rest), qmgr
	}
	if rest, ok := strings.CutPrefix(raw, "topic://"); ok {
		return strings.TrimSpace(rest), ""
	}
	return raw, ""
}

func parseIBMMQConnName(connName string) (host string, port int) {
	connName = strings.TrimSpace(connName)
	if connName == "" {
		return "", 0
	}
	// Multi-endpoint connection names are comma-separated; take the primary endpoint.
	if comma := strings.IndexByte(connName, ','); comma >= 0 {
		connName = strings.TrimSpace(connName[:comma])
	}
	if lparen := strings.IndexByte(connName, '('); lparen >= 0 {
		host = strings.TrimSpace(connName[:lparen])
		rest := connName[lparen+1:]
		if rparen := strings.IndexByte(rest, ')'); rparen >= 0 {
			rest = rest[:rparen]
		}
		port, _ = strconv.Atoi(strings.TrimSpace(rest))
	} else if h, p, err := net.SplitHostPort(connName); err == nil {
		host = h
		port, _ = strconv.Atoi(p)
	} else {
		host = connName
	}
	if host != "" && port == 0 {
		port = 1414
	}
	return host, port
}

func parseMQServerEnv(val string) ibmmqEnvInfo {
	// Format: ChannelName/TransportType/ConnectionName (e.g. DEV.APP.SVRCONN/TCP/127.0.0.1(1414))
	parts := strings.SplitN(strings.TrimSpace(val), "/", 3)
	if len(parts) < 3 {
		return ibmmqEnvInfo{}
	}
	host, port := parseIBMMQConnName(parts[2])
	return ibmmqEnvInfo{
		channel: strings.TrimSpace(parts[0]),
		host:    host,
		port:    port,
	}
}

const ibmmqMaxEnvironBytes = 256 * 1024

func lookupIBMMQServerEnv(hostPID, ns uint32) ibmmqEnvInfo {
	key := ibmmqEnvCacheKey{hostPID: hostPID, ns: ns}
	if cached, ok := ibmmqEnvCache.Get(key); ok {
		return cached
	}
	f, err := os.Open(fmt.Sprintf("/proc/%d/environ", hostPID))
	if err != nil {
		// Do not permanently negative-cache transient /proc read errors.
		return ibmmqEnvInfo{}
	}
	data, err := io.ReadAll(io.LimitReader(f, ibmmqMaxEnvironBytes))
	_ = f.Close()
	if err != nil {
		return ibmmqEnvInfo{}
	}
	var info ibmmqEnvInfo
	for entry := range bytes.SplitSeq(data, []byte{0}) {
		if val, ok := bytes.CutPrefix(entry, []byte("MQSERVER=")); ok {
			info = parseMQServerEnv(string(val))
			break
		}
	}
	ibmmqEnvCache.Add(key, info)
	return info
}

func formatIBMMQMessageID(raw []byte) string {
	allZero := true
	for _, b := range raw {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return ""
	}
	return "ID:" + hex.EncodeToString(raw)
}

func extractIBMMQQMgrFromMsgID(raw []byte) string {
	// IBM MQ generated MsgIds start with "AMQ " followed by up to 12 ASCII bytes of Queue Manager name.
	if len(raw) < 16 || raw[0] != 'A' || raw[1] != 'M' || raw[2] != 'Q' || raw[3] != ' ' {
		return ""
	}
	qm := strings.TrimSpace(string(raw[4:16]))
	for i := 0; i < len(qm); i++ {
		if qm[i] < 0x20 || qm[i] > 0x7e {
			return ""
		}
	}
	return qm
}
