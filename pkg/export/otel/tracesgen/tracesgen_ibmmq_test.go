// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package tracesgen

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	semconv "go.opentelemetry.io/otel/semconv/v1.41.0"
	oteltrace "go.opentelemetry.io/otel/trace"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
)

func TestTraceAttributesSelectorIBMMQConsumer(t *testing.T) {
	span := &request.Span{
		Type:          request.EventTypeIBMMQClient,
		Method:        request.MessagingProcess,
		Path:          "DEV.QUEUE.1",
		Host:          "127.0.0.1",
		HostPort:      1414,
		ContentLength: 271,
		MessagingInfo: &request.MessagingInfo{
			MessageID:    "ID:414d5120514d312020202020202020202d86336b034e0040",
			QueueManager: "QM1",
			Channel:      "DEV.APP.SVRCONN",
		},
	}

	attrs := TraceAttributesSelector(span, map[attr.Name]struct{}{})

	system, ok := attrValue(attrs, string(semconv.MessagingSystemKey))
	require.True(t, ok)
	assert.Equal(t, "ibmmq", system.AsString())

	dest, ok := attrValue(attrs, string(semconv.MessagingDestinationNameKey))
	require.True(t, ok)
	assert.Equal(t, "DEV.QUEUE.1", dest.AsString())

	serverAddr, ok := attrValue(attrs, string(semconv.ServerAddressKey))
	require.True(t, ok)
	assert.Equal(t, "127.0.0.1", serverAddr.AsString())

	serverPort, ok := attrValue(attrs, string(semconv.ServerPortKey))
	require.True(t, ok)
	assert.Equal(t, int64(1414), serverPort.AsInt64())

	bodySize, ok := attrValue(attrs, string(semconv.MessagingMessageBodySizeKey))
	require.True(t, ok)
	assert.Equal(t, int64(271), bodySize.AsInt64())

	msgID, ok := attrValue(attrs, string(semconv.MessagingMessageIDKey))
	require.True(t, ok)
	assert.Equal(t, "ID:414d5120514d312020202020202020202d86336b034e0040", msgID.AsString())

	qmgr, ok := attrValue(attrs, "messaging.ibmmq.queue_manager")
	require.True(t, ok)
	assert.Equal(t, "QM1", qmgr.AsString())

	channel, ok := attrValue(attrs, "messaging.ibmmq.channel")
	require.True(t, ok)
	assert.Equal(t, "DEV.APP.SVRCONN", channel.AsString())

	assert.Equal(t, oteltrace.SpanKindConsumer, spanKind(span))
	assert.Equal(t, "process DEV.QUEUE.1", span.TraceName())
}

func TestTraceAttributesSelectorIBMMQProducerFailure(t *testing.T) {
	span := &request.Span{
		Type:   request.EventTypeIBMMQClient,
		Method: request.MessagingPublish,
		Path:   "DEV.QUEUE.1",
		Status: 1,
	}

	attrs := TraceAttributesSelector(span, map[attr.Name]struct{}{attr.ErrorType: {}})
	errorType, ok := errorTypeValue(attrs)
	require.True(t, ok)
	assert.Equal(t, request.ErrorTypeOther, errorType.AsString())
	assert.Equal(t, oteltrace.SpanKindProducer, spanKind(span))
	assert.Equal(t, "publish DEV.QUEUE.1", span.TraceName())
}
