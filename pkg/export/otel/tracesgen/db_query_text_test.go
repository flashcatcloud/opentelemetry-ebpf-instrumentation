// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package tracesgen

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/otel/sdk/trace"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/export/instrumentations"
)

func queryTextSpans() []request.Span {
	return []request.Span{
		{Type: request.EventTypeSQLClient, SubType: int(request.DBPostgres), Method: "SELECT", Statement: `SELECT "a" FROM t WHERE id = -1`},
		{Type: request.EventTypeSQLServer, SubType: int(request.DBMySQL), Method: "INSERT", Statement: "INSERT INTO t (id, name) VALUES (1, 'first')"},
		{Type: request.EventTypeSQLClient, SubType: int(request.DBMSSQL), Method: "SELECT", Statement: "SELECT [a] FROM t WHERE id = @p1"},
		{Type: request.EventTypeHTTPClient, SubType: request.HTTPSubtypeSQLPP, Method: "SELECT", Statement: `SELECT * FROM b WHERE type = "airline"`},
		{Type: request.EventTypeRedisClient, Method: "SET", Path: "SET key 1", DBQueryTextSanitized: "SET key ?"},
		{
			Type: request.EventTypeHTTPClient, SubType: request.HTTPSubtypeElasticsearch, Method: "POST",
			Elasticsearch: &request.Elasticsearch{DBQueryText: `{"query":{"term":{"user":"alice"}}}`},
		},
	}
}

func groupedQueryTexts(t *testing.T, opts GroupSpansOptions) []string {
	groups := GroupSpansWithOptions(
		t.Context(),
		queryTextSpans(),
		map[attr.Name]struct{}{attr.DBQueryText: {}},
		trace.AlwaysSample(),
		instrumentations.NewInstrumentationSelection(
			[]instrumentations.Instrumentation{instrumentations.InstrumentationALL},
		),
		opts,
	)

	var got []string
	for _, group := range groups {
		for _, span := range group {
			value, ok := attrValue(span.Attributes, string(attr.DBQueryText))
			require.True(t, ok)
			got = append(got, value.AsString())
		}
	}
	return got
}

func TestDBQueryTextRawByDefault(t *testing.T) {
	spans := queryTextSpans()
	want := make([]string, 0, len(spans))
	for _, span := range spans {
		if span.Elasticsearch != nil {
			want = append(want, span.Elasticsearch.DBQueryText)
		} else {
			want = append(want, span.Statement+span.Path)
		}
	}
	selected := map[attr.Name]struct{}{attr.DBQueryText: {}}

	for i, span := range spans {
		value, ok := attrValue(TraceAttributesSelector(&span, selected), string(attr.DBQueryText))
		require.True(t, ok)
		assert.Equal(t, want[i], value.AsString())
	}
	assert.ElementsMatch(t, want, groupedQueryTexts(t, GroupSpansOptions{}))
}

func TestDBQueryTextSanitized(t *testing.T) {
	want := []string{
		`SELECT "a" FROM t WHERE id = ?`,
		"INSERT INTO t (id, name) VALUES (?, ?)",
		"SELECT [a] FROM t WHERE id = @p1",
		"SELECT * FROM b WHERE type = ?",
		"SET key ?",
		`{"query":{"term":{"user":"?"}}}`,
	}

	assert.ElementsMatch(t, want, groupedQueryTexts(t, GroupSpansOptions{SanitizeDBQueryText: true}))
}

func TestLegacySQLQueryTextSanitization(t *testing.T) {
	want := []string{
		`SELECT "a" FROM t WHERE id = ?`,
		"INSERT INTO t (id, name) VALUES (?, ?)",
		"SELECT [a] FROM t WHERE id = @p1",
		"SELECT * FROM b WHERE type = ?",
		"SET key 1",
		`{"query":{"term":{"user":"alice"}}}`,
	}
	assert.ElementsMatch(t, want, groupedQueryTexts(t, GroupSpansOptions{SanitizeSQLQueryText: true}))
}

func TestDBQueryTextOmittedWhenSanitizingIsUnsafe(t *testing.T) {
	span := request.Span{Type: request.EventTypeSQLClient, SubType: int(request.DBGeneric), Method: "SELECT", Statement: `SELECT q'[it's secret]' FROM dual`}
	selected := map[attr.Name]struct{}{attr.DBQueryText: {}}

	_, ok := attrValue(traceAttributesSelectorInternal(&span, selected, nil, true, defaultQueryParamReplacement), string(attr.DBQueryText))
	assert.False(t, ok)
}

func TestRedisQueryTextOmittedWithoutSanitizedText(t *testing.T) {
	span := request.Span{Type: request.EventTypeRedisClient, Method: "SET", Path: "SET key 1"}
	selected := map[attr.Name]struct{}{attr.DBQueryText: {}}

	_, ok := attrValue(traceAttributesSelectorInternal(&span, selected, nil, true, defaultQueryParamReplacement), string(attr.DBQueryText))
	assert.False(t, ok)
}
