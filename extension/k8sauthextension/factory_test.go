// SPDX-License-Identifier: Apache-2.0

package k8sauthextension

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/extension/extensionauth"
	"go.opentelemetry.io/collector/extension/extensiontest"
	"go.opentelemetry.io/otel/metric"
	embeddedmetric "go.opentelemetry.io/otel/metric/embedded"
	noopmetric "go.opentelemetry.io/otel/metric/noop"
)

func TestNewFactory(t *testing.T) {
	t.Parallel()

	f := NewFactory()
	require.Equal(t, component.MustNewType("k8s_auth"), f.Type())

	cfg := f.CreateDefaultConfig()
	require.NotNil(t, cfg)
	require.NoError(t, componenttest.CheckConfigStruct(cfg))

	ext, err := f.Create(t.Context(), extensiontest.NewNopSettings(f.Type()), cfg)
	require.NoError(t, err)
	_, ok := ext.(extensionauth.Server)
	require.True(t, ok, "extension must implement extensionauth.Server")
}

// errNoInstrument is what the meter of TestCreateReportsTelemetryError refuses
// with.
var errNoInstrument = errors.New("no instrument")

// refusingMeterProvider hands out a meter that builds no instrument, which is
// what a meter provider the collector could not set up does.
type refusingMeterProvider struct {
	embeddedmetric.MeterProvider
}

func (refusingMeterProvider) Meter(string, ...metric.MeterOption) metric.Meter {
	return refusingMeter{}
}

type refusingMeter struct {
	noopmetric.Meter
}

func (refusingMeter) Int64Counter(string, ...metric.Int64CounterOption) (metric.Int64Counter, error) {
	return nil, errNoInstrument
}

// TestCreateReportsTelemetryError pins that the extension is not created when
// its internal telemetry cannot be. A collector that cannot report what the
// authenticator did must not start it.
func TestCreateReportsTelemetryError(t *testing.T) {
	t.Parallel()

	f := NewFactory()
	set := extensiontest.NewNopSettings(f.Type())
	set.MeterProvider = refusingMeterProvider{}

	ext, err := f.Create(t.Context(), set, f.CreateDefaultConfig())
	require.ErrorIs(t, err, errNoInstrument)
	// The interface value itself is compared: a non-nil interface that holds a
	// nil *k8sAuth would pass require.Nil, and a caller that checks the value
	// against nil would then call Start on it.
	require.True(t, ext == nil, "no extension is returned, got %#v", ext)
}
