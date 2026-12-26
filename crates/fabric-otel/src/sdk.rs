//! OpenTelemetry SDK whose exporters write to an [`OtelRingStore`], so that code instrumented against the OpenTelemetry API is recorded on this host without a collector.

use std::sync::Arc;
use std::time::Duration;

use fabric_traits::{FabricError, FabricResult};
use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::transform::common::tonic::ResourceAttributesWithSchema;
use opentelemetry_proto::transform::logs::tonic::group_logs_by_resource_and_scope;
use opentelemetry_proto::transform::trace::tonic::group_spans_by_resource_and_scope;
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::error::{OTelSdkError, OTelSdkResult};
use opentelemetry_sdk::logs::{LogBatch, LogExporter, SdkLoggerProvider};
use opentelemetry_sdk::metrics::data::ResourceMetrics;
use opentelemetry_sdk::metrics::exporter::PushMetricExporter;
use opentelemetry_sdk::metrics::{SdkMeterProvider, Temporality};
use opentelemetry_sdk::trace::{SdkTracerProvider, SpanData, SpanExporter};

use crate::OtelRingStore;
use crate::decode::{OtlpRequest, SenderStamp};

/// Providers of the three signals of the OpenTelemetry API that record into one ring store. What they have buffered is lost unless [`Telemetry::shutdown`] or [`Telemetry::flush`] runs.
#[derive(Debug, Clone)]
pub struct Telemetry {
    pub tracer_provider: SdkTracerProvider,
    pub meter_provider: SdkMeterProvider,
    pub logger_provider: SdkLoggerProvider,
}

impl Telemetry {
    /// Record what the program does into `store` as the service `service_name`, with `attributes` on its resource.
    pub fn new(
        store: &OtelRingStore,
        service_name: &str,
        attributes: impl IntoIterator<Item = opentelemetry::KeyValue>,
    ) -> Self {
        let resource = Resource::builder()
            .with_service_name(service_name.to_owned())
            .with_attributes(attributes)
            .build();
        let exporter = RingExporter { store: store.clone(), resource: Arc::new((&resource).into()) };
        Self {
            tracer_provider: SdkTracerProvider::builder()
                .with_batch_exporter(exporter.clone())
                .with_resource(resource.clone())
                .build(),
            meter_provider: SdkMeterProvider::builder()
                .with_periodic_exporter(exporter.clone())
                .with_resource(resource.clone())
                .build(),
            logger_provider: SdkLoggerProvider::builder()
                .with_batch_exporter(exporter)
                .with_resource(resource)
                .build(),
        }
    }

    /// Make the providers for traces and metrics those of the whole process. The API has no global provider for logs.
    pub fn install_global(&self) {
        opentelemetry::global::set_tracer_provider(self.tracer_provider.clone());
        opentelemetry::global::set_meter_provider(self.meter_provider.clone());
    }

    /// Write everything recorded so far. Blocks the thread.
    pub fn flush(&self) -> FabricResult<()> {
        all([
            self.tracer_provider.force_flush(),
            self.meter_provider.force_flush(),
            self.logger_provider.force_flush(),
        ])
    }

    /// Write everything recorded so far and stop recording. Blocks the thread.
    pub fn shutdown(&self) -> FabricResult<()> {
        all([
            self.tracer_provider.shutdown(),
            self.meter_provider.shutdown(),
            self.logger_provider.shutdown(),
        ])
    }
}

fn all(results: [OTelSdkResult; 3]) -> FabricResult<()> {
    results
        .into_iter()
        .collect::<Result<(), _>>()
        .map_err(|e| FabricError::Transport(format!("OpenTelemetry SDK: {e}")))
}

#[derive(Debug, Clone)]
struct RingExporter {
    store: OtelRingStore,
    resource: Arc<ResourceAttributesWithSchema>,
}

impl RingExporter {
    // The SDK calls exporters on threads of its own, outside any async runtime, so this blocks.
    fn write(&self, request: OtlpRequest) -> OTelSdkResult {
        self.store
            .append_entries_blocking(request.into_entries(&SenderStamp::default()))
            .map_err(|e| OTelSdkError::InternalFailure(e.to_string()))
    }
}

impl SpanExporter for RingExporter {
    async fn export(&self, batch: Vec<SpanData>) -> OTelSdkResult {
        let resource_spans = group_spans_by_resource_and_scope(batch, &self.resource);
        self.write(OtlpRequest::Traces(ExportTraceServiceRequest { resource_spans }))
    }
}

impl LogExporter for RingExporter {
    async fn export(&self, batch: LogBatch<'_>) -> OTelSdkResult {
        let resource_logs = group_logs_by_resource_and_scope(&batch, &self.resource);
        self.write(OtlpRequest::Logs(ExportLogsServiceRequest { resource_logs }))
    }
}

impl PushMetricExporter for RingExporter {
    async fn export(&self, metrics: &ResourceMetrics) -> OTelSdkResult {
        self.write(OtlpRequest::Metrics(ExportMetricsServiceRequest::from(metrics)))
    }

    fn force_flush(&self) -> OTelSdkResult {
        Ok(())
    }

    fn shutdown_with_timeout(&self, _: Duration) -> OTelSdkResult {
        Ok(())
    }

    fn temporality(&self) -> Temporality {
        Temporality::Cumulative
    }
}
