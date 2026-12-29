//! OpenTelemetry log export over OTLP/HTTP with JSON encoding.

use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::CONTENT_TYPE;
use hyper::{Request, Uri};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde_json::{json, Value};
use tokio::sync::mpsc;

use crate::record::{severity_number, Record};

const QUEUED_BATCHES: usize = 64;
const EXPORT_TIMEOUT: Duration = Duration::from_secs(10);

/// Hands batches to a background task, so a slow collector never delays the log file.
pub struct OtlpExporter {
    tx: mpsc::Sender<Vec<Record>>,
}

impl OtlpExporter {
    /// `endpoint` is the collector's base URL, e.g. `http://127.0.0.1:4318`.
    pub fn spawn(endpoint: &str) -> Option<Self> {
        if endpoint.is_empty() {
            return None;
        }
        let uri = format!("{}/v1/logs", endpoint.trim_end_matches('/')).parse::<Uri>();
        let uri = match uri {
            Ok(uri) if uri.scheme_str() == Some("http") && uri.host().is_some() => uri,
            _ => {
                tracing::error!(
                    endpoint,
                    "otlp_endpoint must be an http:// URL; export disabled"
                );
                return None;
            }
        };
        let (tx, mut rx) = mpsc::channel::<Vec<Record>>(QUEUED_BATCHES);
        tokio::spawn(async move {
            let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
            while let Some(records) = rx.recv().await {
                let export = post(&client, uri.clone(), &records);
                let error = match tokio::time::timeout(EXPORT_TIMEOUT, export).await {
                    Ok(Ok(())) => continue,
                    Ok(Err(err)) => err,
                    Err(_) => "timed out".to_string(),
                };
                tracing::warn!(%error, lost = records.len(), "OTLP export failed");
            }
        });
        Some(Self { tx })
    }

    pub fn export(&self, records: Vec<Record>) {
        if self.tx.try_send(records).is_err() {
            tracing::debug!("OTLP queue full; dropping batch");
        }
    }
}

async fn post(
    client: &Client<HttpConnector, Full<Bytes>>,
    uri: Uri,
    records: &[Record],
) -> Result<(), String> {
    let request = Request::post(uri)
        .header(CONTENT_TYPE, "application/json")
        .body(Full::from(payload(records).to_string()))
        .map_err(|err| err.to_string())?;
    let response = client.request(request).await.map_err(|e| e.to_string())?;
    let status = response.status();
    // Drain the body so the connection can be reused.
    let _ = response.into_body().collect().await;
    if status.is_success() {
        Ok(())
    } else {
        Err(format!("collector answered {status}"))
    }
}

fn payload(records: &[Record]) -> Value {
    let attribute = |key: &str, value: &str| json!({"key": key, "value": {"stringValue": value}});
    let logs: Vec<Value> = records
        .iter()
        .map(|record| {
            let nanos = record.timestamp.timestamp_nanos_opt().unwrap_or_default();
            json!({
                "timeUnixNano": nanos.to_string(),
                "severityNumber": severity_number(record.severity),
                "severityText": format!("{:?}", record.severity),
                "body": {"stringValue": record.json},
                "attributes": [attribute("event.name", record.action)],
            })
        })
        .collect();
    json!({"resourceLogs": [{
        "resource": {"attributes": [attribute("service.name", "daedalus")]},
        "scopeLogs": [{"scope": {"name": "daedalus"}, "logRecords": logs}],
    }]})
}
