//! Conversion of events into Elastic Common Schema (ECS) documents.

use chrono::{DateTime, SecondsFormat, Utc};
use daedalus_core::events::{AdminEvent, CanaryHitEvent, EventSeverity, HoneyTokenEvent, TtpEvent};
use serde_json::{json, Value};

pub enum Event {
    Ttp(Box<TtpEvent>),
    Canary(CanaryHitEvent),
    HoneyToken(HoneyTokenEvent),
    Admin(AdminEvent),
}

/// One serialized event with the metadata OpenTelemetry needs.
pub struct Record {
    pub timestamp: DateTime<Utc>,
    pub severity: EventSeverity,
    pub action: &'static str,
    pub json: String,
}

impl From<Event> for Record {
    fn from(event: Event) -> Self {
        let (timestamp, severity, action, kind, fields) = match event {
            Event::Ttp(e) => {
                let kind = match e.severity {
                    EventSeverity::Info => "event",
                    _ => "alert",
                };
                let fields = json!({
                    "source": {"ip": e.client_ip},
                    "http": {
                        "request": {"method": e.method},
                        "response": {"status_code": e.status},
                    },
                    "url": {"path": e.path},
                    "user_agent": {"original": e.user_agent},
                    "daedalus": {
                        "actor": e.actor_key,
                        "ja4h": e.ja4h,
                        "tcp": e.tcp.map(|tcp| json!({
                            "ttl": tcp.ip_ttl,
                            "window": tcp.tcp_window,
                            // As text: JSON readers commonly round 64-bit numbers.
                            "options_hash": format!("{:016x}", tcp.tcp_syn_options_hash),
                            "from_ebpf": tcp.from_ebpf,
                        })),
                        "mode": e.mode,
                        "score": e.score,
                        "signals": e.signals,
                        "action": e.action,
                        "rule": e.rule,
                        "sample_rate": e.sample_rate,
                        "profile": e.profile,
                    },
                });
                (e.timestamp, e.severity, "http-request", kind, fields)
            }
            Event::Canary(e) => {
                let fields = json!({
                    "source": {"ip": e.source_ip},
                    "network": {"protocol": e.channel},
                    "url": {"path": e.request_path},
                    "user_agent": {"original": e.user_agent},
                    "daedalus": {
                        "actor": e.attributed_actor_key,
                        "honey_token": {"kind": e.canary_kind, "value": e.token},
                    },
                });
                let severity = EventSeverity::Critical;
                (e.timestamp, severity, "honey-token-used", "alert", fields)
            }
            Event::Admin(e) => {
                let fields = json!({
                    "source": {"ip": e.source_ip},
                    "daedalus": {
                        "actor": e.actor_key,
                        "admin": {"action": e.action, "detail": e.detail},
                    },
                });
                let severity = EventSeverity::Medium;
                (e.timestamp, severity, "admin-console", "event", fields)
            }
            Event::HoneyToken(e) => {
                let fields = json!({"daedalus": {
                    "actor": e.actor_key,
                    "honey_token": {"kind": e.kind, "value": e.token},
                }});
                let severity = EventSeverity::Low;
                (e.timestamp, severity, "honey-token-issued", "event", fields)
            }
        };
        let mut document = json!({
            "@timestamp": timestamp.to_rfc3339_opts(SecondsFormat::Micros, true),
            "ecs": {"version": "8.11.0"},
            "event": {
                "kind": kind,
                "category": ["intrusion_detection"],
                "action": action,
                "severity": severity_number(severity),
            },
            "log": {"level": format!("{severity:?}").to_lowercase()},
        });
        if let (Value::Object(document), Value::Object(fields)) = (&mut document, fields) {
            document.extend(fields);
        }
        Self {
            timestamp,
            severity,
            action,
            json: document.to_string(),
        }
    }
}

/// Severity on the OpenTelemetry scale (INFO = 9 ... FATAL = 21).
pub fn severity_number(severity: EventSeverity) -> u8 {
    match severity {
        EventSeverity::Info => 9,
        EventSeverity::Low => 10,
        EventSeverity::Medium => 13,
        EventSeverity::High => 17,
        EventSeverity::Critical => 21,
    }
}
