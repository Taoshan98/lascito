//! Lightweight Prometheus text exposition endpoint (`/metrics`).
//!
//! Disabled (`404`) when `LASCITO_METRICS_TOKEN` is unset.
//! Protected by constant-time `Authorization: Bearer <token>` when set.

use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use sqlx::Row;

use crate::api::{now_utc, AppState};
use crate::crypto::ct_eq;
use crate::state_machine::{load_state, SwitchLifecycleState, SECS_PER_DAY};

const ALL_STATES: &[&str] = &[
    "DRAFT",
    "ARMED",
    "REMINDER_N",
    "GRACE",
    "GUARDIAN_PINGED",
    "PAUSED_BY_GUARDIAN",
    "DELIVERING",
    "DELIVERED_LOCKED",
];

pub async fn metrics(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(expected) = state.config.metrics_token.as_deref() else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let provided = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim)
        .unwrap_or("");

    if !ct_eq(provided.as_bytes(), expected.as_bytes()) {
        return StatusCode::UNAUTHORIZED.into_response();
    }

    let now = now_utc();
    let Ok(snap) = load_state(&state.pool).await else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };

    let recipients_total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM recipients")
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);
    let guardians_total: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM guardians WHERE enabled = 1")
            .fetch_one(&state.pool)
            .await
            .unwrap_or(0);
    let smtp_healthy: i64 =
        sqlx::query_scalar("SELECT ok FROM smtp_health_log ORDER BY id DESC LIMIT 1")
            .fetch_optional(&state.pool)
            .await
            .ok()
            .flatten()
            .unwrap_or(0);
    let s3_last_sync: i64 =
        sqlx::query_scalar("SELECT COALESCE(last_sync_at, 0) FROM s3_config WHERE id = 1")
            .fetch_optional(&state.pool)
            .await
            .ok()
            .flatten()
            .unwrap_or(0);
    let outbox_pending: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM email_outbox WHERE status = 'pending'")
            .fetch_one(&state.pool)
            .await
            .unwrap_or(0);
    let snooze_row = sqlx::query("SELECT snoozed_until FROM switch_state WHERE id = 1")
        .fetch_optional(&state.pool)
        .await
        .ok()
        .flatten();
    let snoozed_until: i64 = snooze_row
        .and_then(|r| r.get::<Option<i64>, _>("snoozed_until"))
        .unwrap_or(0);
    let is_snoozed = if snap.state == SwitchLifecycleState::Armed && snoozed_until > now {
        1
    } else {
        0
    };

    let days_until = snap
        .next_transition_at
        .map(|due| ((due - now) as f64) / (SECS_PER_DAY as f64))
        .unwrap_or(-1.0);
    let last_checkin = snap.last_active_checkin_at.unwrap_or(0);

    let mut out = String::with_capacity(1024);
    out.push_str("# HELP lascito_switch_state Current Dead Man's Switch state (1 = active).\n");
    out.push_str("# TYPE lascito_switch_state gauge\n");
    for s in ALL_STATES {
        let v = if snap.state.as_str() == *s { 1 } else { 0 };
        out.push_str(&format!("lascito_switch_state{{state=\"{s}\"}} {v}\n"));
    }

    out.push_str(
        "# HELP lascito_days_until_transition Days until next scheduled transition (-1 if none).\n",
    );
    out.push_str("# TYPE lascito_days_until_transition gauge\n");
    out.push_str(&format!("lascito_days_until_transition {days_until:.4}\n"));

    out.push_str(
        "# HELP lascito_last_checkin_timestamp_seconds Unix UTC epoch of last active check-in.\n",
    );
    out.push_str("# TYPE lascito_last_checkin_timestamp_seconds gauge\n");
    out.push_str(&format!(
        "lascito_last_checkin_timestamp_seconds {last_checkin}\n"
    ));

    out.push_str("# HELP lascito_recipients_total Total configured recipients.\n");
    out.push_str("# TYPE lascito_recipients_total gauge\n");
    out.push_str(&format!("lascito_recipients_total {recipients_total}\n"));

    out.push_str("# HELP lascito_guardians_total Total enabled guardians.\n");
    out.push_str("# TYPE lascito_guardians_total gauge\n");
    out.push_str(&format!("lascito_guardians_total {guardians_total}\n"));

    out.push_str("# HELP lascito_smtp_healthy Latest SMTP health check (1 = ok, 0 = fail/none).\n");
    out.push_str("# TYPE lascito_smtp_healthy gauge\n");
    out.push_str(&format!("lascito_smtp_healthy {smtp_healthy}\n"));

    out.push_str(
        "# HELP lascito_s3_last_sync_timestamp_seconds Unix UTC epoch of last S3 mirror sync.\n",
    );
    out.push_str("# TYPE lascito_s3_last_sync_timestamp_seconds gauge\n");
    out.push_str(&format!(
        "lascito_s3_last_sync_timestamp_seconds {s3_last_sync}\n"
    ));

    out.push_str("# HELP lascito_outbox_pending_total Pending emails waiting in outbox.\n");
    out.push_str("# TYPE lascito_outbox_pending_total gauge\n");
    out.push_str(&format!("lascito_outbox_pending_total {outbox_pending}\n"));

    out.push_str("# HELP lascito_snoozed Whether vacation mode is active (1 = yes, 0 = no).\n");
    out.push_str("# TYPE lascito_snoozed gauge\n");
    out.push_str(&format!("lascito_snoozed {is_snoozed}\n"));

    let mut resp = (StatusCode::OK, out).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    resp
}
