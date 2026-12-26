//! Isolated Dry-Run Simulation mode.
//!
//! Hard guarantee: simulation ALWAYS targets `DeliveryTarget::SimulationOnly(owner.simulation_email)`
//! and NEVER reads or sends to real recipient or guardian email addresses.

use axum::extract::State;
use axum::http::HeaderMap;
use axum::Json;
use axum_extra::extract::cookie::CookieJar;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::api::{now_utc, require_session, require_session_csrf, AppState};
use crate::crypto::{random_token_b64url, sha256_hex};
use crate::error::{AppError, AppResult};
use crate::notify::{enqueue_email, DeliveryTarget};
use crate::state_machine::append_audit;

pub async fn get_status(State(state): State<AppState>, jar: CookieJar) -> AppResult<Json<Value>> {
    let _sess = require_session(&state, &jar).await?;
    let sim_email: String =
        sqlx::query_scalar("SELECT simulation_email FROM owner_account WHERE id = 1")
            .fetch_one(&state.pool)
            .await?;

    let run = sqlx::query(
        "SELECT id, state, reminder_sent_count, guardian_pause_count, send_emails, started_at, updated_at, completed_at
         FROM simulation_runs ORDER BY started_at DESC LIMIT 1",
    )
    .fetch_optional(&state.pool)
    .await?;

    let Some(r) = run else {
        return Ok(Json(json!({
            "active": false,
            "simulation_email": sim_email,
            "messages": [],
        })));
    };

    let run_id: String = r.get("id");
    let msgs = sqlx::query(
        "SELECT id, stage, target_email, subject, body_preview, portal_url, guardian_url, dispatched_via_smtp, created_at
         FROM simulation_messages WHERE run_id = ? ORDER BY id ASC",
    )
    .bind(&run_id)
    .fetch_all(&state.pool)
    .await?
    .into_iter()
    .map(|m| {
        json!({
            "id": m.get::<i64, _>("id"),
            "stage": m.get::<String, _>("stage"),
            "target_email": m.get::<String, _>("target_email"),
            "subject": m.get::<String, _>("subject"),
            "body_preview": m.get::<String, _>("body_preview"),
            "portal_url": m.get::<Option<String>, _>("portal_url"),
            "guardian_url": m.get::<Option<String>, _>("guardian_url"),
            "dispatched_via_smtp": m.get::<i64, _>("dispatched_via_smtp") != 0,
            "created_at": m.get::<i64, _>("created_at"),
        })
    })
    .collect::<Vec<_>>();

    Ok(Json(json!({
        "active": true,
        "simulation_email": sim_email,
        "run": {
            "id": run_id,
            "state": r.get::<String, _>("state"),
            "reminder_sent_count": r.get::<i64, _>("reminder_sent_count"),
            "guardian_pause_count": r.get::<i64, _>("guardian_pause_count"),
            "send_emails": r.get::<i64, _>("send_emails") != 0,
            "started_at": r.get::<i64, _>("started_at"),
            "updated_at": r.get::<i64, _>("updated_at"),
            "completed_at": r.get::<Option<i64>, _>("completed_at"),
        },
        "messages": msgs,
    })))
}

#[derive(Deserialize)]
pub struct StartSimReq {
    pub send_emails: Option<bool>,
}

pub async fn start(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(req): Json<StartSimReq>,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    let now = now_utc();
    let run_id = Uuid::new_v4().to_string();

    sqlx::query(
        "DELETE FROM delivery_tokens WHERE purpose IN ('portal_simulation', 'guardian_simulation')",
    )
    .execute(&state.pool)
    .await?;
    sqlx::query("DELETE FROM simulation_runs")
        .execute(&state.pool)
        .await?;

    sqlx::query(
        "INSERT INTO simulation_runs (id, state, reminder_sent_count, guardian_pause_count, send_emails, started_at, updated_at)
         VALUES (?, 'ARMED', 0, 0, ?, ?, ?)",
    )
    .bind(&run_id)
    .bind(if req.send_emails.unwrap_or(false) { 1 } else { 0 })
    .bind(now)
    .bind(now)
    .execute(&state.pool)
    .await?;

    append_audit(
        &state.pool,
        "simulation",
        "started",
        "owner",
        Some(json!({ "run_id": run_id })),
        now,
    )
    .await?;
    Ok(Json(
        json!({ "ok": true, "run_id": run_id, "state": "ARMED" }),
    ))
}

pub async fn step(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    let now = now_utc();

    let sim_email: String =
        sqlx::query_scalar("SELECT simulation_email FROM owner_account WHERE id = 1")
            .fetch_one(&state.pool)
            .await?;

    let run = sqlx::query(
        "SELECT id, state, reminder_sent_count, guardian_pause_count, send_emails
         FROM simulation_runs ORDER BY started_at DESC LIMIT 1",
    )
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::bad_request("no active simulation run"))?;

    let run_id: String = run.get("id");
    let cur_state: String = run.get("state");
    let send_emails = run.get::<i64, _>("send_emails") != 0;
    let sim_target = DeliveryTarget::SimulationOnly(sim_email.clone());

    let (next_state, subject, body, portal_url, guardian_url) = match cur_state.as_str() {
        "ARMED" => (
            "REMINDER_N",
            "Check-in reminder (1/3)",
            "Simulated reminder sent only to your simulation email address.".to_string(),
            None,
            None,
        ),
        "REMINDER_N" => (
            "GRACE",
            "Final grace period",
            "Simulated urgent grace-period alert.".to_string(),
            None,
            None,
        ),
        "GRACE" => {
            let raw = random_token_b64url();
            sqlx::query(
                "INSERT INTO delivery_tokens (id, token_hash, purpose, simulation_run_id, created_at, expires_at)
                 VALUES (?, ?, 'guardian_simulation', ?, ?, ?)",
            )
            .bind(Uuid::new_v4().to_string())
            .bind(sha256_hex(raw.as_bytes()))
            .bind(&run_id)
            .bind(now)
            .bind(now + 3600)
            .execute(&state.pool)
            .await?;
            let url = format!("{}/g/{}", state.config.public_url, raw);
            (
                "GUARDIAN_PINGED",
                "Guardian verification request",
                format!("Simulated Guardian check email.\nPreview pause page: {}", url),
                None,
                Some(url),
            )
        }
        "GUARDIAN_PINGED" | "PAUSED_BY_GUARDIAN" => {
            // Note: we deliberately select ONLY recipient id/name (NEVER real recipient emails!)
            let rec_opt = sqlx::query("SELECT id, name FROM recipients ORDER BY created_at ASC LIMIT 1")
                .fetch_optional(&state.pool)
                .await?;
            let mut p_url = None;
            let body = if let Some(rec) = rec_opt {
                let rid: String = rec.get("id");
                let rname: String = rec.get("name");
                let raw = random_token_b64url();
                sqlx::query(
                    "INSERT INTO delivery_tokens (id, token_hash, purpose, recipient_id, simulation_run_id, created_at, expires_at)
                     VALUES (?, ?, 'portal_simulation', ?, ?, ?, ?)",
                )
                .bind(Uuid::new_v4().to_string())
                .bind(sha256_hex(raw.as_bytes()))
                .bind(&rid)
                .bind(&run_id)
                .bind(now)
                .bind(now + 3600)
                .execute(&state.pool)
                .await?;
                let url = format!("{}/p/{}", state.config.public_url, raw);
                p_url = Some(url.clone());
                format!("Simulated envelope delivery preview for '{}'. Real recipient email was NOT read or contacted.\nPortal preview: {}", rname, url)
            } else {
                "Simulated delivery stage reached (no recipients created yet).".to_string()
            };
            ("DELIVERING", "Envelope delivery preview", body, p_url, None)
        }
        "DELIVERING" => (
            "DELIVERED_LOCKED",
            "Simulation complete (DELIVERED_LOCKED)",
            "In a live run, Lascito now enters read-only DELIVERED_LOCKED mode. Live state was NOT modified.".to_string(),
            None,
            None,
        ),
        _ => return Err(AppError::bad_request("simulation already completed")),
    };

    let formatted_subject = sim_target.format_subject(subject);
    if send_emails {
        enqueue_email(
            &state.pool,
            &format!("sim-{}-{}", run_id, next_state),
            sim_target.clone(),
            subject,
            &body,
            None,
            now,
        )
        .await?;
    }

    sqlx::query(
        "INSERT INTO simulation_messages (run_id, stage, target_email, subject, body_preview, portal_url, guardian_url, dispatched_via_smtp, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&run_id)
    .bind(next_state)
    .bind(sim_target.address())
    .bind(&formatted_subject)
    .bind(&body)
    .bind(&portal_url)
    .bind(&guardian_url)
    .bind(if send_emails { 1 } else { 0 })
    .bind(now)
    .execute(&state.pool)
    .await?;

    let completed = if next_state == "DELIVERED_LOCKED" {
        Some(now)
    } else {
        None
    };
    sqlx::query(
        "UPDATE simulation_runs SET state = ?, updated_at = ?, completed_at = ? WHERE id = ?",
    )
    .bind(next_state)
    .bind(now)
    .bind(completed)
    .bind(&run_id)
    .execute(&state.pool)
    .await?;

    Ok(Json(json!({
        "ok": true,
        "state": next_state,
        "target_email": sim_target.address(),
        "portal_url": portal_url,
        "guardian_url": guardian_url,
    })))
}

pub async fn reset(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    sqlx::query(
        "DELETE FROM delivery_tokens WHERE purpose IN ('portal_simulation', 'guardian_simulation')",
    )
    .execute(&state.pool)
    .await?;
    sqlx::query("DELETE FROM simulation_runs")
        .execute(&state.pool)
        .await?;
    Ok(Json(json!({ "ok": true })))
}
