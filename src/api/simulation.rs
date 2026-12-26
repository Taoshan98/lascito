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
use crate::crypto::{decrypt_db_field, random_token_b64url, sha256_hex};
use crate::error::{AppError, AppResult};
use crate::notify::templates::{
    load_tier1_direct_email_content, render_grace_email, render_guardian_email,
    render_recipient_email, render_reminder_email,
};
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

struct SimMsg {
    subject: String,
    body_text: String,
    body_html: Option<String>,
    portal_url: Option<String>,
    guardian_url: Option<String>,
}

pub async fn step(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    let now = now_utc();

    let owner_row =
        sqlx::query("SELECT username, simulation_email, locale FROM owner_account WHERE id = 1")
            .fetch_one(&state.pool)
            .await?;
    let owner_name: String = owner_row.get("username");
    let sim_email: String = owner_row.get("simulation_email");
    let owner_locale: String = owner_row.get("locale");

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

    let (next_state, msgs): (&str, Vec<SimMsg>) = match cur_state.as_str() {
        "ARMED" => {
            let tpl = render_reminder_email(
                &owner_locale,
                &owner_name,
                1,
                3,
                &format!("{}/checkin/simulation-demo", state.config.public_url),
            );
            (
                "REMINDER_N",
                vec![SimMsg {
                    subject: tpl.subject,
                    body_text: tpl.text,
                    body_html: Some(tpl.html),
                    portal_url: None,
                    guardian_url: None,
                }],
            )
        }
        "REMINDER_N" => {
            let tpl = render_grace_email(
                &owner_locale,
                &owner_name,
                &format!("{}/checkin/simulation-demo", state.config.public_url),
            );
            (
                "GRACE",
                vec![SimMsg {
                    subject: tpl.subject,
                    body_text: tpl.text,
                    body_html: Some(tpl.html),
                    portal_url: None,
                    guardian_url: None,
                }],
            )
        }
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
            let tpl = render_guardian_email(&owner_locale, "Simulated Guardian", &owner_name, &url);
            (
                "GUARDIAN_PINGED",
                vec![SimMsg {
                    subject: tpl.subject,
                    body_text: tpl.text,
                    body_html: Some(tpl.html),
                    portal_url: None,
                    guardian_url: Some(url),
                }],
            )
        }
        "GUARDIAN_PINGED" | "PAUSED_BY_GUARDIAN" => {
            // Hard isolation: deliberately omit `email` column — real recipient emails are NEVER read!
            let rec_rows = sqlx::query(
                "SELECT id, name, locale, security_tier, delivery_mode, split_part_a_enc
                 FROM recipients
                 WHERE status = 'active'
                 ORDER BY created_at ASC",
            )
            .fetch_all(&state.pool)
            .await?;

            if rec_rows.is_empty() {
                let text = if owner_locale == "en" {
                    "Simulated delivery stage reached (no active recipients configured yet)."
                } else {
                    "Fase di consegna simulata raggiunta (nessun destinatario attivo ancora configurato)."
                };
                (
                    "DELIVERING",
                    vec![SimMsg {
                        subject: if owner_locale == "en" {
                            "Envelope delivery preview".to_string()
                        } else {
                            "Anteprima consegna buste".to_string()
                        },
                        body_text: text.to_string(),
                        body_html: None,
                        portal_url: None,
                        guardian_url: None,
                    }],
                )
            } else {
                let mut out = Vec::with_capacity(rec_rows.len());
                for rec in rec_rows {
                    let rid: String = rec.get("id");
                    let rname: String = rec.get("name");
                    let rlocale: String = rec.get("locale");
                    let rtier: String = rec.get("security_tier");
                    let rmode: String = rec.get("delivery_mode");
                    let split_a_enc: Option<String> = rec.get("split_part_a_enc");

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

                    let mut url = format!("{}/p/{}", state.config.public_url, raw);
                    if rtier == "split_channel" {
                        if let Some(enc) = split_a_enc {
                            if let Ok(part_a) = decrypt_db_field(
                                &state.master_key,
                                &format!("recipient:split_a:{}", rid),
                                &enc,
                            ) {
                                url = format!("{}#{}", url, String::from_utf8_lossy(&part_a));
                            }
                        }
                    }

                    // Strict Tier 1 only direct email preview (returns empty for Tier 2 & 3).
                    let direct = load_tier1_direct_email_content(
                        &state.pool,
                        &state.master_key,
                        &rid,
                        &rtier,
                        &rmode,
                    )
                    .await?;
                    let tpl = render_recipient_email(
                        &rlocale,
                        &rname,
                        &owner_name,
                        &url,
                        &direct,
                        rtier == "split_channel",
                    );
                    let subj = format!("{} — {}", tpl.subject, rname);
                    out.push(SimMsg {
                        subject: subj,
                        body_text: tpl.text,
                        body_html: Some(tpl.html),
                        portal_url: Some(url),
                        guardian_url: None,
                    });
                }
                ("DELIVERING", out)
            }
        }
        "DELIVERING" => {
            let (subj, text) = if owner_locale == "en" {
                (
                    "Simulation complete",
                    "In a live run, Lascito now locks the vault in read-only mode. Live state was NOT modified.",
                )
            } else {
                (
                    "Simulazione completata",
                    "In un’esecuzione reale, Lascito ora blocca l’archivio in sola lettura. Lo stato reale NON è stato modificato.",
                )
            };
            (
                "DELIVERED_LOCKED",
                vec![SimMsg {
                    subject: subj.to_string(),
                    body_text: text.to_string(),
                    body_html: None,
                    portal_url: None,
                    guardian_url: None,
                }],
            )
        }
        _ => return Err(AppError::bad_request("simulation already completed")),
    };

    let mut last_portal_url: Option<String> = None;
    let mut last_guardian_url: Option<String> = None;

    for (idx, m) in msgs.into_iter().enumerate() {
        let formatted_subject = sim_target.format_subject(&m.subject);
        if send_emails {
            enqueue_email(
                &state.pool,
                &format!("sim-{}-{}-{}", run_id, next_state, idx),
                sim_target.clone(),
                &m.subject,
                &m.body_text,
                m.body_html.as_deref(),
                now,
            )
            .await?;
        }

        if m.portal_url.is_some() {
            last_portal_url = m.portal_url.clone();
        }
        if m.guardian_url.is_some() {
            last_guardian_url = m.guardian_url.clone();
        }

        sqlx::query(
            "INSERT INTO simulation_messages (run_id, stage, target_email, subject, body_preview, portal_url, guardian_url, dispatched_via_smtp, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&run_id)
        .bind(next_state)
        .bind(sim_target.address())
        .bind(&formatted_subject)
        .bind(&m.body_text)
        .bind(&m.portal_url)
        .bind(&m.guardian_url)
        .bind(if send_emails { 1 } else { 0 })
        .bind(now)
        .execute(&state.pool)
        .await?;
    }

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
        "portal_url": last_portal_url,
        "guardian_url": last_guardian_url,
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
