//! Background scheduler driving the UTC state machine, email outbox drain,
//! Telegram 1-tap check-in polling, and periodic SMTP health checks.

use std::sync::Arc;
use std::time::Duration;

use sqlx::{Row, SqlitePool};
use tracing::{error, info};

use crate::config::Config;
use crate::crypto::SecretKey;
use crate::notify::channels::{dispatch_channels, NotificationPayload, NotifyEventKind};
use crate::notify::templates::{
    checkin_button_label, guardian_owner_alert, guardian_telegram_message,
    guardian_unconfirmed_owner_alert, load_tier1_direct_email_content, locked_complete_message,
    render_grace_email, render_guardian_email, render_recipient_email, render_reminder_email,
};
use crate::notify::{
    check_smtp_health, drain_outbox, enqueue_email, load_telegram_config,
    poll_telegram_updates_once_with_base, send_telegram_message, send_telegram_to_chat,
    DeliveryTarget,
};
use crate::state_machine::{
    load_config, load_state, tick, Clock, SideEffect, SwitchLifecycleState, SystemClock,
    SECS_PER_DAY,
};

/// Dedicated Telegram long-polling loop (`timeout=25s`, 35s HTTP client timeout)
/// delivering near-instant `< 200ms` button/command responses independent of the 30s scheduler.
pub fn spawn_telegram_poller(
    pool: SqlitePool,
    master_key: Arc<SecretKey>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let client = match reqwest::Client::builder()
            .timeout(Duration::from_secs(35))
            .build()
        {
            Ok(c) => c,
            Err(e) => {
                error!(error = ?e, "failed to construct Telegram HTTP client");
                return;
            }
        };
        let clock = SystemClock;
        let mut backoff_secs: u64 = 2;
        info!("telegram long-poller started");

        loop {
            let tg_ready = match load_telegram_config(&pool, &master_key).await {
                Ok(tg) => {
                    tg.enabled
                        && !tg.owner_chat_id.trim().is_empty()
                        && tg
                            .bot_token
                            .as_deref()
                            .map(|s| !s.trim().is_empty())
                            .unwrap_or(false)
                }
                Err(_) => false,
            };

            if !tg_ready {
                tokio::time::sleep(Duration::from_secs(5)).await;
                backoff_secs = 2;
                continue;
            }

            let now = clock.now_utc();
            match poll_telegram_updates_once_with_base(
                &client,
                &pool,
                &master_key,
                "https://api.telegram.org",
                25,
                now,
            )
            .await
            {
                Ok(_) => {
                    backoff_secs = 2;
                }
                Err(e) => {
                    error!(error = ?e, retry_secs = backoff_secs, "telegram long-polling error");
                    tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
                    backoff_secs = (backoff_secs * 2).min(30);
                }
            }
        }
    })
}

pub fn spawn_scheduler(
    pool: SqlitePool,
    config: Config,
    master_key: Arc<SecretKey>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let clock = SystemClock;
        let mut last_smtp_health: i64 = 0;
        let mut last_s3_snapshot: i64 = 0;
        let mut last_guardian_ping: i64 = 0;
        let mut interval = tokio::time::interval(Duration::from_secs(config.scheduler_secs));
        info!(interval_secs = config.scheduler_secs, "scheduler started");

        loop {
            interval.tick().await;
            let now = clock.now_utc();

            match tick(&pool, now).await {
                Ok(effects) => {
                    for fx in effects {
                        if let Err(e) =
                            handle_side_effect(&pool, &config, &master_key, fx, now).await
                        {
                            error!(error = ?e, "failed handling state machine side effect");
                        }
                    }
                }
                Err(e) => error!(error = ?e, "state machine tick failed"),
            }

            if let Err(e) = drain_outbox(&pool, &master_key, now).await {
                error!(error = ?e, "email outbox drain failed");
            }

            if now - last_smtp_health >= config.smtp_health_secs as i64 {
                last_smtp_health = now;
                let _ = check_smtp_health(&pool, &master_key, now).await;
            }

            if now - last_s3_snapshot >= 86_400 {
                last_s3_snapshot = now;
                let _ = crate::storage::s3::run_scheduled_db_snapshot_if_enabled(
                    &pool,
                    &master_key,
                    &config.data_dir,
                    now,
                )
                .await;
            }

            if now - last_guardian_ping >= 86_400 {
                last_guardian_ping = now;
                if let Err(e) = run_guardian_periodic_pings(&pool, &config, &master_key, now).await
                {
                    error!(error = ?e, "periodic guardian ping check failed");
                }
            }
        }
    })
}

/// Daily opt-in reachability check for enabled guardians while switch is `ARMED`.
/// Alerts the owner once per cycle if a guardian remains unconfirmed for 14+ days.
pub async fn run_guardian_periodic_pings(
    pool: &SqlitePool,
    config: &Config,
    master_key: &SecretKey,
    now: i64,
) -> anyhow::Result<usize> {
    let cfg = load_config(pool).await?;
    let snap = load_state(pool).await?;
    if !cfg.guardian_ping_enabled || snap.state != SwitchLifecycleState::Armed {
        return Ok(0);
    }

    let owner_locale: String = sqlx::query_scalar("SELECT locale FROM owner_account WHERE id = 1")
        .fetch_optional(pool)
        .await?
        .unwrap_or_else(|| "it".to_string());
    let interval_secs = cfg.guardian_ping_interval_days * SECS_PER_DAY;
    let alert_after_secs = 14 * SECS_PER_DAY;

    let rows = sqlx::query(
        "SELECT id, name, last_ping_sent_at, last_confirmed_at, unconfirmed_alerted_at
         FROM guardians WHERE enabled = 1",
    )
    .fetch_all(pool)
    .await?;

    let mut actions = 0usize;
    for r in rows {
        let gid: String = r.get("id");
        let gname: String = r.get("name");
        let last_ping: Option<i64> = r.get("last_ping_sent_at");
        let last_conf: Option<i64> = r.get("last_confirmed_at");
        let alerted_at: Option<i64> = r.get("unconfirmed_alerted_at");

        let ping_due = match last_ping {
            None => true,
            Some(ts) => now - ts >= interval_secs,
        };
        if ping_due {
            let _ = crate::api::guardians::send_guardian_confirm_ping(
                pool,
                master_key,
                &config.public_url,
                &gid,
                now,
            )
            .await?;
            actions += 1;
            continue;
        }

        if let Some(sent_at) = last_ping {
            let confirmed_since_ping = last_conf.map(|c| c >= sent_at).unwrap_or(false);
            let already_alerted = alerted_at.map(|a| a >= sent_at).unwrap_or(false);
            if !confirmed_since_ping && !already_alerted && now - sent_at >= alert_after_secs {
                let (title, message) = guardian_unconfirmed_owner_alert(&owner_locale, &gname);
                let _ = send_telegram_message(pool, master_key, &message, false, None).await;
                let _ = dispatch_channels(
                    pool,
                    master_key,
                    &NotificationPayload {
                        event: NotifyEventKind::GuardianAlert,
                        severity: "warning",
                        title,
                        message,
                        checkin_url: None,
                        checkin_label: None,
                        timestamp: now,
                    },
                )
                .await;
                sqlx::query("UPDATE guardians SET unconfirmed_alerted_at = ? WHERE id = ?")
                    .bind(now)
                    .bind(&gid)
                    .execute(pool)
                    .await?;
                actions += 1;
            }
        }
    }
    Ok(actions)
}

pub async fn handle_side_effect(
    pool: &SqlitePool,
    config: &Config,
    master_key: &SecretKey,
    fx: SideEffect,
    now: i64,
) -> anyhow::Result<()> {
    let owner_row = sqlx::query("SELECT username, email, locale FROM owner_account WHERE id = 1")
        .fetch_optional(pool)
        .await?;
    let (owner_name, owner_email, owner_locale) = match owner_row {
        Some(r) => (
            r.get::<String, _>("username"),
            Some(r.get::<String, _>("email")),
            r.get::<String, _>("locale"),
        ),
        None => ("Owner".to_string(), None, "it".to_string()),
    };

    match fx {
        SideEffect::SendReminder {
            reminder_number,
            total_reminders,
            quick_checkin_token,
        } => {
            let link = format!("{}/checkin/{}", config.public_url, quick_checkin_token);
            let email_tpl = render_reminder_email(
                &owner_locale,
                &owner_name,
                reminder_number,
                total_reminders,
                &link,
            );
            if let Some(email) = owner_email {
                enqueue_email(
                    pool,
                    &format!("reminder-{}-{}", now, reminder_number),
                    DeliveryTarget::Live(email),
                    &email_tpl.subject,
                    &email_tpl.text,
                    Some(&email_tpl.html),
                    now,
                )
                .await?;
            }
            let btn = checkin_button_label(&owner_locale);
            let _ = send_telegram_message(pool, master_key, &email_tpl.text, true, Some(btn)).await;
            let _ = dispatch_channels(
                pool,
                master_key,
                &NotificationPayload {
                    event: NotifyEventKind::CheckinReminder,
                    severity: "warning",
                    title: email_tpl.subject,
                    message: email_tpl.text,
                    checkin_url: Some(link),
                    checkin_label: Some(btn.to_string()),
                    timestamp: now,
                },
            )
            .await;
        }
        SideEffect::EnterGrace {
            quick_checkin_token,
        } => {
            let link = format!("{}/checkin/{}", config.public_url, quick_checkin_token);
            let email_tpl = render_grace_email(&owner_locale, &owner_name, &link);
            if let Some(email) = owner_email {
                enqueue_email(
                    pool,
                    &format!("grace-{}", now),
                    DeliveryTarget::Live(email),
                    &email_tpl.subject,
                    &email_tpl.text,
                    Some(&email_tpl.html),
                    now,
                )
                .await?;
            }
            let btn = checkin_button_label(&owner_locale);
            let _ = send_telegram_message(pool, master_key, &email_tpl.text, true, Some(btn)).await;
            let _ = dispatch_channels(
                pool,
                master_key,
                &NotificationPayload {
                    event: NotifyEventKind::GraceUrgent,
                    severity: "failure",
                    title: email_tpl.subject,
                    message: email_tpl.text,
                    checkin_url: Some(link),
                    checkin_label: Some(btn.to_string()),
                    timestamp: now,
                },
            )
            .await;
        }
        SideEffect::PingGuardian {
            guardian_id,
            guardian_name,
            guardian_email,
            guardian_telegram_chat_id,
            guardian_locale,
            guardian_token,
        } => {
            let link = format!("{}/g/{}", config.public_url, guardian_token);
            let email_tpl =
                render_guardian_email(&guardian_locale, &guardian_name, &owner_name, &link);
            enqueue_email(
                pool,
                &format!("guardian-{}-{}", guardian_id, now),
                DeliveryTarget::Live(guardian_email),
                &email_tpl.subject,
                &email_tpl.text,
                Some(&email_tpl.html),
                now,
            )
            .await?;

            if let Some(chat_id) = guardian_telegram_chat_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let tg_msg =
                    guardian_telegram_message(&guardian_locale, &guardian_name, &owner_name, &link);
                let _ =
                    send_telegram_to_chat(pool, master_key, chat_id, &tg_msg, false, None).await;
            }

            let (title, message) = guardian_owner_alert(&owner_locale, &guardian_name);
            let _ = dispatch_channels(
                pool,
                master_key,
                &NotificationPayload {
                    event: NotifyEventKind::GuardianAlert,
                    severity: "warning",
                    title,
                    message,
                    checkin_url: None,
                    checkin_label: None,
                    timestamp: now,
                },
            )
            .await;
        }
        SideEffect::DeliverRecipient {
            recipient_id,
            recipient_name,
            recipient_email,
            recipient_locale,
            security_tier,
            delivery_mode,
            portal_token,
            split_part_a_enc,
        } => {
            let mut link = format!("{}/p/{}", config.public_url, portal_token);
            if security_tier == "split_channel" {
                if let Some(enc) = split_part_a_enc {
                    if let Ok(part_a) = crate::crypto::decrypt_db_field(
                        master_key,
                        &format!("recipient:split_a:{}", recipient_id),
                        &enc,
                    ) {
                        let frag = String::from_utf8_lossy(&part_a);
                        link = format!("{}#{}", link, frag);
                    }
                }
            }

            // Hard guarantee: returns empty content for Tier 2 and Tier 3!
            let direct = load_tier1_direct_email_content(
                pool,
                master_key,
                &recipient_id,
                &security_tier,
                &delivery_mode,
            )
            .await?;
            let email_tpl = render_recipient_email(
                &recipient_locale,
                &recipient_name,
                &owner_name,
                &link,
                &direct,
                security_tier == "split_channel",
            );
            enqueue_email(
                pool,
                &format!("deliver-{}", recipient_id),
                DeliveryTarget::Live(recipient_email),
                &email_tpl.subject,
                &email_tpl.text,
                Some(&email_tpl.html),
                now,
            )
            .await?;
        }
        SideEffect::LockedComplete => {
            let (title, message) = locked_complete_message(&owner_locale);
            let _ = send_telegram_message(pool, master_key, &message, false, None).await;
            let _ = dispatch_channels(
                pool,
                master_key,
                &NotificationPayload {
                    event: NotifyEventKind::DeliveryStarted,
                    severity: "failure",
                    title,
                    message,
                    checkin_url: None,
                    checkin_label: None,
                    timestamp: now,
                },
            )
            .await;
        }
    }
    Ok(())
}
