//! Background scheduler driving the UTC state machine, email outbox drain,
//! Telegram 1-tap check-in polling, and periodic SMTP health checks.

use std::sync::Arc;
use std::time::Duration;

use sqlx::SqlitePool;
use tracing::{error, info};

use crate::config::Config;
use crate::crypto::SecretKey;
use crate::notify::{
    check_smtp_health, drain_outbox, enqueue_email, poll_telegram_checkins, send_telegram_message,
    DeliveryTarget,
};
use crate::state_machine::{tick, Clock, SideEffect, SystemClock};

pub fn spawn_scheduler(
    pool: SqlitePool,
    config: Config,
    master_key: Arc<SecretKey>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let clock = SystemClock;
        let mut last_smtp_health: i64 = 0;
        let mut interval = tokio::time::interval(Duration::from_secs(config.scheduler_secs));
        info!(interval_secs = config.scheduler_secs, "scheduler started");

        loop {
            interval.tick().await;
            let now = clock.now_utc();

            if let Err(e) = poll_telegram_checkins(&pool, &master_key, now).await {
                error!(error = ?e, "telegram polling failed");
            }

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
        }
    })
}

async fn handle_side_effect(
    pool: &SqlitePool,
    config: &Config,
    master_key: &SecretKey,
    fx: SideEffect,
    now: i64,
) -> anyhow::Result<()> {
    let owner_email: Option<String> =
        sqlx::query_scalar("SELECT email FROM owner_account WHERE id = 1")
            .fetch_optional(pool)
            .await?;

    match fx {
        SideEffect::SendReminder {
            reminder_number,
            total_reminders,
            quick_checkin_token,
        } => {
            let link = format!("{}/checkin/{}", config.public_url, quick_checkin_token);
            let msg = format!(
                "Lascito check-in reminder ({}/{}).\n\nConfirm you are safe:\n{}\n",
                reminder_number, total_reminders, link
            );
            if let Some(email) = owner_email {
                enqueue_email(
                    pool,
                    &format!("reminder-{}-{}", now, reminder_number),
                    DeliveryTarget::Live(email),
                    &format!(
                        "Lascito — Check-in reminder ({}/{})",
                        reminder_number, total_reminders
                    ),
                    &msg,
                    None,
                    now,
                )
                .await?;
            }
            let _ = send_telegram_message(pool, master_key, &msg, true).await;
        }
        SideEffect::EnterGrace {
            quick_checkin_token,
        } => {
            let link = format!("{}/checkin/{}", config.public_url, quick_checkin_token);
            let msg = format!(
                "URGENT — Lascito entered the final grace period before contacting your guardian / delivering envelopes.\n\nConfirm you are safe:\n{}\n",
                link
            );
            if let Some(email) = owner_email {
                enqueue_email(
                    pool,
                    &format!("grace-{}", now),
                    DeliveryTarget::Live(email),
                    "URGENT: Lascito — Final grace period",
                    &msg,
                    None,
                    now,
                )
                .await?;
            }
            let _ = send_telegram_message(pool, master_key, &msg, true).await;
        }
        SideEffect::PingGuardian {
            guardian_id,
            guardian_name,
            guardian_email,
            guardian_locale,
            guardian_token,
        } => {
            let link = format!("{}/g/{}", config.public_url, guardian_token);
            let (subject, body) = if guardian_locale == "en" {
                (
                    "Lascito — Trusted contact check".to_string(),
                    format!(
                        "Hello {},\n\nYou were designated as a trusted contact. The owner has not checked in recently.\nIf everything is fine, you can pause delivery here:\n{}\n",
                        guardian_name, link
                    ),
                )
            } else {
                (
                    "Lascito — Verifica contatto fidato".to_string(),
                    format!(
                        "Ciao {},\n\nsei stato indicato come contatto fidato. Non riceviamo un check-in recente dal proprietario.\nSe va tutto bene, puoi mettere in pausa la consegna da qui:\n{}\n",
                        guardian_name, link
                    ),
                )
            };
            enqueue_email(
                pool,
                &format!("guardian-{}-{}", guardian_id, now),
                DeliveryTarget::Live(guardian_email),
                &subject,
                &body,
                None,
                now,
            )
            .await?;
        }
        SideEffect::DeliverRecipient {
            recipient_id,
            recipient_name,
            recipient_email,
            recipient_locale,
            security_tier,
            delivery_mode: _,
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
            let (subject, body) = if recipient_locale == "en" {
                (
                    "A personal message left for you".to_string(),
                    format!(
                        "Hello {},\n\nA personal envelope has been left for you. You can open it privately here:\n{}\n",
                        recipient_name, link
                    ),
                )
            } else {
                (
                    "Un messaggio personale lasciato per te".to_string(),
                    format!(
                        "Ciao {},\n\nè stata lasciata una busta personale per te. Puoi aprirla in modo privato da questo link:\n{}\n",
                        recipient_name, link
                    ),
                )
            };
            enqueue_email(
                pool,
                &format!("deliver-{}", recipient_id),
                DeliveryTarget::Live(recipient_email),
                &subject,
                &body,
                None,
                now,
            )
            .await?;
        }
        SideEffect::LockedComplete => {
            let _ = send_telegram_message(
                pool,
                master_key,
                "Lascito: all active envelopes have been queued for delivery. Switch is now DELIVERED_LOCKED (read-only).",
                false,
            )
            .await;
        }
    }
    Ok(())
}
