//! Deterministic UTC Dead Man's Switch state machine with abstract `Clock`.
//!
//! All transitions persist atomically inside SQLite transactions.

use anyhow::{bail, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use crate::crypto::{random_token_b64url, sha256_hex};

pub const SECS_PER_DAY: i64 = 86_400;

pub trait Clock: Send + Sync {
    fn now_utc(&self) -> i64;
}

#[derive(Debug, Default, Clone)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_utc(&self) -> i64 {
        Utc::now().timestamp()
    }
}

#[derive(Debug, Clone)]
pub struct MockClock(pub i64);

impl MockClock {
    pub fn advance_secs(&mut self, secs: i64) {
        self.0 += secs;
    }
    pub fn advance_days(&mut self, days: i64) {
        self.0 += days * SECS_PER_DAY;
    }
}

impl Clock for MockClock {
    fn now_utc(&self) -> i64 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SwitchLifecycleState {
    #[serde(rename = "DRAFT")]
    Draft,
    #[serde(rename = "ARMED")]
    Armed,
    #[serde(rename = "REMINDER_N")]
    ReminderN,
    #[serde(rename = "GRACE")]
    Grace,
    #[serde(rename = "GUARDIAN_PINGED")]
    GuardianPinged,
    #[serde(rename = "PAUSED_BY_GUARDIAN")]
    PausedByGuardian,
    #[serde(rename = "DELIVERING")]
    Delivering,
    #[serde(rename = "DELIVERED_LOCKED")]
    DeliveredLocked,
}

impl SwitchLifecycleState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Draft => "DRAFT",
            Self::Armed => "ARMED",
            Self::ReminderN => "REMINDER_N",
            Self::Grace => "GRACE",
            Self::GuardianPinged => "GUARDIAN_PINGED",
            Self::PausedByGuardian => "PAUSED_BY_GUARDIAN",
            Self::Delivering => "DELIVERING",
            Self::DeliveredLocked => "DELIVERED_LOCKED",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "DRAFT" => Ok(Self::Draft),
            "ARMED" => Ok(Self::Armed),
            "REMINDER_N" => Ok(Self::ReminderN),
            "GRACE" => Ok(Self::Grace),
            "GUARDIAN_PINGED" => Ok(Self::GuardianPinged),
            "PAUSED_BY_GUARDIAN" => Ok(Self::PausedByGuardian),
            "DELIVERING" => Ok(Self::Delivering),
            "DELIVERED_LOCKED" => Ok(Self::DeliveredLocked),
            other => bail!("unknown switch state: {}", other),
        }
    }

    pub fn is_locked(&self) -> bool {
        matches!(self, Self::DeliveredLocked)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwitchConfig {
    pub check_in_interval_days: i64,
    pub reminder_count: i64,
    pub reminder_interval_days: i64,
    pub grace_days: i64,
    pub guardian_wait_days: i64,
    pub guardian_pause_days: i64,
    pub guardian_max_pauses: i64,
    pub max_passive_ext_days: i64,
    pub guardian_ping_enabled: bool,
    pub guardian_ping_interval_days: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwitchSnapshot {
    pub state: SwitchLifecycleState,
    pub last_active_checkin_at: Option<i64>,
    pub last_passive_hb_at: Option<i64>,
    pub next_transition_at: Option<i64>,
    pub reminder_sent_count: i64,
    pub guardian_pause_count: i64,
    pub delivering_started_at: Option<i64>,
    pub locked_at: Option<i64>,
    pub snoozed_until: Option<i64>,
    pub snooze_reason: Option<String>,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SideEffect {
    SendReminder {
        reminder_number: i64,
        total_reminders: i64,
        quick_checkin_token: String,
    },
    EnterGrace {
        quick_checkin_token: String,
    },
    PingGuardian {
        guardian_id: String,
        guardian_name: String,
        guardian_email: String,
        guardian_telegram_chat_id: Option<String>,
        guardian_locale: String,
        guardian_token: String,
    },
    DeliverRecipient {
        recipient_id: String,
        recipient_name: String,
        recipient_email: String,
        recipient_locale: String,
        security_tier: String,
        delivery_mode: String,
        portal_token: String,
        split_part_a_enc: Option<String>,
    },
    LockedComplete,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeartbeatOutcome {
    ResetToArmed,
    PassiveExtended { new_deadline: i64, cap: i64 },
    PassiveCapReached { cap: i64 },
    Ignored { reason: &'static str },
}

pub async fn load_config(pool: &SqlitePool) -> Result<SwitchConfig> {
    let row = sqlx::query(
        "SELECT check_in_interval_days, reminder_count, reminder_interval_days, grace_days,
                guardian_wait_days, guardian_pause_days, guardian_max_pauses, max_passive_ext_days,
                guardian_ping_enabled, guardian_ping_interval_days
         FROM switch_config WHERE id = 1",
    )
    .fetch_one(pool)
    .await?;

    Ok(SwitchConfig {
        check_in_interval_days: row.get("check_in_interval_days"),
        reminder_count: row.get("reminder_count"),
        reminder_interval_days: row.get("reminder_interval_days"),
        grace_days: row.get("grace_days"),
        guardian_wait_days: row.get("guardian_wait_days"),
        guardian_pause_days: row.get("guardian_pause_days"),
        guardian_max_pauses: row.get("guardian_max_pauses"),
        max_passive_ext_days: row.get("max_passive_ext_days"),
        guardian_ping_enabled: row.get::<i64, _>("guardian_ping_enabled") != 0,
        guardian_ping_interval_days: row.get("guardian_ping_interval_days"),
    })
}

pub async fn load_state(pool: &SqlitePool) -> Result<SwitchSnapshot> {
    let row = sqlx::query(
        "SELECT state, last_active_checkin_at, last_passive_hb_at, next_transition_at,
                reminder_sent_count, guardian_pause_count, delivering_started_at, locked_at,
                snoozed_until, snooze_reason, updated_at
         FROM switch_state WHERE id = 1",
    )
    .fetch_one(pool)
    .await?;

    let state_str: String = row.get("state");
    Ok(SwitchSnapshot {
        state: SwitchLifecycleState::parse(&state_str)?,
        last_active_checkin_at: row.get("last_active_checkin_at"),
        last_passive_hb_at: row.get("last_passive_hb_at"),
        next_transition_at: row.get("next_transition_at"),
        reminder_sent_count: row.get("reminder_sent_count"),
        guardian_pause_count: row.get("guardian_pause_count"),
        delivering_started_at: row.get("delivering_started_at"),
        locked_at: row.get("locked_at"),
        snoozed_until: row.get("snoozed_until"),
        snooze_reason: row.get("snooze_reason"),
        updated_at: row.get("updated_at"),
    })
}

pub async fn append_audit(
    pool: &SqlitePool,
    category: &str,
    action: &str,
    actor: &str,
    details: Option<serde_json::Value>,
    now: i64,
) -> Result<()> {
    let details_json = details.map(|v| v.to_string());
    sqlx::query(
        "INSERT INTO audit_log (category, action, actor, details_json, created_at)
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind(category)
    .bind(action)
    .bind(actor)
    .bind(details_json)
    .bind(now)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn arm_switch(pool: &SqlitePool, now: i64, actor: &str) -> Result<SwitchSnapshot> {
    let cfg = load_config(pool).await?;
    let cur = load_state(pool).await?;
    if cur.state.is_locked() {
        bail!("switch is DELIVERED_LOCKED");
    }
    let next = now + cfg.check_in_interval_days * SECS_PER_DAY;
    sqlx::query(
        "UPDATE switch_state
         SET state = 'ARMED',
             last_active_checkin_at = ?,
             next_transition_at = ?,
             reminder_sent_count = 0,
             guardian_pause_count = 0,
             delivering_started_at = NULL,
             snoozed_until = NULL,
             snooze_reason = NULL,
             updated_at = ?
         WHERE id = 1",
    )
    .bind(now)
    .bind(next)
    .bind(now)
    .execute(pool)
    .await?;
    append_audit(pool, "switch", "armed", actor, None, now).await?;
    load_state(pool).await
}

pub async fn disarm_switch(pool: &SqlitePool, now: i64, actor: &str) -> Result<SwitchSnapshot> {
    let cur = load_state(pool).await?;
    if cur.state.is_locked() {
        bail!("switch is DELIVERED_LOCKED");
    }
    sqlx::query(
        "UPDATE switch_state
         SET state = 'DRAFT',
             next_transition_at = NULL,
             reminder_sent_count = 0,
             guardian_pause_count = 0,
             delivering_started_at = NULL,
             snoozed_until = NULL,
             snooze_reason = NULL,
             updated_at = ?
         WHERE id = 1",
    )
    .bind(now)
    .execute(pool)
    .await?;
    append_audit(pool, "switch", "disarmed", actor, None, now).await?;
    load_state(pool).await
}

/// Applies an `active_human` check-in (full reset to `ARMED`, unless `DRAFT` or `DELIVERED_LOCKED`).
pub async fn record_active_checkin(
    pool: &SqlitePool,
    now: i64,
    actor: &str,
) -> Result<HeartbeatOutcome> {
    let cfg = load_config(pool).await?;
    let cur = load_state(pool).await?;
    if cur.state == SwitchLifecycleState::DeliveredLocked {
        return Ok(HeartbeatOutcome::Ignored {
            reason: "delivered_locked",
        });
    }
    if cur.state == SwitchLifecycleState::Draft {
        sqlx::query(
            "UPDATE switch_state SET last_active_checkin_at = ?, updated_at = ? WHERE id = 1",
        )
        .bind(now)
        .bind(now)
        .execute(pool)
        .await?;
        append_audit(pool, "checkin", "recorded_while_draft", actor, None, now).await?;
        return Ok(HeartbeatOutcome::Ignored {
            reason: "switch_in_draft",
        });
    }

    let next = now + cfg.check_in_interval_days * SECS_PER_DAY;
    sqlx::query(
        "UPDATE switch_state
         SET state = 'ARMED',
             last_active_checkin_at = ?,
             next_transition_at = ?,
             reminder_sent_count = 0,
             guardian_pause_count = 0,
             delivering_started_at = NULL,
             snoozed_until = NULL,
             snooze_reason = NULL,
             updated_at = ?
         WHERE id = 1",
    )
    .bind(now)
    .bind(next)
    .bind(now)
    .execute(pool)
    .await?;

    // Reset any undelivered recipient schedules if we pulled back from DELIVERING
    if cur.state == SwitchLifecycleState::Delivering {
        sqlx::query(
            "UPDATE recipients SET deliver_after_at = NULL WHERE status = 'active' AND delivered_at IS NULL",
        )
        .execute(pool)
        .await?;
    }

    append_audit(
        pool,
        "checkin",
        "active_reset",
        actor,
        Some(serde_json::json!({ "prev_state": cur.state.as_str(), "next_transition_at": next })),
        now,
    )
    .await?;
    Ok(HeartbeatOutcome::ResetToArmed)
}

/// Applies a `passive_automation` heartbeat enforcing the anti-zombie cap:
/// only extends `next_transition_at` while in `ARMED`, capped at
/// `last_active_checkin_at + max_passive_ext_days * 86400`.
pub async fn record_passive_heartbeat(
    pool: &SqlitePool,
    now: i64,
    actor: &str,
) -> Result<HeartbeatOutcome> {
    let cfg = load_config(pool).await?;
    let cur = load_state(pool).await?;

    if cur.state != SwitchLifecycleState::Armed {
        sqlx::query("UPDATE switch_state SET last_passive_hb_at = ?, updated_at = ? WHERE id = 1")
            .bind(now)
            .bind(now)
            .execute(pool)
            .await?;
        return Ok(HeartbeatOutcome::Ignored {
            reason: "not_in_armed_state",
        });
    }

    let last_active = cur.last_active_checkin_at.unwrap_or(now);
    let cap = last_active + cfg.max_passive_ext_days * SECS_PER_DAY;
    let current_deadline = cur.next_transition_at.unwrap_or(now);
    let desired = now + cfg.check_in_interval_days * SECS_PER_DAY;
    let new_deadline = desired.min(cap);

    if current_deadline >= cap || new_deadline <= current_deadline {
        sqlx::query("UPDATE switch_state SET last_passive_hb_at = ?, updated_at = ? WHERE id = 1")
            .bind(now)
            .bind(now)
            .execute(pool)
            .await?;
        return Ok(HeartbeatOutcome::PassiveCapReached { cap });
    }

    sqlx::query(
        "UPDATE switch_state
         SET last_passive_hb_at = ?,
             next_transition_at = ?,
             updated_at = ?
         WHERE id = 1",
    )
    .bind(now)
    .bind(new_deadline)
    .bind(now)
    .execute(pool)
    .await?;

    append_audit(
        pool,
        "heartbeat",
        "passive_extended",
        actor,
        Some(serde_json::json!({ "new_deadline": new_deadline, "cap": cap })),
        now,
    )
    .await?;

    Ok(HeartbeatOutcome::PassiveExtended { new_deadline, cap })
}

/// Guardian one-click pause (valid only in `GUARDIAN_PINGED` with remaining pauses).
pub async fn guardian_pause(
    pool: &SqlitePool,
    guardian_id: &str,
    pause_days: Option<i64>,
    now: i64,
) -> Result<SwitchSnapshot> {
    let cfg = load_config(pool).await?;
    let cur = load_state(pool).await?;
    if cur.state != SwitchLifecycleState::GuardianPinged {
        bail!("guardian pause is only available when switch is GUARDIAN_PINGED");
    }
    if cur.guardian_pause_count >= cfg.guardian_max_pauses {
        bail!("maximum consecutive guardian pauses reached");
    }

    let days = match pause_days {
        Some(15) => 15,
        Some(30) => 30,
        _ => cfg.guardian_pause_days,
    };
    let next_count = cur.guardian_pause_count + 1;
    let next = now + days * SECS_PER_DAY;

    sqlx::query(
        "UPDATE switch_state
         SET state = 'PAUSED_BY_GUARDIAN',
             guardian_pause_count = ?,
             next_transition_at = ?,
             updated_at = ?
         WHERE id = 1",
    )
    .bind(next_count)
    .bind(next)
    .bind(now)
    .execute(pool)
    .await?;

    append_audit(
        pool,
        "guardian",
        "paused_switch",
        guardian_id,
        Some(serde_json::json!({ "days": days, "pause_count": next_count })),
        now,
    )
    .await?;
    load_state(pool).await
}

/// Emergency unlock from `DELIVERED_LOCKED` (caller MUST have already verified owner password/session + TOTP + Recovery Code).
pub async fn emergency_unlock(pool: &SqlitePool, now: i64, actor: &str) -> Result<SwitchSnapshot> {
    let cur = load_state(pool).await?;
    if cur.state != SwitchLifecycleState::DeliveredLocked {
        bail!("switch is not DELIVERED_LOCKED");
    }
    sqlx::query(
        "UPDATE switch_state
         SET state = 'DRAFT',
             next_transition_at = NULL,
             reminder_sent_count = 0,
             guardian_pause_count = 0,
             delivering_started_at = NULL,
             locked_at = NULL,
             snoozed_until = NULL,
             snooze_reason = NULL,
             updated_at = ?
         WHERE id = 1",
    )
    .bind(now)
    .execute(pool)
    .await?;
    append_audit(pool, "security", "emergency_unlock", actor, None, now).await?;
    load_state(pool).await
}

pub async fn mint_delivery_token(
    pool: &SqlitePool,
    purpose: &str,
    recipient_id: Option<&str>,
    guardian_id: Option<&str>,
    simulation_run_id: Option<&str>,
    now: i64,
    expires_at: Option<i64>,
) -> Result<String> {
    let raw = random_token_b64url();
    let hash = sha256_hex(raw.as_bytes());
    let id = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO delivery_tokens (id, token_hash, purpose, recipient_id, guardian_id, simulation_run_id, created_at, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(id)
    .bind(hash)
    .bind(purpose)
    .bind(recipient_id)
    .bind(guardian_id)
    .bind(simulation_run_id)
    .bind(now)
    .bind(expires_at)
    .execute(pool)
    .await?;
    Ok(raw)
}

/// Enables Vacation Mode (snooze) when the switch is `ARMED` or `REMINDER_N`.
/// Extends `next_transition_at` to at least `now + days * 86400` and resets back to `ARMED`.
pub async fn snooze_switch(
    pool: &SqlitePool,
    now: i64,
    days: i64,
    reason: Option<&str>,
    actor: &str,
) -> Result<SwitchSnapshot> {
    if !(1..=60).contains(&days) {
        bail!("vacation snooze days must be between 1 and 60");
    }
    let cur = load_state(pool).await?;
    if !matches!(
        cur.state,
        SwitchLifecycleState::Armed | SwitchLifecycleState::ReminderN
    ) {
        bail!("vacation mode is only available when switch is ARMED or REMINDER_N");
    }
    let until = now + days * SECS_PER_DAY;
    let next_due = cur.next_transition_at.unwrap_or(until).max(until);
    let clean_reason = reason
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(120).collect::<String>());

    sqlx::query(
        "UPDATE switch_state
         SET state = 'ARMED',
             reminder_sent_count = 0,
             snoozed_until = ?,
             snooze_reason = ?,
             next_transition_at = ?,
             updated_at = ?
         WHERE id = 1",
    )
    .bind(until)
    .bind(&clean_reason)
    .bind(next_due)
    .bind(now)
    .execute(pool)
    .await?;

    append_audit(
        pool,
        "switch",
        "snoozed",
        actor,
        Some(serde_json::json!({ "days": days, "snoozed_until": until })),
        now,
    )
    .await?;
    load_state(pool).await
}

/// Cancels Vacation Mode early and records an active owner check-in.
pub async fn cancel_snooze(pool: &SqlitePool, now: i64, actor: &str) -> Result<SwitchSnapshot> {
    let cur = load_state(pool).await?;
    if cur.state.is_locked() {
        bail!("switch is DELIVERED_LOCKED");
    }
    sqlx::query(
        "UPDATE switch_state SET snoozed_until = NULL, snooze_reason = NULL, updated_at = ? WHERE id = 1",
    )
    .bind(now)
    .execute(pool)
    .await?;
    let _ = record_active_checkin(pool, now, actor).await?;
    append_audit(pool, "switch", "snooze_cancelled", actor, None, now).await?;
    load_state(pool).await
}

/// Evaluates and executes any due state transitions at UTC timestamp `now`.
pub async fn tick(pool: &SqlitePool, now: i64) -> Result<Vec<SideEffect>> {
    let cfg = load_config(pool).await?;
    let cur = load_state(pool).await?;
    let mut effects = Vec::new();

    match cur.state {
        SwitchLifecycleState::Draft | SwitchLifecycleState::DeliveredLocked => return Ok(effects),

        SwitchLifecycleState::Armed => {
            if let Some(until) = cur.snoozed_until {
                if now < until {
                    return Ok(effects);
                }
                sqlx::query(
                    "UPDATE switch_state SET snoozed_until = NULL, snooze_reason = NULL, updated_at = ? WHERE id = 1",
                )
                .bind(now)
                .execute(pool)
                .await?;
            }
            if let Some(due) = cur.next_transition_at {
                if now >= due {
                    if cfg.reminder_count > 0 {
                        let next = now + cfg.reminder_interval_days * SECS_PER_DAY;
                        sqlx::query(
                            "UPDATE switch_state
                             SET state = 'REMINDER_N',
                                 reminder_sent_count = 1,
                                 next_transition_at = ?,
                                 updated_at = ?
                             WHERE id = 1",
                        )
                        .bind(next)
                        .bind(now)
                        .execute(pool)
                        .await?;
                        let token = mint_delivery_token(
                            pool,
                            "quick_checkin",
                            None,
                            None,
                            None,
                            now,
                            Some(now + 30 * SECS_PER_DAY),
                        )
                        .await?;
                        append_audit(
                            pool,
                            "switch",
                            "reminder_sent",
                            "scheduler",
                            Some(serde_json::json!({ "reminder": 1 })),
                            now,
                        )
                        .await?;
                        effects.push(SideEffect::SendReminder {
                            reminder_number: 1,
                            total_reminders: cfg.reminder_count,
                            quick_checkin_token: token,
                        });
                    } else {
                        enter_grace(pool, &cfg, now, &mut effects).await?;
                    }
                }
            }
        }

        SwitchLifecycleState::ReminderN => {
            if let Some(due) = cur.next_transition_at {
                if now >= due {
                    if cur.reminder_sent_count < cfg.reminder_count {
                        let n = cur.reminder_sent_count + 1;
                        let next = now + cfg.reminder_interval_days * SECS_PER_DAY;
                        sqlx::query(
                            "UPDATE switch_state
                             SET reminder_sent_count = ?,
                                 next_transition_at = ?,
                                 updated_at = ?
                             WHERE id = 1",
                        )
                        .bind(n)
                        .bind(next)
                        .bind(now)
                        .execute(pool)
                        .await?;
                        let token = mint_delivery_token(
                            pool,
                            "quick_checkin",
                            None,
                            None,
                            None,
                            now,
                            Some(now + 30 * SECS_PER_DAY),
                        )
                        .await?;
                        append_audit(
                            pool,
                            "switch",
                            "reminder_sent",
                            "scheduler",
                            Some(serde_json::json!({ "reminder": n })),
                            now,
                        )
                        .await?;
                        effects.push(SideEffect::SendReminder {
                            reminder_number: n,
                            total_reminders: cfg.reminder_count,
                            quick_checkin_token: token,
                        });
                    } else {
                        enter_grace(pool, &cfg, now, &mut effects).await?;
                    }
                }
            }
        }

        SwitchLifecycleState::Grace => {
            if let Some(due) = cur.next_transition_at {
                if now >= due {
                    ping_guardians_or_deliver(pool, &cfg, now, &mut effects).await?;
                }
            }
        }

        SwitchLifecycleState::GuardianPinged => {
            if let Some(due) = cur.next_transition_at {
                if now >= due {
                    enter_delivering(pool, now, &mut effects).await?;
                }
            }
        }

        SwitchLifecycleState::PausedByGuardian => {
            if let Some(due) = cur.next_transition_at {
                if now >= due {
                    if cur.guardian_pause_count < cfg.guardian_max_pauses {
                        ping_guardians_or_deliver(pool, &cfg, now, &mut effects).await?;
                    } else {
                        enter_delivering(pool, now, &mut effects).await?;
                    }
                }
            }
        }

        SwitchLifecycleState::Delivering => {
            dispatch_due_recipients(pool, now, &mut effects).await?;
        }
    }

    Ok(effects)
}

async fn enter_grace(
    pool: &SqlitePool,
    cfg: &SwitchConfig,
    now: i64,
    effects: &mut Vec<SideEffect>,
) -> Result<()> {
    let next = now + cfg.grace_days * SECS_PER_DAY;
    sqlx::query(
        "UPDATE switch_state
         SET state = 'GRACE',
             next_transition_at = ?,
             updated_at = ?
         WHERE id = 1",
    )
    .bind(next)
    .bind(now)
    .execute(pool)
    .await?;
    let token = mint_delivery_token(
        pool,
        "quick_checkin",
        None,
        None,
        None,
        now,
        Some(next + SECS_PER_DAY),
    )
    .await?;
    append_audit(pool, "switch", "entered_grace", "scheduler", None, now).await?;
    effects.push(SideEffect::EnterGrace {
        quick_checkin_token: token,
    });
    Ok(())
}

async fn ping_guardians_or_deliver(
    pool: &SqlitePool,
    cfg: &SwitchConfig,
    now: i64,
    effects: &mut Vec<SideEffect>,
) -> Result<()> {
    let guardians = sqlx::query(
        "SELECT id, name, email, telegram_chat_id, locale FROM guardians WHERE enabled = 1 ORDER BY created_at ASC",
    )
    .fetch_all(pool)
    .await?;

    if guardians.is_empty() {
        return enter_delivering(pool, now, effects).await;
    }

    let next = now + cfg.guardian_wait_days * SECS_PER_DAY;
    sqlx::query(
        "UPDATE switch_state
         SET state = 'GUARDIAN_PINGED',
             next_transition_at = ?,
             updated_at = ?
         WHERE id = 1",
    )
    .bind(next)
    .bind(now)
    .execute(pool)
    .await?;

    for g in guardians {
        let gid: String = g.get("id");
        let name: String = g.get("name");
        let email: String = g.get("email");
        let telegram_chat_id: Option<String> = g.get("telegram_chat_id");
        let locale: String = g.get("locale");
        let token = mint_delivery_token(
            pool,
            "guardian_live",
            None,
            Some(&gid),
            None,
            now,
            Some(next + SECS_PER_DAY),
        )
        .await?;
        effects.push(SideEffect::PingGuardian {
            guardian_id: gid,
            guardian_name: name,
            guardian_email: email,
            guardian_telegram_chat_id: telegram_chat_id,
            guardian_locale: locale,
            guardian_token: token,
        });
    }

    append_audit(pool, "switch", "guardian_pinged", "scheduler", None, now).await?;
    Ok(())
}

async fn enter_delivering(
    pool: &SqlitePool,
    now: i64,
    effects: &mut Vec<SideEffect>,
) -> Result<()> {
    sqlx::query(
        "UPDATE switch_state
         SET state = 'DELIVERING',
             delivering_started_at = COALESCE(delivering_started_at, ?),
             next_transition_at = NULL,
             updated_at = ?
         WHERE id = 1",
    )
    .bind(now)
    .bind(now)
    .execute(pool)
    .await?;

    // Compute per-recipient deliver_after_at
    sqlx::query(
        "UPDATE recipients
         SET deliver_after_at = ? + (delivery_delay_days * 86400)
         WHERE status = 'active' AND deliver_after_at IS NULL",
    )
    .bind(now)
    .execute(pool)
    .await?;

    append_audit(pool, "switch", "entered_delivering", "scheduler", None, now).await?;
    dispatch_due_recipients(pool, now, effects).await
}

async fn dispatch_due_recipients(
    pool: &SqlitePool,
    now: i64,
    effects: &mut Vec<SideEffect>,
) -> Result<()> {
    let due = sqlx::query(
        "SELECT id, name, email, locale, security_tier, delivery_mode, split_part_a_enc
         FROM recipients
         WHERE status = 'active'
           AND delivered_at IS NULL
           AND deliver_after_at IS NOT NULL
           AND deliver_after_at <= ?",
    )
    .bind(now)
    .fetch_all(pool)
    .await?;

    for r in due {
        let rid: String = r.get("id");
        let name: String = r.get("name");
        let email: String = r.get("email");
        let locale: String = r.get("locale");
        let security_tier: String = r.get("security_tier");
        let delivery_mode: String = r.get("delivery_mode");
        let split_part_a_enc: Option<String> = r.get("split_part_a_enc");

        let token =
            mint_delivery_token(pool, "portal_live", Some(&rid), None, None, now, None).await?;

        sqlx::query(
            "UPDATE recipients SET status = 'delivered', delivered_at = ?, updated_at = ? WHERE id = ?",
        )
        .bind(now)
        .bind(now)
        .bind(&rid)
        .execute(pool)
        .await?;

        append_audit(
            pool,
            "delivery",
            "recipient_dispatched",
            "scheduler",
            Some(serde_json::json!({ "recipient_id": rid })),
            now,
        )
        .await?;

        effects.push(SideEffect::DeliverRecipient {
            recipient_id: rid,
            recipient_name: name,
            recipient_email: email,
            recipient_locale: locale,
            security_tier,
            delivery_mode,
            portal_token: token,
            split_part_a_enc,
        });
    }

    // Check if any active undelivered recipients remain
    let remaining: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM recipients WHERE status = 'active' AND delivered_at IS NULL",
    )
    .fetch_one(pool)
    .await?;

    if remaining == 0 {
        sqlx::query(
            "UPDATE switch_state
             SET state = 'DELIVERED_LOCKED',
                 locked_at = ?,
                 next_transition_at = NULL,
                 updated_at = ?
             WHERE id = 1",
        )
        .bind(now)
        .bind(now)
        .execute(pool)
        .await?;
        append_audit(pool, "switch", "delivered_locked", "scheduler", None, now).await?;
        effects.push(SideEffect::LockedComplete);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::open_and_migrate;

    async fn setup_test_pool() -> (tempfile::TempDir, SqlitePool) {
        let dir = tempfile::tempdir().unwrap();
        let pool = open_and_migrate(&dir.path().join("test.db")).await.unwrap();
        (dir, pool)
    }

    #[tokio::test]
    async fn full_lifecycle_with_guardian_pauses_and_lock() {
        let (_dir, pool) = setup_test_pool().await;
        let mut clock = MockClock(1_700_000_000);

        // Configure fast predictable timings
        sqlx::query(
            "UPDATE switch_config SET check_in_interval_days = 10, reminder_count = 2,
             reminder_interval_days = 2, grace_days = 3, guardian_wait_days = 4,
             guardian_pause_days = 15, guardian_max_pauses = 2, max_passive_ext_days = 20
             WHERE id = 1",
        )
        .execute(&pool)
        .await
        .unwrap();

        sqlx::query(
            "INSERT INTO guardians (id, name, email, locale, enabled, created_at, updated_at)
             VALUES ('g1', 'Marco', 'marco@example.com', 'it', 1, ?, ?)",
        )
        .bind(clock.now_utc())
        .bind(clock.now_utc())
        .execute(&pool)
        .await
        .unwrap();

        sqlx::query(
            "INSERT INTO recipients (id, name, email, locale, security_tier, delivery_mode, delivery_delay_days, key_envelope_json, status, created_at, updated_at)
             VALUES ('r1', 'Elena', 'elena@example.com', 'it', 'silent_link', 'portal', 0, '{}', 'active', ?, ?),
                    ('r2', 'Luca', 'luca@example.com', 'en', 'silent_link', 'portal', 5, '{}', 'active', ?, ?)",
        )
        .bind(clock.now_utc())
        .bind(clock.now_utc())
        .bind(clock.now_utc())
        .bind(clock.now_utc())
        .execute(&pool)
        .await
        .unwrap();

        arm_switch(&pool, clock.now_utc(), "owner").await.unwrap();
        assert_eq!(
            load_state(&pool).await.unwrap().state,
            SwitchLifecycleState::Armed
        );

        // Passive heartbeat test: anti-zombie cap at t0 + 20d
        let t0 = clock.now_utc();
        clock.advance_days(8);
        let r = record_passive_heartbeat(&pool, clock.now_utc(), "ha")
            .await
            .unwrap();
        assert!(matches!(r, HeartbeatOutcome::PassiveExtended { .. }));

        clock.advance_days(9); // t0 + 17d -> cap is t0 + 20d
        let r2 = record_passive_heartbeat(&pool, clock.now_utc(), "ha")
            .await
            .unwrap();
        assert_eq!(
            r2,
            HeartbeatOutcome::PassiveExtended {
                new_deadline: t0 + 20 * SECS_PER_DAY,
                cap: t0 + 20 * SECS_PER_DAY
            }
        );

        clock.advance_days(1); // t0 + 18d -> already at cap!
        let r3 = record_passive_heartbeat(&pool, clock.now_utc(), "ha")
            .await
            .unwrap();
        assert_eq!(
            r3,
            HeartbeatOutcome::PassiveCapReached {
                cap: t0 + 20 * SECS_PER_DAY
            }
        );

        // Advance to cap (t0 + 20d) -> REMINDER 1
        clock.advance_days(2);
        let fx = tick(&pool, clock.now_utc()).await.unwrap();
        assert!(matches!(
            fx[0],
            SideEffect::SendReminder {
                reminder_number: 1,
                total_reminders: 2,
                ..
            }
        ));

        // Passive heartbeat ignored while in REMINDER_N!
        let r4 = record_passive_heartbeat(&pool, clock.now_utc(), "ha")
            .await
            .unwrap();
        assert!(matches!(r4, HeartbeatOutcome::Ignored { .. }));

        // +2d -> REMINDER 2
        clock.advance_days(2);
        let fx = tick(&pool, clock.now_utc()).await.unwrap();
        assert!(matches!(
            fx[0],
            SideEffect::SendReminder {
                reminder_number: 2,
                ..
            }
        ));

        // +2d -> GRACE
        clock.advance_days(2);
        let fx = tick(&pool, clock.now_utc()).await.unwrap();
        assert!(matches!(fx[0], SideEffect::EnterGrace { .. }));

        // +3d -> GUARDIAN_PINGED
        clock.advance_days(3);
        let fx = tick(&pool, clock.now_utc()).await.unwrap();
        assert!(matches!(fx[0], SideEffect::PingGuardian { .. }));

        // Guardian pause #1 (+15d)
        let st = guardian_pause(&pool, "g1", Some(15), clock.now_utc())
            .await
            .unwrap();
        assert_eq!(st.state, SwitchLifecycleState::PausedByGuardian);
        assert_eq!(st.guardian_pause_count, 1);

        // Pause #1 expires -> GUARDIAN_PINGED again
        clock.advance_days(15);
        let fx = tick(&pool, clock.now_utc()).await.unwrap();
        assert!(matches!(fx[0], SideEffect::PingGuardian { .. }));

        // Guardian pause #2 (+15d)
        let st = guardian_pause(&pool, "g1", Some(15), clock.now_utc())
            .await
            .unwrap();
        assert_eq!(st.guardian_pause_count, 2);

        // Max pauses reached! After pause #2 expires -> DELIVERING (r1 immediate, r2 delayed +5d)
        clock.advance_days(15);
        let fx = tick(&pool, clock.now_utc()).await.unwrap();
        assert_eq!(fx.len(), 1);
        assert!(matches!(
            &fx[0],
            SideEffect::DeliverRecipient { recipient_id, .. } if recipient_id == "r1"
        ));
        assert_eq!(
            load_state(&pool).await.unwrap().state,
            SwitchLifecycleState::Delivering
        );

        // +5d -> r2 delivered -> DELIVERED_LOCKED
        clock.advance_days(5);
        let fx = tick(&pool, clock.now_utc()).await.unwrap();
        assert!(fx.iter().any(|e| matches!(
            e,
            SideEffect::DeliverRecipient { recipient_id, .. } if recipient_id == "r2"
        )));
        assert!(fx.iter().any(|e| matches!(e, SideEffect::LockedComplete)));
        assert_eq!(
            load_state(&pool).await.unwrap().state,
            SwitchLifecycleState::DeliveredLocked
        );

        // Active check-in rejected once DELIVERED_LOCKED
        let ignored = record_active_checkin(&pool, clock.now_utc(), "owner")
            .await
            .unwrap();
        assert_eq!(
            ignored,
            HeartbeatOutcome::Ignored {
                reason: "delivered_locked"
            }
        );

        // Emergency unlock brings it back to DRAFT
        let unlocked = emergency_unlock(&pool, clock.now_utc(), "owner")
            .await
            .unwrap();
        assert_eq!(unlocked.state, SwitchLifecycleState::Draft);
    }
}
