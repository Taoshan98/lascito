//! Multi-recipient content sharing (`Plan 05` — Zero Blast Radius).
//!
//! Every recipient keeps an independent encrypted row in `envelope_items` (and an independent
//! `LSCT` v1 blob encrypted with that recipient's DEK and bound to `(recipient_id, item_id)` AAD).
//! `shared_groups` and `shared_group_assignments` track logical membership and revisions only;
//! `/api/v1/portal/*` NEVER queries these tables.

use std::collections::HashMap;

use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::Json;
use axum_extra::extract::cookie::CookieJar;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::api::{
    now_utc, require_not_locked, require_session, require_session_csrf, unwrap_optional_json,
    AppState,
};
use crate::crypto::envelope::{unwrap_dek_tier1, KeyEnvelope, SecurityTier};
use crate::crypto::{decrypt_item_field, encrypt_item_field, SecretKey};
use crate::error::{AppError, AppResult};
use crate::state_machine::append_audit;

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn sanitize_names(names: Vec<String>) -> Vec<String> {
    names
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s.len() <= 200)
        .collect()
}

fn apply_co_recipients_json(
    payload_str: &str,
    show_co_recipients: bool,
    co_names: &[String],
) -> String {
    let mut val: Value = serde_json::from_str(payload_str).unwrap_or_else(|_| json!({}));
    if let Some(obj) = val.as_object_mut() {
        if show_co_recipients {
            obj.insert("co_recipients".to_string(), json!(co_names));
        } else {
            obj.remove("co_recipients");
        }
    }
    val.to_string()
}

async fn load_tier1_recipient(
    state: &AppState,
    recipient_id: &str,
) -> AppResult<(String, String, SecurityTier, KeyEnvelope)> {
    let row = sqlx::query(
        "SELECT name, status, security_tier, key_envelope_json FROM recipients WHERE id = ?",
    )
    .bind(recipient_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::not_found("recipient not found"))?;
    let name: String = row.get("name");
    let status: String = row.get("status");
    let tier = SecurityTier::parse(&row.get::<String, _>("security_tier"))?;
    let env: KeyEnvelope = serde_json::from_str(&row.get::<String, _>("key_envelope_json"))
        .map_err(|e| AppError::internal(anyhow::Error::new(e)))?;
    Ok((name, status, tier, env))
}

struct CopiedItemInfo {
    item_id: String,
    blob_id: Option<String>,
    storage_key: Option<String>,
}

/// Copies a single Tier 1 item into a Tier 1 target recipient with independent encryption & blob.
/// If `replace_item_id` is provided, updates that target item in place (deleting any old blob after commit).
#[allow(clippy::too_many_arguments)]
async fn copy_tier1_to_tier1(
    state: &AppState,
    src_recipient_id: &str,
    src_item_id: &str,
    src_dek: &SecretKey,
    dst_recipient_id: &str,
    dst_dek: &SecretKey,
    replace_item_id: Option<&str>,
    show_co_recipients: Option<bool>,
    co_names: Option<&[String]>,
    now: i64,
) -> AppResult<(CopiedItemInfo, Option<(String, String)>)> {
    let src_row = sqlx::query(
        "SELECT e.item_type, e.title_enc, e.payload_enc, e.blob_id, e.include_in_email, e.is_client_encrypted,
                b.storage_key, b.original_name_enc, b.content_type
         FROM envelope_items e
         LEFT JOIN blobs b ON b.id = e.blob_id
         WHERE e.id = ? AND e.recipient_id = ?",
    )
    .bind(src_item_id)
    .bind(src_recipient_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::not_found("source item not found"))?;

    let item_type: String = src_row.get("item_type");
    let is_cli: i64 = src_row.get("is_client_encrypted");
    if is_cli != 0 {
        return Err(AppError::bad_request(
            "source item is client-encrypted; copy must be performed client-side",
        ));
    }

    let title_bytes = decrypt_item_field(
        src_dek,
        src_recipient_id,
        &format!("{}:title", src_item_id),
        &src_row.get::<String, _>("title_enc"),
    )?;
    let payload_bytes = decrypt_item_field(
        src_dek,
        src_recipient_id,
        src_item_id,
        &src_row.get::<String, _>("payload_enc"),
    )?;
    let payload_raw =
        String::from_utf8(payload_bytes).map_err(|e| AppError::internal(anyhow::Error::new(e)))?;
    let payload_final = match show_co_recipients {
        Some(flag) => apply_co_recipients_json(&payload_raw, flag, co_names.unwrap_or(&[])),
        None => payload_raw,
    };

    let include_in_email: i64 = src_row.get("include_in_email");
    let dst_item_id = replace_item_id
        .filter(|s| valid_id(s))
        .map(str::to_string)
        .unwrap_or_else(|| Uuid::new_v4().to_string());

    let dst_title_enc = encrypt_item_field(
        dst_dek,
        dst_recipient_id,
        &format!("{}:title", dst_item_id),
        &title_bytes,
    )?;
    let dst_payload_enc = encrypt_item_field(
        dst_dek,
        dst_recipient_id,
        &dst_item_id,
        payload_final.as_bytes(),
    )?;

    let mut old_blob_to_delete: Option<(String, String)> = None;
    let existing_dst = if let Some(rep_id) = replace_item_id {
        sqlx::query(
            "SELECT e.id, e.blob_id, b.storage_key
             FROM envelope_items e
             LEFT JOIN blobs b ON b.id = e.blob_id
             WHERE e.id = ? AND e.recipient_id = ?",
        )
        .bind(rep_id)
        .bind(dst_recipient_id)
        .fetch_optional(&state.pool)
        .await?
    } else {
        None
    };

    let (new_blob_id, new_storage_key) = if item_type == "managed_media" {
        let src_sk: String = src_row
            .get::<Option<String>, _>("storage_key")
            .ok_or_else(|| AppError::internal(anyhow::anyhow!("missing source media blob")))?;
        let content_type: String = src_row
            .get::<Option<String>, _>("content_type")
            .unwrap_or_else(|| "application/octet-stream".to_string());
        let orig_name_bytes = src_row
            .get::<Option<String>, _>("original_name_enc")
            .and_then(|enc| {
                decrypt_item_field(
                    src_dek,
                    src_recipient_id,
                    &format!("{}:name", src_item_id),
                    &enc,
                )
                .ok()
            });

        let stored = state
            .store
            .reencrypt_stream_blob(
                &src_sk,
                src_dek,
                src_recipient_id,
                src_item_id,
                dst_dek,
                dst_recipient_id,
                &dst_item_id,
            )
            .await
            .map_err(|e| AppError::internal(anyhow::anyhow!("blob re-encryption failed: {e}")))?;

        let bid = Uuid::new_v4().to_string();
        let dst_orig_name_enc = match orig_name_bytes {
            Some(bytes) => Some(encrypt_item_field(
                dst_dek,
                dst_recipient_id,
                &format!("{}:name", dst_item_id),
                &bytes,
            )?),
            None => None,
        };

        let insert_res: Result<(), sqlx::Error> = async {
            sqlx::query(
                "INSERT INTO blobs
                 (id, storage_backend, storage_key, original_name_enc, content_type, plaintext_size, encrypted_size, sha256_cipher, is_client_encrypted, created_at)
                 VALUES (?, 'local_fs', ?, ?, ?, ?, ?, ?, 0, ?)",
            )
            .bind(&bid)
            .bind(&stored.storage_key)
            .bind(dst_orig_name_enc)
            .bind(&content_type)
            .bind(stored.plaintext_size as i64)
            .bind(stored.encrypted_size as i64)
            .bind(&stored.sha256_cipher)
            .bind(now)
            .execute(&state.pool)
            .await?;

            if let Some(ref ex) = existing_dst {
                if let (Some(obid), Some(osk)) = (
                    ex.get::<Option<String>, _>("blob_id"),
                    ex.get::<Option<String>, _>("storage_key"),
                ) {
                    old_blob_to_delete = Some((obid, osk));
                }
                sqlx::query(
                    "UPDATE envelope_items
                     SET title_enc = ?, payload_enc = ?, blob_id = ?, include_in_email = 0, is_client_encrypted = 0, updated_at = ?
                     WHERE id = ? AND recipient_id = ?",
                )
                .bind(&dst_title_enc)
                .bind(&dst_payload_enc)
                .bind(&bid)
                .bind(now)
                .bind(&dst_item_id)
                .bind(dst_recipient_id)
                .execute(&state.pool)
                .await?;
            } else {
                let sort_order: i64 = sqlx::query_scalar(
                    "SELECT COALESCE(MAX(sort_order) + 1, 0) FROM envelope_items WHERE recipient_id = ?",
                )
                .bind(dst_recipient_id)
                .fetch_one(&state.pool)
                .await?;
                sqlx::query(
                    "INSERT INTO envelope_items
                     (id, recipient_id, item_type, sort_order, title_enc, payload_enc, blob_id, include_in_email, is_client_encrypted, created_at, updated_at)
                     VALUES (?, ?, 'managed_media', ?, ?, ?, ?, 0, 0, ?, ?)",
                )
                .bind(&dst_item_id)
                .bind(dst_recipient_id)
                .bind(sort_order)
                .bind(&dst_title_enc)
                .bind(&dst_payload_enc)
                .bind(&bid)
                .bind(now)
                .bind(now)
                .execute(&state.pool)
                .await?;
            }
            Ok(())
        }
        .await;

        if let Err(e) = insert_res {
            let _ = state.store.delete(&stored.storage_key).await;
            return Err(AppError::from(e));
        }

        (Some(bid), Some(stored.storage_key))
    } else {
        if existing_dst.is_some() {
            sqlx::query(
                "UPDATE envelope_items
                 SET title_enc = ?, payload_enc = ?, include_in_email = ?, is_client_encrypted = 0, updated_at = ?
                 WHERE id = ? AND recipient_id = ?",
            )
            .bind(&dst_title_enc)
            .bind(&dst_payload_enc)
            .bind(include_in_email)
            .bind(now)
            .bind(&dst_item_id)
            .bind(dst_recipient_id)
            .execute(&state.pool)
            .await?;
        } else {
            let sort_order: i64 = sqlx::query_scalar(
                "SELECT COALESCE(MAX(sort_order) + 1, 0) FROM envelope_items WHERE recipient_id = ?",
            )
            .bind(dst_recipient_id)
            .fetch_one(&state.pool)
            .await?;
            sqlx::query(
                "INSERT INTO envelope_items
                 (id, recipient_id, item_type, sort_order, title_enc, payload_enc, include_in_email, is_client_encrypted, created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?)",
            )
            .bind(&dst_item_id)
            .bind(dst_recipient_id)
            .bind(&item_type)
            .bind(sort_order)
            .bind(&dst_title_enc)
            .bind(&dst_payload_enc)
            .bind(include_in_email)
            .bind(now)
            .bind(now)
            .execute(&state.pool)
            .await?;
        }
        (None, None)
    };

    if let Some(ref sk) = new_storage_key {
        crate::storage::s3::spawn_mirror_blob(
            state.pool.clone(),
            state.master_key.clone(),
            state.store.clone(),
            sk.clone(),
            now,
        );
    }

    Ok((
        CopiedItemInfo {
            item_id: dst_item_id,
            blob_id: new_blob_id,
            storage_key: new_storage_key,
        },
        old_blob_to_delete,
    ))
}

async fn cleanup_deleted_blob(state: &AppState, blob_id: &str, storage_key: &str) {
    let _ = state.store.delete(storage_key).await;
    crate::storage::s3::spawn_delete_mirrored_blob(
        state.pool.clone(),
        state.master_key.clone(),
        storage_key.to_string(),
    );
    let _ = sqlx::query("DELETE FROM blobs WHERE id = ?")
        .bind(blob_id)
        .execute(&state.pool)
        .await;
}

#[derive(Deserialize)]
pub struct CopyItemReq {
    pub target_recipient_ids: Vec<String>,
    pub show_co_recipients: Option<bool>,
    pub co_recipient_names: Option<HashMap<String, Vec<String>>>,
}

/// Phase A endpoint: `POST /api/v1/recipients/{id}/items/{item_id}/copy`.
/// Handles Tier 1 -> Tier 1 copying server-side (with constant-RAM streaming re-encryption for
/// `managed_media`). Non-Tier-1 sources/targets must be copied client-side via `/items` or `/media`.
pub async fn copy_item(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Path((src_recipient_id, src_item_id)): Path<(String, String)>,
    Json(req): Json<CopyItemReq>,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    require_not_locked(&state).await?;

    if req.target_recipient_ids.is_empty() {
        return Err(AppError::bad_request(
            "at least one target recipient is required",
        ));
    }

    let (_, _, src_tier, src_env) = load_tier1_recipient(&state, &src_recipient_id).await?;
    if src_tier != SecurityTier::SilentLink {
        return Err(AppError::bad_request(
            "server-side copy supports only Tier 1 (silent_link) sources; use client-side copy",
        ));
    }
    let src_dek = unwrap_dek_tier1(&state.master_key, &src_recipient_id, &src_env)?;

    // Validate all targets before performing any mutation.
    let mut active_targets: Vec<(String, SecretKey)> = Vec::new();
    let mut skipped: Vec<Value> = Vec::new();
    for target_id in &req.target_recipient_ids {
        if target_id == &src_recipient_id {
            continue;
        }
        let (_, dst_status, dst_tier, dst_env) = load_tier1_recipient(&state, target_id).await?;
        if dst_status == "delivered" {
            return Err(AppError::conflict(
                "cannot copy into a recipient that has already been delivered",
            ));
        }
        if dst_tier != SecurityTier::SilentLink {
            return Err(AppError::bad_request(
                "server-side copy supports only Tier 1 (silent_link) targets; use client-side copy",
            ));
        }
        if dst_status == "disabled" {
            skipped.push(json!({ "recipient_id": target_id, "reason": "disabled" }));
            continue;
        }
        let dst_dek = unwrap_dek_tier1(&state.master_key, target_id, &dst_env)?;
        active_targets.push((target_id.clone(), dst_dek));
    }

    let now = now_utc();
    let mut copied: Vec<Value> = Vec::new();
    for (target_id, dst_dek) in active_targets {
        let co_names = req
            .co_recipient_names
            .as_ref()
            .and_then(|m| m.get(&target_id))
            .map(|v| sanitize_names(v.clone()));
        let (info, _) = copy_tier1_to_tier1(
            &state,
            &src_recipient_id,
            &src_item_id,
            &src_dek,
            &target_id,
            &dst_dek,
            None,
            req.show_co_recipients,
            co_names.as_deref(),
            now,
        )
        .await?;
        copied.push(json!({
            "recipient_id": target_id,
            "item_id": info.item_id,
            "blob_id": info.blob_id,
            "storage_key": info.storage_key,
        }));
    }

    append_audit(
        &state.pool,
        "shared",
        "item_copied",
        "owner",
        Some(json!({ "source_recipient_id": src_recipient_id, "source_item_id": src_item_id, "count": copied.len() })),
        now,
    )
    .await?;

    Ok(Json(json!({
        "ok": true,
        "copied": copied,
        "skipped": skipped,
    })))
}

/// `GET /api/v1/shared-groups` — admin summary of all shared groups and assignments.
pub async fn list(State(state): State<AppState>, jar: CookieJar) -> AppResult<Json<Value>> {
    let _sess = require_session(&state, &jar).await?;

    let group_rows = sqlx::query(
        "SELECT id, item_type, current_revision, show_co_recipients, created_at, updated_at
         FROM shared_groups
         ORDER BY updated_at DESC",
    )
    .fetch_all(&state.pool)
    .await?;

    let assignment_rows = sqlx::query(
        "SELECT a.shared_group_id, a.recipient_id, a.item_id, a.synced_revision, a.updated_at,
                r.name AS recipient_name, r.status AS recipient_status, r.security_tier,
                r.key_envelope_json
         FROM shared_group_assignments a
         JOIN recipients r ON r.id = a.recipient_id
         ORDER BY r.created_at ASC",
    )
    .fetch_all(&state.pool)
    .await?;

    let mut by_group: HashMap<String, Vec<Value>> = HashMap::new();
    let mut rev_by_group: HashMap<String, i64> = HashMap::new();
    for gr in &group_rows {
        rev_by_group.insert(
            gr.get::<String, _>("id"),
            gr.get::<i64, _>("current_revision"),
        );
    }

    let mut total_pending: i64 = 0;
    for ar in assignment_rows {
        let gid: String = ar.get("shared_group_id");
        let current_rev = *rev_by_group.get(&gid).unwrap_or(&1);
        let synced_rev: i64 = ar.get("synced_revision");
        let item_id: Option<String> = ar.get("item_id");
        let rec_status: String = ar.get("recipient_status");
        let env_str: String = ar.get("key_envelope_json");
        let env_val: Value = serde_json::from_str(&env_str).unwrap_or_else(|_| json!({}));
        let has_xwing_pubkey = env_val
            .get("public_key")
            .and_then(|v| v.as_str())
            .map(|s| !s.is_empty())
            .unwrap_or(false);

        let pending = rec_status != "delivered"
            && rec_status != "disabled"
            && (synced_rev < current_rev || item_id.is_none());
        if pending {
            total_pending += 1;
        }

        by_group.entry(gid).or_default().push(json!({
            "recipient_id": ar.get::<String, _>("recipient_id"),
            "recipient_name": ar.get::<String, _>("recipient_name"),
            "recipient_status": rec_status,
            "security_tier": ar.get::<String, _>("security_tier"),
            "has_xwing_pubkey": has_xwing_pubkey,
            "item_id": item_id,
            "synced_revision": synced_rev,
            "current_revision": current_rev,
            "pending": pending,
            "updated_at": ar.get::<i64, _>("updated_at"),
        }));
    }

    let groups: Vec<Value> = group_rows
        .into_iter()
        .map(|gr| {
            let gid: String = gr.get("id");
            let current_rev: i64 = gr.get("current_revision");
            let show_co = gr.get::<i64, _>("show_co_recipients") != 0;
            let assignments = by_group.remove(&gid).unwrap_or_default();
            json!({
                "id": gid,
                "item_type": gr.get::<String, _>("item_type"),
                "current_revision": current_rev,
                "show_co_recipients": show_co,
                "assignments": assignments,
                "created_at": gr.get::<i64, _>("created_at"),
                "updated_at": gr.get::<i64, _>("updated_at"),
            })
        })
        .collect();

    Ok(Json(json!({
        "groups": groups,
        "total_pending": total_pending,
    })))
}

#[derive(Deserialize)]
pub struct AssignmentInput {
    pub recipient_id: String,
    pub item_id: Option<String>,
    pub synced_revision: Option<i64>,
}

#[derive(Deserialize)]
pub struct CreateSharedGroupReq {
    pub source_recipient_id: String,
    pub source_item_id: String,
    pub show_co_recipients: Option<bool>,
    pub assignments: Vec<AssignmentInput>,
}

/// `POST /api/v1/shared-groups` — creates a shared group from an existing item (revision 1).
pub async fn create(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(req): Json<CreateSharedGroupReq>,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    require_not_locked(&state).await?;

    let src_row = sqlx::query(
        "SELECT e.item_type, r.status
         FROM envelope_items e
         JOIN recipients r ON r.id = e.recipient_id
         WHERE e.id = ? AND e.recipient_id = ?",
    )
    .bind(&req.source_item_id)
    .bind(&req.source_recipient_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::not_found("source item not found"))?;
    let src_status: String = src_row.get("status");
    if src_status == "delivered" {
        return Err(AppError::conflict(
            "cannot share an item from a delivered recipient",
        ));
    }
    let item_type: String = src_row.get("item_type");

    // Verify source item isn't already in another group
    let existing_group: Option<String> = sqlx::query_scalar(
        "SELECT shared_group_id FROM shared_group_assignments WHERE item_id = ? LIMIT 1",
    )
    .bind(&req.source_item_id)
    .fetch_optional(&state.pool)
    .await?;
    if existing_group.is_some() {
        return Err(AppError::conflict(
            "source item already belongs to a shared group",
        ));
    }

    // Validate all target recipients before inserting anything
    for a in &req.assignments {
        let r_status: Option<String> =
            sqlx::query_scalar("SELECT status FROM recipients WHERE id = ?")
                .bind(&a.recipient_id)
                .fetch_optional(&state.pool)
                .await?;
        let status = r_status.ok_or_else(|| AppError::not_found("assigned recipient not found"))?;
        if status == "delivered" {
            return Err(AppError::conflict(
                "cannot assign a delivered recipient to a shared group",
            ));
        }
        if let Some(ref iid) = a.item_id {
            let valid_item: Option<String> = sqlx::query_scalar(
                "SELECT item_type FROM envelope_items WHERE id = ? AND recipient_id = ?",
            )
            .bind(iid)
            .bind(&a.recipient_id)
            .fetch_optional(&state.pool)
            .await?;
            match valid_item {
                Some(t) if t == item_type => {}
                Some(_) => {
                    return Err(AppError::bad_request(
                        "assigned item_type does not match shared group",
                    ));
                }
                None => return Err(AppError::not_found("assigned item not found")),
            }
        }
    }

    let group_id = Uuid::new_v4().to_string();
    let now = now_utc();
    let show_co = i64::from(req.show_co_recipients.unwrap_or(false));

    let mut tx = state.pool.begin().await?;
    sqlx::query(
        "INSERT INTO shared_groups (id, item_type, current_revision, show_co_recipients, created_at, updated_at)
         VALUES (?, ?, 1, ?, ?, ?)",
    )
    .bind(&group_id)
    .bind(&item_type)
    .bind(show_co)
    .bind(now)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO shared_group_assignments (shared_group_id, recipient_id, item_id, synced_revision, updated_at)
         VALUES (?, ?, ?, 1, ?)",
    )
    .bind(&group_id)
    .bind(&req.source_recipient_id)
    .bind(&req.source_item_id)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    for a in &req.assignments {
        if a.recipient_id == req.source_recipient_id {
            continue;
        }
        let synced = a
            .synced_revision
            .unwrap_or(if a.item_id.is_some() { 1 } else { 0 })
            .clamp(0, 1);
        sqlx::query(
            "INSERT INTO shared_group_assignments (shared_group_id, recipient_id, item_id, synced_revision, updated_at)
             VALUES (?, ?, ?, ?, ?)
             ON CONFLICT(shared_group_id, recipient_id) DO UPDATE SET
               item_id = excluded.item_id,
               synced_revision = excluded.synced_revision,
               updated_at = excluded.updated_at",
        )
        .bind(&group_id)
        .bind(&a.recipient_id)
        .bind(&a.item_id)
        .bind(synced)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    }

    tx.commit().await?;
    append_audit(
        &state.pool,
        "shared",
        "group_created",
        "owner",
        Some(json!({ "group_id": group_id, "item_type": item_type })),
        now,
    )
    .await?;

    Ok(Json(json!({
        "ok": true,
        "id": group_id,
        "current_revision": 1,
        "show_co_recipients": show_co != 0,
    })))
}

#[derive(Deserialize)]
pub struct UpsertAssignmentInput {
    pub recipient_id: String,
    pub item_id: Option<String>,
    pub synced_revision: Option<i64>,
}

#[derive(Deserialize)]
pub struct PatchSharedGroupReq {
    pub bump_revision: Option<bool>,
    pub show_co_recipients: Option<bool>,
    pub upsert_assignments: Option<Vec<UpsertAssignmentInput>>,
}

/// `PATCH /api/v1/shared-groups/{id}` — bumps revision, toggles `show_co_recipients`,
/// adds/updates assignments, or marks `synced_revision` after client-side upload.
pub async fn update(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Path(group_id): Path<String>,
    Json(req): Json<PatchSharedGroupReq>,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    require_not_locked(&state).await?;

    let row = sqlx::query(
        "SELECT item_type, current_revision, show_co_recipients FROM shared_groups WHERE id = ?",
    )
    .bind(&group_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::not_found("shared group not found"))?;
    let item_type: String = row.get("item_type");
    let mut current_rev: i64 = row.get("current_revision");
    let old_show_co = row.get::<i64, _>("show_co_recipients") != 0;
    let new_show_co = req.show_co_recipients.unwrap_or(old_show_co);

    if req.bump_revision.unwrap_or(false) || new_show_co != old_show_co {
        current_rev += 1;
    }

    if let Some(ref list) = req.upsert_assignments {
        for a in list {
            let r_status: Option<String> =
                sqlx::query_scalar("SELECT status FROM recipients WHERE id = ?")
                    .bind(&a.recipient_id)
                    .fetch_optional(&state.pool)
                    .await?;
            let status = r_status.ok_or_else(|| AppError::not_found("recipient not found"))?;
            if status == "delivered" {
                return Err(AppError::conflict(
                    "cannot update assignment for a delivered recipient",
                ));
            }
            if let Some(ref iid) = a.item_id {
                let valid_item: Option<String> = sqlx::query_scalar(
                    "SELECT item_type FROM envelope_items WHERE id = ? AND recipient_id = ?",
                )
                .bind(iid)
                .bind(&a.recipient_id)
                .fetch_optional(&state.pool)
                .await?;
                match valid_item {
                    Some(t) if t == item_type => {}
                    Some(_) => {
                        return Err(AppError::bad_request(
                            "assigned item_type does not match shared group",
                        ));
                    }
                    None => return Err(AppError::not_found("assigned item not found")),
                }
            }
        }
    }

    let now = now_utc();
    let mut tx = state.pool.begin().await?;
    sqlx::query(
        "UPDATE shared_groups SET current_revision = ?, show_co_recipients = ?, updated_at = ? WHERE id = ?",
    )
    .bind(current_rev)
    .bind(i64::from(new_show_co))
    .bind(now)
    .bind(&group_id)
    .execute(&mut *tx)
    .await?;

    if let Some(ref list) = req.upsert_assignments {
        for a in list {
            let existing = sqlx::query(
                "SELECT item_id, synced_revision FROM shared_group_assignments
                 WHERE shared_group_id = ? AND recipient_id = ?",
            )
            .bind(&group_id)
            .bind(&a.recipient_id)
            .fetch_optional(&mut *tx)
            .await?;

            let (item_id, synced_rev) = match existing {
                Some(ex) => (
                    a.item_id.clone().or_else(|| ex.get("item_id")),
                    a.synced_revision
                        .unwrap_or_else(|| ex.get("synced_revision"))
                        .clamp(0, current_rev),
                ),
                None => (
                    a.item_id.clone(),
                    a.synced_revision.unwrap_or(0).clamp(0, current_rev),
                ),
            };

            sqlx::query(
                "INSERT INTO shared_group_assignments (shared_group_id, recipient_id, item_id, synced_revision, updated_at)
                 VALUES (?, ?, ?, ?, ?)
                 ON CONFLICT(shared_group_id, recipient_id) DO UPDATE SET
                   item_id = excluded.item_id,
                   synced_revision = excluded.synced_revision,
                   updated_at = excluded.updated_at",
            )
            .bind(&group_id)
            .bind(&a.recipient_id)
            .bind(item_id)
            .bind(synced_rev)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }
    }

    tx.commit().await?;
    Ok(Json(json!({
        "ok": true,
        "id": group_id,
        "current_revision": current_rev,
        "show_co_recipients": new_show_co,
    })))
}

#[derive(Deserialize)]
pub struct SyncAssignmentReq {
    pub source_recipient_id: Option<String>,
}

/// `POST /api/v1/shared-groups/{id}/assignments/{recipient_id}/sync` — server-side Tier 1 -> Tier 1 sync.
pub async fn sync_assignment(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Path((group_id, target_recipient_id)): Path<(String, String)>,
    body: Result<Json<SyncAssignmentReq>, JsonRejection>,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    require_not_locked(&state).await?;
    let req = unwrap_optional_json(body)?;

    let g_row =
        sqlx::query("SELECT current_revision, show_co_recipients FROM shared_groups WHERE id = ?")
            .bind(&group_id)
            .fetch_optional(&state.pool)
            .await?
            .ok_or_else(|| AppError::not_found("shared group not found"))?;
    let current_rev: i64 = g_row.get("current_revision");
    let show_co = g_row.get::<i64, _>("show_co_recipients") != 0;

    let (_, dst_status, dst_tier, dst_env) =
        load_tier1_recipient(&state, &target_recipient_id).await?;
    if dst_status == "delivered" {
        return Err(AppError::conflict(
            "cannot sync into a recipient that has already been delivered",
        ));
    }
    if dst_status == "disabled" {
        return Err(AppError::bad_request(
            "cannot sync a disabled recipient while paused",
        ));
    }
    if dst_tier != SecurityTier::SilentLink {
        return Err(AppError::bad_request(
            "server-side sync supports only Tier 1 (silent_link) targets; use client-side sync",
        ));
    }
    let dst_dek = unwrap_dek_tier1(&state.master_key, &target_recipient_id, &dst_env)?;

    let existing_assign = sqlx::query(
        "SELECT item_id FROM shared_group_assignments WHERE shared_group_id = ? AND recipient_id = ?",
    )
    .bind(&group_id)
    .bind(&target_recipient_id)
    .fetch_optional(&state.pool)
    .await?;
    let replace_item_id: Option<String> = existing_assign.and_then(|r| r.get("item_id"));

    // Find an up-to-date Tier 1 sibling copy to use as sync source
    let siblings = sqlx::query(
        "SELECT a.recipient_id, a.item_id, r.security_tier, r.name
         FROM shared_group_assignments a
         JOIN recipients r ON r.id = a.recipient_id
         WHERE a.shared_group_id = ? AND a.synced_revision = ? AND a.item_id IS NOT NULL",
    )
    .bind(&group_id)
    .bind(current_rev)
    .fetch_all(&state.pool)
    .await?;

    let all_members = sqlx::query(
        "SELECT a.recipient_id, r.name
         FROM shared_group_assignments a
         JOIN recipients r ON r.id = a.recipient_id
         WHERE a.shared_group_id = ?
         ORDER BY r.created_at ASC",
    )
    .bind(&group_id)
    .fetch_all(&state.pool)
    .await?;
    let co_names: Vec<String> = all_members
        .into_iter()
        .filter(|r| r.get::<String, _>("recipient_id") != target_recipient_id)
        .map(|r| r.get::<String, _>("name"))
        .collect();

    let preferred_src = req.and_then(|r| r.source_recipient_id);
    let chosen = siblings
        .into_iter()
        .filter(|r| r.get::<String, _>("security_tier") == "silent_link")
        .filter(|r| r.get::<String, _>("recipient_id") != target_recipient_id)
        .find(|r| match preferred_src.as_deref() {
            Some(pid) => r.get::<String, _>("recipient_id") == pid,
            None => true,
        })
        .ok_or_else(|| {
            AppError::conflict(
                "no up-to-date Tier 1 sibling available; perform sync client-side after unlocking a sibling",
            )
        })?;

    let src_recipient_id: String = chosen.get("recipient_id");
    let src_item_id: String = chosen
        .get::<Option<String>, _>("item_id")
        .ok_or_else(|| AppError::conflict("source assignment has no item"))?;
    let (_, _, _, src_env) = load_tier1_recipient(&state, &src_recipient_id).await?;
    let src_dek = unwrap_dek_tier1(&state.master_key, &src_recipient_id, &src_env)?;

    let now = now_utc();
    let (info, old_blob) = copy_tier1_to_tier1(
        &state,
        &src_recipient_id,
        &src_item_id,
        &src_dek,
        &target_recipient_id,
        &dst_dek,
        replace_item_id.as_deref(),
        Some(show_co),
        Some(&co_names),
        now,
    )
    .await?;

    sqlx::query(
        "INSERT INTO shared_group_assignments (shared_group_id, recipient_id, item_id, synced_revision, updated_at)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(shared_group_id, recipient_id) DO UPDATE SET
           item_id = excluded.item_id,
           synced_revision = excluded.synced_revision,
           updated_at = excluded.updated_at",
    )
    .bind(&group_id)
    .bind(&target_recipient_id)
    .bind(&info.item_id)
    .bind(current_rev)
    .bind(now)
    .execute(&state.pool)
    .await?;

    if let Some((obid, osk)) = old_blob {
        cleanup_deleted_blob(&state, &obid, &osk).await;
    }

    Ok(Json(json!({
        "ok": true,
        "item_id": info.item_id,
        "blob_id": info.blob_id,
        "synced_revision": current_rev,
    })))
}

#[derive(Deserialize)]
pub struct DeleteAssignmentQuery {
    pub mode: Option<String>,
}

/// `DELETE /api/v1/shared-groups/{id}/assignments/{recipient_id}?mode=unlink|remove`
/// - `unlink` (default): removes only the assignment row, keeping the recipient's independent copy.
/// - `remove`: removes the assignment row AND deletes the recipient's encrypted item + blob.
///
/// Deletes the orphaned `shared_groups` row inside the same transaction when the last assignment is removed.
pub async fn delete_assignment(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Path((group_id, recipient_id)): Path<(String, String)>,
    Query(q): Query<DeleteAssignmentQuery>,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    require_not_locked(&state).await?;

    let mode = q.mode.as_deref().unwrap_or("unlink");
    if !matches!(mode, "unlink" | "remove") {
        return Err(AppError::bad_request("mode must be 'unlink' or 'remove'"));
    }

    let r_status: Option<String> = sqlx::query_scalar("SELECT status FROM recipients WHERE id = ?")
        .bind(&recipient_id)
        .fetch_optional(&state.pool)
        .await?;
    if r_status.as_deref() == Some("delivered") && mode == "remove" {
        return Err(AppError::conflict(
            "cannot remove an item from a recipient that has already been delivered",
        ));
    }

    let mut tx = state.pool.begin().await?;
    let a_row = sqlx::query(
        "SELECT item_id FROM shared_group_assignments WHERE shared_group_id = ? AND recipient_id = ?",
    )
    .bind(&group_id)
    .bind(&recipient_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| AppError::not_found("shared group assignment not found"))?;
    let item_id: Option<String> = a_row.get("item_id");

    let mut blob_to_delete: Option<(String, String)> = None;
    sqlx::query(
        "DELETE FROM shared_group_assignments WHERE shared_group_id = ? AND recipient_id = ?",
    )
    .bind(&group_id)
    .bind(&recipient_id)
    .execute(&mut *tx)
    .await?;

    if mode == "remove" {
        if let Some(ref iid) = item_id {
            let br = sqlx::query(
                "SELECT b.id, b.storage_key FROM blobs b
                 JOIN envelope_items e ON e.blob_id = b.id
                 WHERE e.id = ? AND e.recipient_id = ?",
            )
            .bind(iid)
            .bind(&recipient_id)
            .fetch_optional(&mut *tx)
            .await?;
            if let Some(b) = br {
                blob_to_delete = Some((b.get("id"), b.get("storage_key")));
            }
            sqlx::query("DELETE FROM envelope_items WHERE id = ? AND recipient_id = ?")
                .bind(iid)
                .bind(&recipient_id)
                .execute(&mut *tx)
                .await?;
            if let Some((ref bid, _)) = blob_to_delete {
                sqlx::query("DELETE FROM blobs WHERE id = ?")
                    .bind(bid)
                    .execute(&mut *tx)
                    .await?;
            }
        }
    }

    let remaining: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM shared_group_assignments WHERE shared_group_id = ?",
    )
    .bind(&group_id)
    .fetch_one(&mut *tx)
    .await?;

    let group_deleted = remaining == 0;
    if group_deleted {
        sqlx::query("DELETE FROM shared_groups WHERE id = ?")
            .bind(&group_id)
            .execute(&mut *tx)
            .await?;
    }

    tx.commit().await?;

    if let Some((_, sk)) = blob_to_delete {
        let _ = state.store.delete(&sk).await;
        crate::storage::s3::spawn_delete_mirrored_blob(
            state.pool.clone(),
            state.master_key.clone(),
            sk,
        );
    }

    Ok(Json(json!({
        "ok": true,
        "mode": mode,
        "group_deleted": group_deleted,
    })))
}
