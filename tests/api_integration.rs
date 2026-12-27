use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use http_body_util::BodyExt;
use lascito::api::{build_router, AppState};
use lascito::auth::{build_totp, generate_recovery_codes, hash_password};
use lascito::config::{load_or_create_master_key, Config};
use lascito::crypto::stream::encrypt_bytes;
use lascito::crypto::{b64url_encode, SecretKey};
use lascito::db::open_and_migrate;
use lascito::scheduler::handle_side_effect;
use lascito::state_machine::SideEffect;
use serde_json::{json, Value};
use sqlx::Row;
use tower::ServiceExt;

async fn build_test_app() -> (tempfile::TempDir, axum::Router, AppState) {
    let dir = tempfile::tempdir().unwrap();
    let cfg = Config::for_tests(dir.path());
    cfg.ensure_dirs().unwrap();
    let mk = Arc::new(load_or_create_master_key(&cfg.master_key_file).unwrap());
    let pool = open_and_migrate(&cfg.db_path).await.unwrap();
    let state = AppState::new(pool, cfg, mk);
    state.store.ensure_root().unwrap();
    let router = build_router(state.clone());
    (dir, router, state)
}

async fn send_json(
    app: &axum::Router,
    method: Method,
    uri: &str,
    cookie: Option<&str>,
    csrf: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    if let Some(t) = csrf {
        b = b.header("x-csrf-token", t);
    }
    let req = if let Some(val) = body {
        b = b.header(header::CONTENT_TYPE, "application/json");
        b.body(Body::from(val.to_string())).unwrap()
    } else {
        b.body(Body::empty()).unwrap()
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json_val: Value = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
    (status, headers, json_val)
}

fn extract_cookie(headers: &axum::http::HeaderMap) -> String {
    headers
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string()
}

fn build_multipart_body(
    boundary: &str,
    filename: &str,
    content_type: &str,
    data: &[u8],
    title: &str,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\n{title}\r\n"
        )
        .as_bytes(),
    );
    out.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: {content_type}\r\n\r\n"
        )
        .as_bytes(),
    );
    out.extend_from_slice(data);
    out.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    out
}

#[tokio::test]
async fn end_to_end_api_flows() {
    let (_dir, app, state) = build_test_app().await;

    // 1. Health & security headers
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    assert_eq!(resp.headers().get("x-frame-options").unwrap(), "DENY");
    assert_eq!(
        resp.headers().get("referrer-policy").unwrap(),
        "no-referrer"
    );
    assert!(resp.headers().contains_key("content-security-policy"));

    // 2. Owner setup + CSRF check
    let (st, hdrs, val) = send_json(
        &app,
        Method::POST,
        "/api/v1/auth/setup",
        None,
        None,
        Some(json!({
            "username": "nunzio",
            "email": "owner@example.com",
            "simulation_email": "sim@example.com",
            "password": "super-secret-password",
            "locale": "it"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let cookie = extract_cookie(&hdrs);
    let csrf = val["csrf_token"].as_str().unwrap().to_string();

    // Missing CSRF rejected on mutating admin call
    let (st_no_csrf, _, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/switch/arm",
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st_no_csrf, StatusCode::FORBIDDEN);

    // 3. Tier 1 recipient + letter + multi-chunk encrypted media + Range 206 + ZIP
    let (st, _, rec_val) = send_json(
        &app,
        Method::POST,
        "/api/v1/recipients",
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "name": "Elena",
            "email": "elena-real@example.com",
            "locale": "it",
            "security_tier": "silent_link",
            "intro_message": "Ciao Elena"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let rec_id = rec_val["id"].as_str().unwrap().to_string();

    let (st, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/recipients/{}/items", rec_id),
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "item_type": "letter",
            "title": "Lettera",
            "payload": { "markdown": "# Ciao\nMessaggio di prova" }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Upload 150 KB media (3 chunks of 64 KiB)
    let media_data: Vec<u8> = (0usize..150_000)
        .map(|i| (i.wrapping_mul(13) & 0xFF) as u8)
        .collect();
    let boundary = "LascitoBoundaryXYZ";
    let mp_body = build_multipart_body(
        boundary,
        "clip.bin",
        "application/octet-stream",
        &media_data,
        "Clip",
    );
    let mp_req = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/v1/recipients/{}/media", rec_id))
        .header(header::COOKIE, &cookie)
        .header("x-csrf-token", &csrf)
        .header(
            header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={}", boundary),
        )
        .body(Body::from(mp_body))
        .unwrap();
    let mp_resp = app.clone().oneshot(mp_req).await.unwrap();
    assert_eq!(mp_resp.status(), StatusCode::OK);
    let mp_json: Value =
        serde_json::from_slice(&mp_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let media_item_id = mp_json["item_id"].as_str().unwrap().to_string();

    // Preview token -> portal view + Range 206 cross-chunk + ZIP
    let (st, _, pv) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/recipients/{}/preview-token", rec_id),
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let portal_tok = pv["token"].as_str().unwrap().to_string();

    let (st, _, portal_data) = send_json(
        &app,
        Method::GET,
        &format!("/api/v1/portal/{}", portal_tok),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(portal_data["locked"], false);
    assert_eq!(portal_data["items"].as_array().unwrap().len(), 2);

    // Cross-chunk HTTP Range request (bytes 65500-65600)
    let range_req = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/api/v1/portal/{}/media/{}",
            portal_tok, media_item_id
        ))
        .header(header::RANGE, "bytes=65500-65600")
        .body(Body::empty())
        .unwrap();
    let range_resp = app.clone().oneshot(range_req).await.unwrap();
    assert_eq!(range_resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        range_resp.headers().get(header::CONTENT_RANGE).unwrap(),
        "bytes 65500-65600/150000"
    );
    let slice = range_resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&slice[..], &media_data[65_500..=65_600]);

    // ZIP download
    let zip_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/portal/{}/download.zip", portal_tok))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(zip_resp.status(), StatusCode::OK);
    assert_eq!(
        zip_resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/zip"
    );
    let zip_bytes = zip_resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&zip_bytes[0..2], b"PK");

    let mut zip_reader = async_zip::tokio::read::seek::ZipFileReader::with_tokio(
        std::io::Cursor::new(zip_bytes.to_vec()),
    )
    .await
    .unwrap();
    let entries: Vec<String> = zip_reader
        .file()
        .entries()
        .iter()
        .map(|e| e.filename().as_str().unwrap().to_string())
        .collect();
    assert_eq!(entries, vec!["01-Lettera.md", "media/02-clip.bin"]);
    let mut letter_out = Vec::new();
    zip_reader
        .reader_with_entry(0)
        .await
        .unwrap()
        .read_to_end_checked(&mut letter_out)
        .await
        .unwrap();
    assert_eq!(
        String::from_utf8(letter_out).unwrap(),
        "# Ciao\nMessaggio di prova"
    );
    let mut media_out = Vec::new();
    zip_reader
        .reader_with_entry(1)
        .await
        .unwrap()
        .read_to_end_checked(&mut media_out)
        .await
        .unwrap();
    assert_eq!(media_out, media_data);

    // 4. Tier 2 Split-Channel recipient: locked until BOTH halves submitted
    let (st, _, t2) = send_json(
        &app,
        Method::POST,
        "/api/v1/recipients",
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "name": "Marco",
            "email": "marco-real@example.com",
            "security_tier": "split_channel",
            "part_b_hint": "Ticket in wallet"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let t2_id = t2["id"].as_str().unwrap().to_string();
    let part_a = t2["split_part_a"].as_str().unwrap().to_string();
    let part_b = t2["split_part_b"].as_str().unwrap().to_string();

    let (_, _, t2_pv) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/recipients/{}/preview-token", t2_id),
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    let t2_tok = t2_pv["token"].as_str().unwrap();

    let (_, _, locked_portal) = send_json(
        &app,
        Method::GET,
        &format!("/api/v1/portal/{}", t2_tok),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(locked_portal["locked"], true);
    assert_eq!(locked_portal["reason"], "split_channel_required");

    let (st, t2_hdrs, unlocked_portal) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/portal/{}/unlock", t2_tok),
        None,
        None,
        Some(json!({ "part_a": part_a, "part_b": part_b })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(unlocked_portal["locked"], false);

    // Scoped HttpOnly cookie returned by /unlock authorizes ZIP download without headers
    let t2_unlock_cookie = extract_cookie(&t2_hdrs);
    let t2_zip_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/portal/{}/download.zip", t2_tok))
                .header(header::COOKIE, &t2_unlock_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(t2_zip_resp.status(), StatusCode::OK);
    let t2_zip_bytes = t2_zip_resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&t2_zip_bytes[0..2], b"PK");

    // 5. Tier 3b Post-Quantum Hybrid X-Wing invite validation (1216 bytes)
    let (st, _, t3) = send_json(
        &app,
        Method::POST,
        "/api/v1/recipients",
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "name": "Giulia",
            "email": "giulia-real@example.com",
            "security_tier": "e2ee_invite_xwing"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let t3_id = t3["id"].as_str().unwrap();
    let (st, _, inv) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/recipients/{}/invite", t3_id),
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let inv_tok = inv["invite_token"].as_str().unwrap();

    // Reject wrong pubkey size (32B plain X25519 rejected!)
    let (st_bad, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/invite/{}/accept", inv_tok),
        None,
        None,
        Some(json!({ "public_key": b64url_encode(&[0xAAu8; 32]) })),
    )
    .await;
    assert_eq!(st_bad, StatusCode::BAD_REQUEST);

    // Accept valid 1216-byte X-Wing public key
    let (st_ok, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/invite/{}/accept", inv_tok),
        None,
        None,
        Some(json!({ "public_key": b64url_encode(&vec![0xBBu8; 1216]) })),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK);

    // 6. Heartbeat client CRUD & Bearer ingestion
    let (st, _, hb) = send_json(
        &app,
        Method::POST,
        "/api/v1/heartbeats",
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "name": "Home Assistant", "kind": "passive_automation" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let hb_tok = hb["token"].as_str().unwrap();
    let hb_id = hb["id"].as_str().unwrap();

    // Arm switch first
    let (st, _, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/switch/arm",
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let hb_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/heartbeat")
        .header(header::AUTHORIZATION, format!("Bearer {}", hb_tok))
        .body(Body::empty())
        .unwrap();
    let hb_resp = app.clone().oneshot(hb_req).await.unwrap();
    assert_eq!(hb_resp.status(), StatusCode::OK);

    // Revoke client -> 403
    send_json(
        &app,
        Method::PATCH,
        &format!("/api/v1/heartbeats/{}", hb_id),
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "enabled": false })),
    )
    .await;
    let hb_rev = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/heartbeat")
        .header(header::AUTHORIZATION, format!("Bearer {}", hb_tok))
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(hb_rev).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    // 7. Dry-Run Simulation isolation: only sim@example.com ever targeted!
    let (st, _, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/simulation/start",
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "send_emails": false })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    for _ in 0..5 {
        let (st, _, _) = send_json(
            &app,
            Method::POST,
            "/api/v1/simulation/step",
            Some(&cookie),
            Some(&csrf),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }
    let (_, _, sim_status) = send_json(
        &app,
        Method::GET,
        "/api/v1/simulation",
        Some(&cookie),
        None,
        None,
    )
    .await;
    let msgs = sim_status["messages"].as_array().unwrap();
    // 1 reminder + 1 grace + 1 guardian + 3 active recipients (Elena, Marco, Giulia) + 1 locked
    assert_eq!(msgs.len(), 7);
    let mut delivering_subjects = Vec::new();
    let mut marco_url: Option<String> = None;
    for m in msgs {
        assert_eq!(m["target_email"], "sim@example.com");
        assert!(m["subject"].as_str().unwrap().starts_with("[SIMULATION]"));
        if m["stage"] == "DELIVERING" {
            let subj = m["subject"].as_str().unwrap().to_string();
            if subj.contains("Marco") {
                marco_url = m["portal_url"].as_str().map(String::from);
            }
            delivering_subjects.push(subj);
        }
    }
    assert_eq!(delivering_subjects.len(), 3);
    assert!(delivering_subjects.iter().any(|s| s.contains("Elena")));
    assert!(delivering_subjects.iter().any(|s| s.contains("Marco")));
    assert!(delivering_subjects.iter().any(|s| s.contains("Giulia")));
    assert!(marco_url.unwrap().contains('#'));
    // Live switch remained ARMED, untouched by simulation!
    let (_, _, sw) = send_json(
        &app,
        Method::GET,
        "/api/v1/switch",
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(sw["state"]["state"], "ARMED");

    // 8. DELIVERED_LOCKED read-only guard + emergency unlock with Recovery Code
    let (raw_codes, code_hashes) = generate_recovery_codes();
    sqlx::query(
        "UPDATE owner_account SET recovery_codes_hash_json = ?, password_hash = ? WHERE id = 1",
    )
    .bind(serde_json::to_string(&code_hashes).unwrap())
    .bind(hash_password("super-secret-password").unwrap())
    .execute(&state.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE switch_state SET state = 'DELIVERED_LOCKED', locked_at = 1700000000 WHERE id = 1",
    )
    .execute(&state.pool)
    .await
    .unwrap();

    let (st_locked, _, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/switch/arm",
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st_locked, StatusCode::LOCKED);

    let (st_unlock, _, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/auth/emergency-unlock",
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "recovery_code": raw_codes[0] })),
    )
    .await;
    assert_eq!(st_unlock, StatusCode::OK);

    let (_, _, sw_after) = send_json(
        &app,
        Method::GET,
        "/api/v1/switch",
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(sw_after["state"]["state"], "DRAFT");
}

fn build_multipart_fields(
    boundary: &str,
    fields: &[(&str, &str)],
    file: (&str, &str, &[u8]),
    trailing_fields: &[(&str, &str)],
) -> Vec<u8> {
    let mut out = Vec::new();
    for (k, v) in fields {
        out.extend_from_slice(
            format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n")
                .as_bytes(),
        );
    }
    let (fname, ct, data) = file;
    out.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{fname}\"\r\nContent-Type: {ct}\r\n\r\n"
        )
        .as_bytes(),
    );
    out.extend_from_slice(data);
    out.extend_from_slice(b"\r\n");
    for (k, v) in trailing_fields {
        out.extend_from_slice(
            format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n")
                .as_bytes(),
        );
    }
    out.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    out
}

async fn setup_owner(app: &axum::Router) -> (String, String) {
    let (st, hdrs, val) = send_json(
        app,
        Method::POST,
        "/api/v1/auth/setup",
        None,
        None,
        Some(json!({
            "username": "nunzio",
            "email": "owner@example.com",
            "simulation_email": "sim@example.com",
            "password": "super-secret-password",
            "locale": "it"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    (
        extract_cookie(&hdrs),
        val["csrf_token"].as_str().unwrap().to_string(),
    )
}

#[tokio::test]
async fn streaming_tier3_upload_and_content_type_preservation() {
    let (_dir, app, _state) = build_test_app().await;
    let (cookie, csrf) = setup_owner(&app).await;

    let (st, _, t3) = send_json(
        &app,
        Method::POST,
        "/api/v1/recipients",
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "name": "Giulia",
            "email": "giulia@example.com",
            "security_tier": "e2ee_invite_xwing"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let rid = t3["id"].as_str().unwrap().to_string();

    let (_, _, inv) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/recipients/{}/invite", rid),
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    let inv_tok = inv["invite_token"].as_str().unwrap();
    let (st, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/invite/{}/accept", inv_tok),
        None,
        None,
        Some(json!({ "public_key": b64url_encode(&vec![0xCDu8; 1216]) })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Valid raw LSCT v1 stream upload with explicit MIME type `image/jpeg` before `file`
    let item_id = "item-pq-media-1";
    let item_dek = SecretKey::generate();
    let pt: Vec<u8> = (0usize..70_000).map(|i| (i * 7) as u8).collect();
    let ct_blob = encrypt_bytes(&item_dek, &rid, item_id, &pt).unwrap();
    let boundary = "PQBoundary123";
    let payload_meta = json!({
        "v": 1,
        "xwing_key": {
            "v": 1,
            "kem": "ml_kem768_x25519",
            "ct": b64url_encode(&vec![1u8; 1120]),
            "s": b64url_encode(&[2u8; 16]),
            "n": b64url_encode(&[3u8; 24]),
            "w": b64url_encode(&[4u8; 48]),
        }
    })
    .to_string();
    let body = build_multipart_fields(
        boundary,
        &[
            ("item_id", item_id),
            ("original_name", "photo.jpg"),
            ("content_type", "image/jpeg"),
            ("client_encrypted", "true"),
            ("title", "{\"v\":1,\"s\":\"AA\",\"n\":\"AA\",\"c\":\"AA\"}"),
            ("payload", &payload_meta),
        ],
        ("photo.jpg", "application/octet-stream", &ct_blob),
        &[],
    );
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/recipients/{}/media", rid))
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let (_, _, detail) = send_json(
        &app,
        Method::GET,
        &format!("/api/v1/recipients/{}", rid),
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(detail["recipient"]["status"], "active");
    let items = detail["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["content_type"], "image/jpeg");
    assert_eq!(items[0]["is_client_encrypted"], true);

    // Truncated LSCT blob rejected
    let truncated = &ct_blob[..ct_blob.len() - 5];
    let bad_body = build_multipart_fields(
        boundary,
        &[("item_id", "bad-trunc"), ("client_encrypted", "true")],
        ("bad.bin", "application/octet-stream", truncated),
        &[],
    );
    let bad_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/recipients/{}/media", rid))
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .body(Body::from(bad_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);

    // Ordering check: `client_encrypted` after `file` rejected
    let order_body = build_multipart_fields(
        boundary,
        &[],
        ("bad.bin", "application/octet-stream", &ct_blob),
        &[("client_encrypted", "true")],
    );
    let order_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/recipients/{}/media", rid))
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .body(Body::from(order_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(order_resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn tier2_editor_unlock_and_edit_without_persisting_part_b() {
    let (_dir, app, state) = build_test_app().await;
    let (cookie, csrf) = setup_owner(&app).await;

    let (st, _, t2) = send_json(
        &app,
        Method::POST,
        "/api/v1/recipients",
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "name": "Marco",
            "email": "marco@example.com",
            "security_tier": "split_channel",
            "intro_message": "Ciao Marco"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let rid = t2["id"].as_str().unwrap().to_string();
    let part_b = t2["split_part_b"].as_str().unwrap().to_string();

    let (st, _, item) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/recipients/{}/items", rid),
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "item_type": "letter",
            "title": "Nota privata",
            "payload": { "markdown": "Testo segreto iniziale" },
            "split_part_b": part_b
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let item_id = item["id"].as_str().unwrap().to_string();

    // GET without X-Part-B stays encrypted
    let (st, _, locked) = send_json(
        &app,
        Method::GET,
        &format!("/api/v1/recipients/{}", rid),
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(locked["recipient"]["tier2_unlocked"], false);
    assert!(!locked["items"][0]["title"]
        .as_str()
        .unwrap()
        .contains("Nota privata"));

    // Wrong X-Part-B rejected
    let wrong_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/recipients/{}", rid))
                .header(header::COOKIE, &cookie)
                .header("x-part-b", b64url_encode(&[0x55u8; 32]))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_resp.status(), StatusCode::BAD_REQUEST);

    // Valid X-Part-B transiently decrypts intro and items
    let ok_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/recipients/{}", rid))
                .header(header::COOKIE, &cookie)
                .header("x-part-b", &part_b)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let ok_json: Value =
        serde_json::from_slice(&ok_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(ok_json["recipient"]["tier2_unlocked"], true);
    assert_eq!(ok_json["recipient"]["intro_message"], "Ciao Marco");
    assert_eq!(ok_json["items"][0]["title"], "Nota privata");
    assert_eq!(
        ok_json["items"][0]["payload"]["markdown"],
        "Testo segreto iniziale"
    );

    // Edit item with split_part_b
    let (st, _, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/v1/recipients/{}/items/{}", rid, item_id),
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "title": "Nota aggiornata",
            "payload": { "markdown": "Contenuto modificato" },
            "split_part_b": part_b
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let after_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/recipients/{}", rid))
                .header(header::COOKIE, &cookie)
                .header("x-part-b", &part_b)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let after_json: Value =
        serde_json::from_slice(&after_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(after_json["items"][0]["title"], "Nota aggiornata");
    assert_eq!(
        after_json["items"][0]["payload"]["markdown"],
        "Contenuto modificato"
    );

    // Verify part_b is NEVER persisted anywhere in the recipient DB row
    let row = sqlx::query(
        "SELECT key_envelope_json, COALESCE(split_part_a_enc, ''), COALESCE(intro_message_enc, '')
         FROM recipients WHERE id = ?",
    )
    .bind(&rid)
    .fetch_one(&state.pool)
    .await
    .unwrap();
    for col in 0..3 {
        let v: String = row.get(col);
        assert!(!v.contains(&part_b));
    }
}

#[tokio::test]
async fn tier1_email_direct_and_guardian_bilingual_templates() {
    let (_dir, app, state) = build_test_app().await;
    let (cookie, csrf) = setup_owner(&app).await;

    // 1. Tier 1 email_direct (EN) with XSS characters to verify HTML escaping
    let (_, _, r_direct) = send_json(
        &app,
        Method::POST,
        "/api/v1/recipients",
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "name": "Alice",
            "email": "alice@example.com",
            "locale": "en",
            "security_tier": "silent_link",
            "delivery_mode": "email_direct",
            "intro_message": "Hi <friend>"
        })),
    )
    .await;
    let r_direct_id = r_direct["id"].as_str().unwrap().to_string();
    send_json(
        &app,
        Method::POST,
        &format!("/api/v1/recipients/{}/items", r_direct_id),
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "item_type": "letter",
            "title": "Final <letter>",
            "payload": { "markdown": "Secret <b>Note</b>" }
        })),
    )
    .await;
    send_json(
        &app,
        Method::POST,
        &format!("/api/v1/recipients/{}/items", r_direct_id),
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "item_type": "external_ref",
            "title": "Bank",
            "payload": { "url": "https://bank.example", "notes": "Branch", "secret": "XYZ-123" }
        })),
    )
    .await;

    // 2. Tier 1 portal mode with one include_in_email=true and one include_in_email=false
    let (_, _, r_mix) = send_json(
        &app,
        Method::POST,
        "/api/v1/recipients",
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "name": "Luca",
            "email": "luca@example.com",
            "locale": "it",
            "security_tier": "silent_link",
            "delivery_mode": "portal"
        })),
    )
    .await;
    let r_mix_id = r_mix["id"].as_str().unwrap().to_string();
    send_json(
        &app,
        Method::POST,
        &format!("/api/v1/recipients/{}/items", r_mix_id),
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "item_type": "letter",
            "title": "Inclusa",
            "payload": { "markdown": "INLINE_YES" },
            "include_in_email": true
        })),
    )
    .await;
    send_json(
        &app,
        Method::POST,
        &format!("/api/v1/recipients/{}/items", r_mix_id),
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "item_type": "letter",
            "title": "Solo portale",
            "payload": { "markdown": "PORTAL_ONLY_NO" },
            "include_in_email": false
        })),
    )
    .await;

    // 3. Tier 2 recipient (attempting email_direct & include_in_email must be refused!)
    let (_, _, r_t2) = send_json(
        &app,
        Method::POST,
        "/api/v1/recipients",
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "name": "Marco",
            "email": "marco@example.com",
            "locale": "it",
            "security_tier": "split_channel",
            "delivery_mode": "email_direct"
        })),
    )
    .await;
    let r_t2_id = r_t2["id"].as_str().unwrap().to_string();
    let r_t2_pb = r_t2["split_part_b"].as_str().unwrap().to_string();
    send_json(
        &app,
        Method::POST,
        &format!("/api/v1/recipients/{}/items", r_t2_id),
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "item_type": "letter",
            "title": "Segreto T2",
            "payload": { "markdown": "TOPSECRET_T2" },
            "include_in_email": true,
            "split_part_b": r_t2_pb
        })),
    )
    .await;

    // 4. Tier 3 recipient
    let (_, _, r_t3) = send_json(
        &app,
        Method::POST,
        "/api/v1/recipients",
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "name": "Sofia",
            "email": "sofia@example.com",
            "locale": "en",
            "security_tier": "e2ee_passphrase",
            "delivery_mode": "email_direct",
            "key_envelope": {
                "v": 1,
                "tier": "e2ee_passphrase",
                "kdf": "argon2id",
                "kdf_params": { "m_kib": 65536, "t": 3, "p": 1 },
                "salt": b64url_encode(&[1u8; 16]),
                "nonce": b64url_encode(&[2u8; 24]),
                "wrapped_dek": b64url_encode(&[3u8; 48])
            }
        })),
    )
    .await;
    let r_t3_id = r_t3["id"].as_str().unwrap().to_string();
    send_json(
        &app,
        Method::POST,
        &format!("/api/v1/recipients/{}/items", r_t3_id),
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "item_type": "letter",
            "title": "CIPHER_TITLE",
            "payload": "TOPSECRET_T3",
            "include_in_email": true
        })),
    )
    .await;

    let split_a_enc: Option<String> =
        sqlx::query_scalar("SELECT split_part_a_enc FROM recipients WHERE id = ?")
            .bind(&r_t2_id)
            .fetch_one(&state.pool)
            .await
            .unwrap();

    let effects = vec![
        SideEffect::DeliverRecipient {
            recipient_id: r_direct_id,
            recipient_name: "Alice".into(),
            recipient_email: "alice@example.com".into(),
            recipient_locale: "en".into(),
            security_tier: "silent_link".into(),
            delivery_mode: "email_direct".into(),
            portal_token: "tok-alice".into(),
            split_part_a_enc: None,
        },
        SideEffect::DeliverRecipient {
            recipient_id: r_mix_id,
            recipient_name: "Luca".into(),
            recipient_email: "luca@example.com".into(),
            recipient_locale: "it".into(),
            security_tier: "silent_link".into(),
            delivery_mode: "portal".into(),
            portal_token: "tok-luca".into(),
            split_part_a_enc: None,
        },
        SideEffect::DeliverRecipient {
            recipient_id: r_t2_id,
            recipient_name: "Marco".into(),
            recipient_email: "marco@example.com".into(),
            recipient_locale: "it".into(),
            security_tier: "split_channel".into(),
            delivery_mode: "portal".into(),
            portal_token: "tok-marco".into(),
            split_part_a_enc: split_a_enc,
        },
        SideEffect::DeliverRecipient {
            recipient_id: r_t3_id,
            recipient_name: "Sofia".into(),
            recipient_email: "sofia@example.com".into(),
            recipient_locale: "en".into(),
            security_tier: "e2ee_passphrase".into(),
            delivery_mode: "portal".into(),
            portal_token: "tok-sofia".into(),
            split_part_a_enc: None,
        },
        SideEffect::PingGuardian {
            guardian_id: "g-it".into(),
            guardian_name: "Paolo".into(),
            guardian_email: "paolo@example.com".into(),
            guardian_telegram_chat_id: None,
            guardian_locale: "it".into(),
            guardian_token: "gtok-it".into(),
        },
        SideEffect::PingGuardian {
            guardian_id: "g-en".into(),
            guardian_name: "Claire".into(),
            guardian_email: "claire@example.com".into(),
            guardian_telegram_chat_id: None,
            guardian_locale: "en".into(),
            guardian_token: "gtok-en".into(),
        },
    ];

    for fx in effects {
        handle_side_effect(
            &state.pool,
            &state.config,
            &state.master_key,
            fx,
            1_700_000_000,
        )
        .await
        .unwrap();
    }

    let get_outbox = |email: &str| {
        let pool = state.pool.clone();
        let email = email.to_string();
        async move {
            sqlx::query(
                "SELECT subject, body_text, COALESCE(body_html, '') FROM email_outbox WHERE to_email = ?",
            )
            .bind(email)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };

    let alice = get_outbox("alice@example.com").await;
    let alice_text: String = alice.get(1);
    let alice_html: String = alice.get(2);
    assert!(alice_text.contains("Secret <b>Note</b>"));
    assert!(alice_text.contains("XYZ-123"));
    assert!(!alice_text.contains("tok-alice"));
    assert!(alice_html.contains("Secret &lt;b&gt;Note&lt;/b&gt;"));
    assert!(alice_html.contains("Hi &lt;friend&gt;"));
    assert!(!alice_html.contains("<b>Note</b>"));

    let luca = get_outbox("luca@example.com").await;
    let luca_text: String = luca.get(1);
    assert!(luca_text.contains("INLINE_YES"));
    assert!(!luca_text.contains("PORTAL_ONLY_NO"));
    assert!(luca_text.contains("tok-luca"));

    let marco = get_outbox("marco@example.com").await;
    let marco_text: String = marco.get(1);
    let marco_html: String = marco.get(2);
    assert!(!marco_text.contains("TOPSECRET_T2"));
    assert!(!marco_html.contains("TOPSECRET_T2"));
    assert!(marco_text.contains("/p/tok-marco#"));

    let sofia = get_outbox("sofia@example.com").await;
    let sofia_text: String = sofia.get(1);
    let sofia_html: String = sofia.get(2);
    assert!(!sofia_text.contains("TOPSECRET_T3"));
    assert!(!sofia_html.contains("TOPSECRET_T3"));
    assert!(sofia_text.contains("/p/tok-sofia"));

    let paolo = get_outbox("paolo@example.com").await;
    assert!(paolo.get::<String, _>(0).contains("Verifica per"));
    assert!(paolo
        .get::<String, _>(2)
        .contains("Metti in pausa la consegna"));

    let claire = get_outbox("claire@example.com").await;
    assert!(claire.get::<String, _>(0).contains("Please check on"));
    assert!(claire.get::<String, _>(2).contains("Pause delivery"));

    // Verify simulation preview shows Tier 1 email_direct content while still targeting sim@example.com
    send_json(
        &app,
        Method::POST,
        "/api/v1/simulation/start",
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "send_emails": false })),
    )
    .await;
    for _ in 0..4 {
        send_json(
            &app,
            Method::POST,
            "/api/v1/simulation/step",
            Some(&cookie),
            Some(&csrf),
            None,
        )
        .await;
    }
    let (_, _, sim) = send_json(
        &app,
        Method::GET,
        "/api/v1/simulation",
        Some(&cookie),
        None,
        None,
    )
    .await;
    let alice_sim = sim["messages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["subject"].as_str().unwrap().contains("Alice"))
        .unwrap();
    assert_eq!(alice_sim["target_email"], "sim@example.com");
    assert!(alice_sim["body_preview"]
        .as_str()
        .unwrap()
        .contains("Secret <b>Note</b>"));
}

#[tokio::test]
async fn account_password_change_totp_disable_and_recipient_polish() {
    let (_dir, app, _state) = build_test_app().await;
    let (cookie1, csrf1) = setup_owner(&app).await;

    // Second independent session
    let (st, hdrs2, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        None,
        Some(json!({
            "username": "nunzio",
            "password": "super-secret-password"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let cookie2 = extract_cookie(&hdrs2);

    // Wrong current password rejected
    let (st_bad, _, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/auth/change-password",
        Some(&cookie1),
        Some(&csrf1),
        Some(json!({
            "current_password": "wrong-password",
            "new_password": "new-strong-password-1"
        })),
    )
    .await;
    assert_eq!(st_bad, StatusCode::UNAUTHORIZED);

    // Valid password change keeps caller session and invalidates second session
    let (st_ok, _, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/auth/change-password",
        Some(&cookie1),
        Some(&csrf1),
        Some(json!({
            "current_password": "super-secret-password",
            "new_password": "new-strong-password-1"
        })),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK);

    // Owner profile update (email, simulation_email, locale)
    let (st_prof_bad, _, _) = send_json(
        &app,
        Method::PUT,
        "/api/v1/auth/profile",
        Some(&cookie1),
        Some(&csrf1),
        Some(json!({ "email": "not-an-email" })),
    )
    .await;
    assert_eq!(st_prof_bad, StatusCode::BAD_REQUEST);

    let (st_prof_ok, _, prof_res) = send_json(
        &app,
        Method::PUT,
        "/api/v1/auth/profile",
        Some(&cookie1),
        Some(&csrf1),
        Some(json!({
            "email": "owner-new@example.com",
            "simulation_email": "sim-new@example.com",
            "locale": "en"
        })),
    )
    .await;
    assert_eq!(st_prof_ok, StatusCode::OK);
    assert_eq!(prof_res["locale"], "en");

    let (_, _, st_after_prof) = send_json(
        &app,
        Method::GET,
        "/api/v1/auth/status",
        Some(&cookie1),
        None,
        None,
    )
    .await;
    assert_eq!(st_after_prof["owner"]["email"], "owner-new@example.com");
    assert_eq!(
        st_after_prof["owner"]["simulation_email"],
        "sim-new@example.com"
    );
    assert_eq!(st_after_prof["owner"]["locale"], "en");

    let (st_c1, _, _) = send_json(
        &app,
        Method::GET,
        "/api/v1/switch",
        Some(&cookie1),
        None,
        None,
    )
    .await;
    assert_eq!(st_c1, StatusCode::OK);

    let (st_c2, _, _) = send_json(
        &app,
        Method::GET,
        "/api/v1/switch",
        Some(&cookie2),
        None,
        None,
    )
    .await;
    assert_eq!(st_c2, StatusCode::UNAUTHORIZED);

    // TOTP enable + disable roundtrip
    let (st, _, begin) = send_json(
        &app,
        Method::POST,
        "/api/v1/auth/totp/begin",
        Some(&cookie1),
        Some(&csrf1),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let secret_b32 = begin["secret_base32"].as_str().unwrap();
    let totp = build_totp(secret_b32, "nunzio").unwrap();
    let code = totp.generate_current().to_string();

    let (st, _, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/auth/totp/confirm",
        Some(&cookie1),
        Some(&csrf1),
        Some(json!({ "code": code })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (_, _, auth_on) = send_json(
        &app,
        Method::GET,
        "/api/v1/auth/status",
        Some(&cookie1),
        None,
        None,
    )
    .await;
    assert_eq!(auth_on["owner"]["totp_enabled"], true);

    let code2 = totp.generate_current().to_string();
    let (st, _, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/auth/totp/disable",
        Some(&cookie1),
        Some(&csrf1),
        Some(json!({ "password": "new-strong-password-1", "totp_code": code2 })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (_, _, auth_off) = send_json(
        &app,
        Method::GET,
        "/api/v1/auth/status",
        Some(&cookie1),
        None,
        None,
    )
    .await;
    assert_eq!(auth_off["owner"]["totp_enabled"], false);

    // Post-creation intro_message, Tier 1 soft_pin set/verify/clear, and portal token revocation
    let (_, _, rec) = send_json(
        &app,
        Method::POST,
        "/api/v1/recipients",
        Some(&cookie1),
        Some(&csrf1),
        Some(json!({
            "name": "Elena",
            "email": "elena@example.com",
            "security_tier": "silent_link"
        })),
    )
    .await;
    let rid = rec["id"].as_str().unwrap().to_string();

    let (st, _, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/v1/recipients/{}", rid),
        Some(&cookie1),
        Some(&csrf1),
        Some(json!({
            "intro_message": "Aggiornamento iniziale",
            "soft_pin": "4321",
            "delivery_mode": "email_direct"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (_, _, detail) = send_json(
        &app,
        Method::GET,
        &format!("/api/v1/recipients/{}", rid),
        Some(&cookie1),
        None,
        None,
    )
    .await;
    assert_eq!(
        detail["recipient"]["intro_message"],
        "Aggiornamento iniziale"
    );
    assert_eq!(detail["recipient"]["has_pin"], true);
    assert_eq!(detail["recipient"]["delivery_mode"], "email_direct");

    let (_, _, pv) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/recipients/{}/preview-token", rid),
        Some(&cookie1),
        Some(&csrf1),
        None,
    )
    .await;
    let tok = pv["token"].as_str().unwrap().to_string();

    let (_, _, locked_pv) = send_json(
        &app,
        Method::GET,
        &format!("/api/v1/portal/{}", tok),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(locked_pv["locked"], true);
    assert_eq!(locked_pv["reason"], "pin_required");

    let (st, _, unlocked_pv) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/portal/{}/unlock", tok),
        None,
        None,
        Some(json!({ "pin": "4321" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(unlocked_pv["locked"], false);
    assert_eq!(unlocked_pv["intro_message"], "Aggiornamento iniziale");

    // Clear PIN
    let (st, _, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/v1/recipients/{}", rid),
        Some(&cookie1),
        Some(&csrf1),
        Some(json!({ "soft_pin": "" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (_, _, d2) = send_json(
        &app,
        Method::GET,
        &format!("/api/v1/recipients/{}", rid),
        Some(&cookie1),
        None,
        None,
    )
    .await;
    assert_eq!(d2["recipient"]["has_pin"], false);
    assert_eq!(d2["recipient"]["active_portal_tokens"], 1);

    // Revoke portal tokens
    let (st, _, rev) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/recipients/{}/revoke-tokens", rid),
        Some(&cookie1),
        Some(&csrf1),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rev["revoked_count"], 1);

    let (st_gone, _, _) = send_json(
        &app,
        Method::GET,
        &format!("/api/v1/portal/{}", tok),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st_gone, StatusCode::UNAUTHORIZED);

    let (_, _, d3) = send_json(
        &app,
        Method::GET,
        &format!("/api/v1/recipients/{}", rid),
        Some(&cookie1),
        None,
        None,
    )
    .await;
    assert_eq!(d3["recipient"]["active_portal_tokens"], 0);
}
