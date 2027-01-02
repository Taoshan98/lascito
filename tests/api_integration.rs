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

#[tokio::test]
async fn migration_0001_to_0002_preserves_data_and_all_8_locales() {
    use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
    use std::str::FromStr;

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("vault.db");
    let url = format!("sqlite://{}", db_path.to_string_lossy());
    let opts = SqliteConnectOptions::from_str(&url)
        .unwrap()
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .foreign_keys(true);
    let legacy_pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
        .unwrap();

    // Manually apply ONLY 0001_init.sql and record it in _sqlx_migrations
    let mig1 = include_str!("../migrations/0001_init.sql");
    sqlx::raw_sql(mig1).execute(&legacy_pool).await.unwrap();
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS _sqlx_migrations (
            version BIGINT PRIMARY KEY,
            description TEXT NOT NULL,
            installed_on TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            success BOOLEAN NOT NULL,
            checksum BLOB NOT NULL,
            execution_time BIGINT NOT NULL
        )",
    )
    .execute(&legacy_pool)
    .await
    .unwrap();
    let checksum = {
        use sha2::{Digest, Sha384};
        Sha384::digest(mig1.as_bytes()).to_vec()
    };
    sqlx::query(
        "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time)
         VALUES (1, 'init', 1, ?, 1)",
    )
    .bind(checksum)
    .execute(&legacy_pool)
    .await
    .unwrap();

    // Seed v1.0.0 data with FK relationships
    sqlx::query(
        "INSERT INTO owner_account (id, username, password_hash, email, simulation_email, totp_enabled, locale, created_at, updated_at)
         VALUES (1, 'owner1', 'hash', 'owner@example.com', 'sim@example.com', 0, 'it', 100, 100)",
    )
    .execute(&legacy_pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO guardians (id, name, email, locale, enabled, created_at, updated_at)
         VALUES ('g-1', 'Guard One', 'g1@example.com', 'en', 1, 100, 100)",
    )
    .execute(&legacy_pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO recipients (id, name, email, locale, security_tier, delivery_mode, delivery_delay_days, key_envelope_json, status, created_at, updated_at)
         VALUES ('r-1', 'Rec One', 'r1@example.com', 'it', 'silent_link', 'portal', 0, '{}', 'active', 100, 100)",
    )
    .execute(&legacy_pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO recipients (id, name, email, locale, security_tier, delivery_mode, delivery_delay_days, key_envelope_json, status, delivered_at, created_at, updated_at)
         VALUES ('r-2', 'Rec Two', 'r2@example.com', 'en', 'silent_link', 'portal', 0, '{}', 'delivered', 200, 100, 200)",
    )
    .execute(&legacy_pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO blobs (id, storage_backend, storage_key, content_type, plaintext_size, encrypted_size, sha256_cipher, is_client_encrypted, created_at)
         VALUES ('b-1', 'local_fs', 'sk-1', 'text/plain', 5, 54, 'abc', 0, 100)",
    )
    .execute(&legacy_pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO envelope_items (id, recipient_id, item_type, sort_order, title_enc, payload_enc, blob_id, include_in_email, is_client_encrypted, created_at, updated_at)
         VALUES ('i-1', 'r-1', 'managed_media', 0, 't', 'p', 'b-1', 0, 0, 100, 100)",
    )
    .execute(&legacy_pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO delivery_tokens (id, token_hash, purpose, recipient_id, created_at)
         VALUES ('dt-1', 'hash-r1', 'portal_live', 'r-1', 100)",
    )
    .execute(&legacy_pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO delivery_tokens (id, token_hash, purpose, guardian_id, created_at)
         VALUES ('dt-2', 'hash-g1', 'guardian_live', 'g-1', 100)",
    )
    .execute(&legacy_pool)
    .await
    .unwrap();
    legacy_pool.close().await;

    // Now upgrade via production open_and_migrate()
    let migrated = open_and_migrate(&db_path).await.unwrap();

    // Verify zero data loss across ALL tables and foreign keys
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM owner_account")
            .fetch_one(&migrated)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM guardians")
            .fetch_one(&migrated)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM recipients")
            .fetch_one(&migrated)
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT status FROM recipients WHERE id = 'r-2'")
            .fetch_one(&migrated)
            .await
            .unwrap(),
        "delivered"
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM blobs")
            .fetch_one(&migrated)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM envelope_items")
            .fetch_one(&migrated)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM delivery_tokens")
            .fetch_one(&migrated)
            .await
            .unwrap(),
        2
    );
    let fk_rows = sqlx::query("PRAGMA foreign_key_check")
        .fetch_all(&migrated)
        .await
        .unwrap();
    assert!(fk_rows.is_empty());

    // Verify all 8 locales are accepted after migration
    for loc in ["it", "en", "es", "zh", "de", "fr", "pt", "ja"] {
        sqlx::query("UPDATE owner_account SET locale = ? WHERE id = 1")
            .bind(loc)
            .execute(&migrated)
            .await
            .unwrap();
        sqlx::query("UPDATE guardians SET locale = ? WHERE id = 'g-1'")
            .bind(loc)
            .execute(&migrated)
            .await
            .unwrap();
        sqlx::query("UPDATE recipients SET locale = ? WHERE id = 'r-1'")
            .bind(loc)
            .execute(&migrated)
            .await
            .unwrap();
    }
    // Unsupported locale rejected by CHECK constraint
    assert!(
        sqlx::query("UPDATE owner_account SET locale = 'xx' WHERE id = 1")
            .execute(&migrated)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn notification_channels_crud_masking_and_mock_drivers() {
    use axum::extract::State as AxState;
    use axum::routing::any;
    use chacha20poly1305::aead::KeyInit;
    use hmac::{Hmac, Mac};
    use lascito::notify::channels::{
        send_channel_notification, ChannelKind, ChannelSecretConfig, NotificationPayload,
        NotifyEventKind,
    };
    use sha2::Sha256;
    use std::sync::Mutex;

    #[derive(Clone)]
    struct MockLog(Arc<Mutex<Vec<(String, axum::http::HeaderMap, String)>>>);

    let log = MockLog(Arc::new(Mutex::new(Vec::new())));
    let mock_router = axum::Router::new()
        .route(
            "/{*path}",
            any(
                |AxState(st): AxState<MockLog>,
                 uri: axum::http::Uri,
                 hdrs: axum::http::HeaderMap,
                 body: axum::body::Bytes| async move {
                    st.0.lock().unwrap().push((
                        uri.path().to_string(),
                        hdrs,
                        String::from_utf8_lossy(&body).to_string(),
                    ));
                    StatusCode::OK
                },
            ),
        )
        .with_state(log.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    tokio::spawn(async move {
        axum::serve(listener, mock_router).await.unwrap();
    });

    // Test every driver against local mock server
    let payload = NotificationPayload {
        event: NotifyEventKind::CheckinReminder,
        severity: "warning",
        title: "Reminder".into(),
        message: "Please check in".into(),
        checkin_url: Some("https://vault.example/checkin/tok123".into()),
        checkin_label: Some("I am okay".into()),
        timestamp: 1700000000,
    };

    // 1. ntfy with 1-tap Actions header
    send_channel_notification(
        ChannelKind::Ntfy,
        &ChannelSecretConfig {
            server_url: Some(base_url.clone()),
            topic: Some("lascito-topic".into()),
            bearer_token: Some("tk_ntfy".into()),
            ..Default::default()
        },
        &payload,
    )
    .await
    .unwrap();

    // 2. Gotify
    send_channel_notification(
        ChannelKind::Gotify,
        &ChannelSecretConfig {
            server_url: Some(base_url.clone()),
            app_token: Some("gotify_tok".into()),
            priority: Some(7),
            ..Default::default()
        },
        &payload,
    )
    .await
    .unwrap();

    // 3. Discord
    send_channel_notification(
        ChannelKind::Discord,
        &ChannelSecretConfig {
            webhook_url: Some(format!("{base_url}/discord")),
            ..Default::default()
        },
        &payload,
    )
    .await
    .unwrap();

    // 4. Slack
    send_channel_notification(
        ChannelKind::Slack,
        &ChannelSecretConfig {
            webhook_url: Some(format!("{base_url}/slack")),
            ..Default::default()
        },
        &payload,
    )
    .await
    .unwrap();

    // 5. Webhook with HMAC-SHA256 signature
    let hmac_secret = "wh-secret-xyz";
    send_channel_notification(
        ChannelKind::Webhook,
        &ChannelSecretConfig {
            url: Some(format!("{base_url}/hook")),
            auth_header: Some("Bearer hook-tok".into()),
            hmac_secret: Some(hmac_secret.into()),
            ..Default::default()
        },
        &payload,
    )
    .await
    .unwrap();

    // 6. Apprise API
    send_channel_notification(
        ChannelKind::AppriseApi,
        &ChannelSecretConfig {
            endpoint_url: Some(format!("{base_url}/notify")),
            urls: Some("mailto://user:pass@example.com".into()),
            tag: Some("family".into()),
            ..Default::default()
        },
        &payload,
    )
    .await
    .unwrap();

    let captured = log.0.lock().unwrap().clone();
    assert_eq!(captured.len(), 6);

    // Verify ntfy Actions header
    assert_eq!(captured[0].0, "/lascito-topic");
    let act = captured[0].1.get("actions").unwrap().to_str().unwrap();
    assert!(act.contains("view, I am okay, https://vault.example/checkin/tok123"));
    assert_eq!(
        captured[0]
            .1
            .get("authorization")
            .unwrap()
            .to_str()
            .unwrap(),
        "Bearer tk_ntfy"
    );

    // Verify Gotify header
    assert_eq!(
        captured[1].1.get("x-gotify-key").unwrap().to_str().unwrap(),
        "gotify_tok"
    );

    // Verify Webhook HMAC-SHA256 signature
    let wh_sig = captured[4]
        .1
        .get("x-lascito-signature")
        .unwrap()
        .to_str()
        .unwrap();
    let mut mac = Hmac::<Sha256>::new_from_slice(hmac_secret.as_bytes()).unwrap();
    mac.update(captured[4].2.as_bytes());
    let expected_sig = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
    assert_eq!(wh_sig, expected_sig);

    // Verify Apprise JSON
    let ap: Value = serde_json::from_str(&captured[5].2).unwrap();
    assert_eq!(ap["tag"], "family");
    assert_eq!(ap["urls"], "mailto://user:pass@example.com");

    // Verify REST API CRUD, secret masking, and pre-save test even when enabled = false
    let (_dir, app, _state) = build_test_app().await;
    let (cookie, csrf) = setup_owner(&app).await;

    // Pre-save unsaved SMTP test must NOT fail with "SMTP is disabled"
    let (st_smtp, _, smtp_err) = send_json(
        &app,
        Method::POST,
        "/api/v1/notifications/smtp/test",
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "host": "127.0.0.1",
            "port": 1,
            "from_email": "from@example.com",
            "tls_mode": "none"
        })),
    )
    .await;
    assert_eq!(st_smtp, StatusCode::BAD_REQUEST);
    assert!(!smtp_err["error"].as_str().unwrap().contains("disabled"));

    // Pre-save channel test (never saved in DB)
    let (st_test, _, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/notifications/channels/test",
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "kind": "ntfy",
            "name": "Unsaved ntfy",
            "config": { "server_url": base_url, "topic": "unsaved" }
        })),
    )
    .await;
    assert_eq!(st_test, StatusCode::OK);

    // Create disabled channel -> test by id still succeeds, GET masks secret
    let (st_c, _, created) = send_json(
        &app,
        Method::POST,
        "/api/v1/notifications/channels",
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "name": "My Webhook",
            "kind": "webhook",
            "enabled": false,
            "events": ["checkin_reminder"],
            "config": { "url": format!("{base_url}/saved"), "hmac_secret": "top-secret-hmac" }
        })),
    )
    .await;
    assert_eq!(st_c, StatusCode::OK);
    let ch_id = created["id"].as_str().unwrap().to_string();

    let (_, _, listed) = send_json(
        &app,
        Method::GET,
        "/api/v1/notifications/channels",
        Some(&cookie),
        None,
        None,
    )
    .await;
    let ch_list = listed["channels"].as_array().unwrap();
    assert_eq!(ch_list.len(), 1);
    assert_eq!(ch_list[0]["config"]["has_hmac_secret"], true);
    assert!(!listed.to_string().contains("top-secret-hmac"));

    let (st_tid, _, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/notifications/channels/test",
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "id": ch_id })),
    )
    .await;
    assert_eq!(st_tid, StatusCode::OK);

    let (st_del, _, _) = send_json(
        &app,
        Method::DELETE,
        &format!("/api/v1/notifications/channels/{ch_id}"),
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st_del, StatusCode::OK);
}

#[tokio::test]
async fn s3_sigv4_mirror_multipart_and_encrypted_snapshot() {
    use axum::extract::{Path as AxPath, Query, State as AxState};
    use axum::response::IntoResponse;
    use axum::routing::any;
    use lascito::storage::s3::{create_and_upload_db_snapshot, S3BlobStore, S3Settings};
    use lascito::storage::BlobStore;
    use std::collections::HashMap;
    use std::sync::Mutex;

    type MultipartMap = HashMap<String, Vec<(u32, Vec<u8>)>>;

    #[derive(Clone, Default)]
    struct MockS3 {
        objects: Arc<Mutex<HashMap<String, Vec<u8>>>>,
        multipart: Arc<Mutex<MultipartMap>>,
        auth_headers: Arc<Mutex<Vec<String>>>,
    }

    let store_state = MockS3::default();
    let mock = axum::Router::new()
        .route(
            "/{bucket}",
            any(
                |AxState(st): AxState<MockS3>,
                 AxPath(_bucket): AxPath<String>,
                 Query(q): Query<HashMap<String, String>>,
                 hdrs: axum::http::HeaderMap| async move {
                    if let Some(a) = hdrs.get("authorization").and_then(|v| v.to_str().ok()) {
                        st.auth_headers.lock().unwrap().push(a.to_string());
                    }
                    let prefix = q.get("prefix").cloned().unwrap_or_default();
                    let objs = st.objects.lock().unwrap();
                    let mut xml = String::from("<ListBucketResult><IsTruncated>false</IsTruncated>");
                    for k in objs.keys() {
                        if k.starts_with(&prefix) {
                            xml.push_str(&format!("<Contents><Key>{k}</Key></Contents>"));
                        }
                    }
                    xml.push_str("</ListBucketResult>");
                    (StatusCode::OK, xml).into_response()
                },
            ),
        )
        .route(
            "/{bucket}/{*key}",
            any(
                |AxState(st): AxState<MockS3>,
                 method: Method,
                 AxPath((_bucket, key)): AxPath<(String, String)>,
                 Query(q): Query<HashMap<String, String>>,
                 hdrs: axum::http::HeaderMap,
                 body: axum::body::Bytes| async move {
                    if let Some(a) = hdrs.get("authorization").and_then(|v| v.to_str().ok()) {
                        st.auth_headers.lock().unwrap().push(a.to_string());
                    }
                    match method {
                        Method::POST if q.contains_key("uploads") => {
                            st.multipart.lock().unwrap().insert(key, Vec::new());
                            (
                                StatusCode::OK,
                                "<InitiateMultipartUploadResult><UploadId>u-123</UploadId></InitiateMultipartUploadResult>",
                            )
                                .into_response()
                        }
                        Method::POST if q.contains_key("uploadId") => {
                            let mut parts = st
                                .multipart
                                .lock()
                                .unwrap()
                                .remove(&key)
                                .unwrap_or_default();
                            parts.sort_by_key(|(n, _)| *n);
                            let mut merged = Vec::new();
                            for (_, b) in parts {
                                merged.extend_from_slice(&b);
                            }
                            st.objects.lock().unwrap().insert(key, merged);
                            (StatusCode::OK, "<CompleteMultipartUploadResult/>").into_response()
                        }
                        Method::PUT if q.contains_key("partNumber") => {
                            let pnum: u32 = q["partNumber"].parse().unwrap();
                            st.multipart
                                .lock()
                                .unwrap()
                                .entry(key)
                                .or_default()
                                .push((pnum, body.to_vec()));
                            (StatusCode::OK, [(header::ETAG, "\"etag1\"")], "").into_response()
                        }
                        Method::PUT => {
                            st.objects.lock().unwrap().insert(key, body.to_vec());
                            (StatusCode::OK, "").into_response()
                        }
                        Method::HEAD => {
                            if st.objects.lock().unwrap().contains_key(&key) {
                                (StatusCode::OK, "").into_response()
                            } else {
                                (StatusCode::NOT_FOUND, "").into_response()
                            }
                        }
                        Method::GET => {
                            if let Some(bytes) = st.objects.lock().unwrap().get(&key).cloned() {
                                (StatusCode::OK, bytes).into_response()
                            } else {
                                (StatusCode::NOT_FOUND, "").into_response()
                            }
                        }
                        Method::DELETE => {
                            st.objects.lock().unwrap().remove(&key);
                            (StatusCode::NO_CONTENT, "").into_response()
                        }
                        _ => (StatusCode::METHOD_NOT_ALLOWED, "").into_response(),
                    }
                },
            ),
        )
        .with_state(store_state.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let endpoint = format!("http://{addr}");
    tokio::spawn(async move {
        axum::serve(listener, mock).await.unwrap();
    });

    let cfg = S3Settings {
        enabled: true,
        endpoint: endpoint.clone(),
        region: "eu-central-1".into(),
        bucket: "lascito-test".into(),
        prefix: "backup".into(),
        force_path_style: true,
        access_key: Some("AKIAEXAMPLE".into()),
        secret_key: Some("SECRETEXAMPLE".into()),
        sync_blobs: true,
        sync_db_snapshots: true,
        last_sync_at: None,
        last_error: None,
    };
    let s3 = S3BlobStore::from_settings(&cfg)
        .unwrap()
        .with_multipart_part_size(1024);

    let (dir, app, state) = build_test_app().await;
    let (cookie, csrf) = setup_owner(&app).await;

    // 1. Small single PUT + HEAD + GET + List + DELETE
    let small_file = dir.path().join("small.lsct");
    std::fs::write(&small_file, b"LSCT-small-payload").unwrap();
    s3.put_raw_file("backup/blobs/small.lsct", &small_file)
        .await
        .unwrap();
    assert!(s3.head_object("backup/blobs/small.lsct").await.unwrap());
    assert_eq!(
        s3.get_raw_bytes("backup/blobs/small.lsct").await.unwrap(),
        b"LSCT-small-payload"
    );
    let keys = s3.list_keys("backup/blobs/").await.unwrap();
    assert!(keys.contains(&"backup/blobs/small.lsct".to_string()));

    // 2. Multipart upload (> part_size)
    let big_data: Vec<u8> = (0..3500usize).map(|i| (i % 251) as u8).collect();
    let big_file = dir.path().join("big.lsct");
    std::fs::write(&big_file, &big_data).unwrap();
    s3.put_raw_file("backup/blobs/big.lsct", &big_file)
        .await
        .unwrap();
    assert_eq!(
        s3.get_raw_bytes("backup/blobs/big.lsct").await.unwrap(),
        big_data
    );

    // 3. Encrypted SQLite snapshot upload (verify starts with LSCT magic, NOT SQLite header!)
    let snap_key =
        create_and_upload_db_snapshot(&state.pool, &state.master_key, dir.path(), &cfg, &s3)
            .await
            .unwrap();
    let snap_bytes = s3.get_raw_bytes(&snap_key).await.unwrap();
    assert!(snap_bytes.starts_with(b"LSCT"));
    assert!(!snap_bytes.starts_with(b"SQLite format 3"));

    // Verify SigV4 authorization headers were sent on every request
    let auths = store_state.auth_headers.lock().unwrap().clone();
    assert!(!auths.is_empty());
    assert!(auths
        .iter()
        .all(|h| h.starts_with("AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/")));

    // Delete test
    s3.delete_object("backup/blobs/small.lsct").await.unwrap();
    assert!(!s3.head_object("backup/blobs/small.lsct").await.unwrap());

    // Pre-save S3 test endpoint works even with enabled = false
    let (st_s3, _, s3_res) = send_json(
        &app,
        Method::POST,
        "/api/v1/storage/s3/test",
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "endpoint": endpoint,
            "region": "eu-central-1",
            "bucket": "lascito-test",
            "prefix": "backup",
            "force_path_style": true,
            "access_key": "AKIAEXAMPLE",
            "secret_key": "SECRETEXAMPLE"
        })),
    )
    .await;
    assert_eq!(st_s3, StatusCode::OK);
    assert_eq!(s3_res["object_count"], 1);
}

#[tokio::test]
async fn tier4_shamir_api_and_emergency_kit_zip_export() {
    let (_dir, app, state) = build_test_app().await;
    let (cookie, csrf) = setup_owner(&app).await;

    // 1. Tier 1 recipient with letter + media blob
    let (st, _, t1) = send_json(
        &app,
        Method::POST,
        "/api/v1/recipients",
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "name": "Elena",
            "email": "elena@example.com",
            "locale": "ja",
            "security_tier": "silent_link",
            "intro_message": "Hello Elena"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let t1_id = t1["id"].as_str().unwrap().to_string();

    let (st, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/recipients/{t1_id}/items"),
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "item_type": "letter",
            "title": "Test Letter",
            "payload": { "markdown": "Dear Elena" }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let boundary = "KitMediaBnd";
    let media_bytes = b"emergency-kit-media-payload";
    let mp_body = build_multipart_body(boundary, "doc.txt", "text/plain", media_bytes, "Doc");
    let up_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/recipients/{t1_id}/media"))
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .body(Body::from(mp_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(up_resp.status(), StatusCode::OK);

    // 2. Tier 4 Shamir validation: K > N rejected
    let (st_bad, _, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/recipients",
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "name": "Bad Shamir",
            "email": "bad@example.com",
            "security_tier": "shamir_threshold",
            "key_envelope": {
                "v": 1,
                "tier": "shamir_threshold",
                "threshold": 5,
                "total_shares": 3,
                "field": "gf256",
                "share_hints": []
            }
        })),
    )
    .await;
    assert_eq!(st_bad, StatusCode::BAD_REQUEST);

    // Valid Tier 4 Shamir 3-of-5 recipient
    let (st_sh, _, sh_rec) = send_json(
        &app,
        Method::POST,
        "/api/v1/recipients",
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "name": "Shamir Heir",
            "email": "heir@example.com",
            "locale": "de",
            "security_tier": "shamir_threshold",
            "key_envelope": {
                "v": 1,
                "tier": "shamir_threshold",
                "threshold": 3,
                "total_shares": 5,
                "field": "gf256",
                "share_hints": ["Notary", "Sibling", "Safe", "Bank", "Cloud"]
            }
        })),
    )
    .await;
    assert_eq!(st_sh, StatusCode::OK);
    let sh_id = sh_rec["id"].as_str().unwrap().to_string();

    let (st_prev, _, prev) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/recipients/{sh_id}/preview-token"),
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st_prev, StatusCode::OK);
    let ptok = prev["token"].as_str().unwrap();
    let (_, _, portal) = send_json(
        &app,
        Method::GET,
        &format!("/api/v1/portal/{ptok}"),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(portal["client_decrypt_required"], true);
    assert_eq!(portal["security_tier"], "shamir_threshold");
    assert_eq!(portal["locale"], "de");

    // 3. Emergency Kit rejects wrong owner password
    let (st_unauth, _, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/vault/emergency-kit",
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "password": "wrong-password",
            "kit_passphrase": "offline-kit-password-123"
        })),
    )
    .await;
    assert_eq!(st_unauth, StatusCode::UNAUTHORIZED);

    // 4. Emergency Kit rejects missing kit_passphrase when Tier 1 recipients exist
    let (st_no_kp, _, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/vault/emergency-kit",
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "password": "super-secret-password" })),
    )
    .await;
    assert_eq!(st_no_kp, StatusCode::BAD_REQUEST);

    // 5. Valid Emergency Kit ZIP export
    let kit_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/vault/emergency-kit")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "password": "super-secret-password",
                        "kit_passphrase": "offline-kit-password-123"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(kit_resp.status(), StatusCode::OK);
    let zip_bytes = kit_resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();

    // Parse ZIP and verify entries
    let mut zip =
        async_zip::tokio::read::seek::ZipFileReader::with_tokio(std::io::Cursor::new(zip_bytes))
            .await
            .unwrap();
    let names: Vec<String> = zip
        .file()
        .entries()
        .iter()
        .map(|e| e.filename().as_str().unwrap().to_string())
        .collect();
    assert!(names.contains(&"README.txt".to_string()));
    assert!(names.contains(&"manifest.json".to_string()));
    assert!(names.contains(&"decrypt.html".to_string()));
    assert!(names
        .iter()
        .any(|n| n.starts_with("blobs/") && n.ends_with(".lsct")));

    // Ensure master.key NEVER appears anywhere in manifest.json
    let manifest_idx = names.iter().position(|n| n == "manifest.json").unwrap();
    let mut manifest_raw = Vec::new();
    zip.reader_with_entry(manifest_idx)
        .await
        .unwrap()
        .read_to_end_checked(&mut manifest_raw)
        .await
        .unwrap();
    let manifest_str = String::from_utf8(manifest_raw).unwrap();
    let mk_hex = hex::encode(state.master_key.as_bytes());
    let mk_b64 = b64url_encode(state.master_key.as_bytes());
    assert!(!manifest_str.contains(&mk_hex));
    assert!(!manifest_str.contains(&mk_b64));
    let manifest_json: Value = serde_json::from_str(&manifest_str).unwrap();
    assert_eq!(manifest_json["v"], 1);
    let elena = manifest_json["recipients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "Elena")
        .unwrap();
    assert_eq!(elena["original_tier"], "silent_link");
    assert_eq!(elena["security_tier"], "e2ee_passphrase");
    assert_eq!(elena["key_envelope"]["kdf"], "argon2id");

    // Verify decrypt.html is standalone (no external scripts/stylesheets)
    let html_idx = names.iter().position(|n| n == "decrypt.html").unwrap();
    let mut html_raw = Vec::new();
    zip.reader_with_entry(html_idx)
        .await
        .unwrap()
        .read_to_end_checked(&mut html_raw)
        .await
        .unwrap();
    let html_str = String::from_utf8(html_raw).unwrap();
    assert!(!html_str.contains("src=\"http"));
    assert!(!html_str.contains("href=\"http"));

    // Verify `_kit/decrypt.html` is NOT publicly served by the SPA fallback
    let (st_blocked, _, _) =
        send_json(&app, Method::GET, "/_kit/decrypt.html", None, None, None).await;
    // SPA fallback returns index.html (200) instead of decrypt.html content
    assert_eq!(st_blocked, StatusCode::OK);
}

#[tokio::test]
async fn two_step_login_challenge_single_use_and_otp_validation() {
    let (_dir, app, _state) = build_test_app().await;
    let (cookie, csrf) = setup_owner(&app).await;

    // Enroll TOTP
    let (st, _, begin) = send_json(
        &app,
        Method::POST,
        "/api/v1/auth/totp/begin",
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let secret_b32 = begin["secret_base32"].as_str().unwrap().to_string();
    let totp = lascito::auth::build_totp(&secret_b32, "nunzio").unwrap();
    let valid_code = totp.generate_current().to_string();

    let (st, _, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/auth/totp/confirm",
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "code": valid_code })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Step 1: password valid, no totp_code -> 200 with challenge token and NO Set-Cookie
    let (st, hdrs, step1) = send_json(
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
    assert_eq!(step1["totp_required"], true);
    assert_eq!(step1["code"], "totp_required");
    assert!(hdrs.get(header::SET_COOKIE).is_none());
    let challenge = step1["login_challenge_token"].as_str().unwrap().to_string();

    // Step 2 with wrong code -> 401
    let wrong_code = if valid_code == "000000" {
        "111111"
    } else {
        "000000"
    };
    let (st, _, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        None,
        Some(json!({
            "login_challenge_token": challenge,
            "totp_code": wrong_code
        })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Step 2 with valid code (no password re-sent) -> 200 + Set-Cookie
    let code2 = totp.generate_current().to_string();
    let (st, hdrs2, step2) = send_json(
        &app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        None,
        Some(json!({
            "login_challenge_token": challenge,
            "totp_code": code2
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(step2["ok"], true);
    assert!(hdrs2.get(header::SET_COOKIE).is_some());

    // Challenge token is single-use: replay must fail with 401
    let (st, _, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        None,
        Some(json!({
            "login_challenge_token": challenge,
            "totp_code": code2
        })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn telegram_long_poll_callback_answer_markup_and_commands() {
    use axum::extract::{Path as AxPath, State as AxState};
    use axum::routing::{get, post};
    use axum::Json;
    use lascito::notify::{poll_telegram_updates_once_with_base, save_telegram_config};
    use lascito::state_machine::arm_switch;
    use std::sync::Mutex;

    let (_dir, _app, state) = build_test_app().await;
    arm_switch(&state.pool, 1_700_000_000, "owner")
        .await
        .unwrap();
    save_telegram_config(
        &state.pool,
        &state.master_key,
        true,
        Some("123:TESTTOKEN"),
        "424242",
        1_700_000_000,
    )
    .await
    .unwrap();

    type CallLog = Arc<Mutex<Vec<(String, Value)>>>;
    let calls: CallLog = Arc::new(Mutex::new(Vec::new()));
    let mock = axum::Router::new()
        .route(
            "/{bot}/getUpdates",
            get(|| async {
                Json(json!({
                    "ok": true,
                    "result": [
                        {
                            "update_id": 10,
                            "callback_query": {
                                "id": "cb-999",
                                "data": "lascito:checkin",
                                "message": { "message_id": 55, "chat": { "id": 424242 } }
                            }
                        },
                        {
                            "update_id": 11,
                            "message": {
                                "chat": { "id": 999999 },
                                "text": "/checkin"
                            }
                        },
                        {
                            "update_id": 12,
                            "message": {
                                "chat": { "id": 424242 },
                                "text": "/status@lascito_bot"
                            }
                        },
                        {
                            "update_id": 13,
                            "message": {
                                "chat": { "id": 424242 },
                                "text": "/start"
                            }
                        }
                    ]
                }))
            }),
        )
        .route(
            "/{bot}/{method}",
            post(
                |AxState(c): AxState<CallLog>,
                 AxPath((_bot, method)): AxPath<(String, String)>,
                 Json(body): Json<Value>| async move {
                    c.lock().unwrap().push((method, body));
                    Json(json!({ "ok": true }))
                },
            ),
        )
        .with_state(calls.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, mock).await.unwrap();
    });

    let client = reqwest::Client::new();
    let handled = poll_telegram_updates_once_with_base(
        &client,
        &state.pool,
        &state.master_key,
        &format!("http://{addr}"),
        0,
        1_700_000_500,
    )
    .await
    .unwrap();
    assert_eq!(handled, 3); // callback + /status + /start (unauthorized 999999 ignored)

    let recorded = calls.lock().unwrap().clone();
    assert!(recorded
        .iter()
        .any(|(m, b)| m == "answerCallbackQuery" && b["callback_query_id"] == "cb-999"));
    assert!(recorded.iter().any(|(m, b)| m == "editMessageReplyMarkup"
        && b["message_id"] == 55
        && b["reply_markup"]["inline_keyboard"]
            .as_array()
            .unwrap()
            .is_empty()));
    let sent_texts: Vec<&str> = recorded
        .iter()
        .filter(|(m, _)| m == "sendMessage")
        .filter_map(|(_, b)| b["text"].as_str())
        .collect();
    assert_eq!(sent_texts.len(), 3);
    assert!(sent_texts[1].contains("ARMED"));
}

#[tokio::test]
async fn ntfy_utf8_title_and_sanitized_actions_headers() {
    use axum::extract::State as AxState;
    use axum::routing::post;
    use lascito::notify::channels::{
        send_channel_notification, ChannelKind, ChannelSecretConfig, NotificationPayload,
        NotifyEventKind,
    };
    use std::sync::Mutex;

    type HeaderLog = Arc<Mutex<Vec<(Option<String>, Option<String>)>>>;
    let seen: HeaderLog = Arc::new(Mutex::new(Vec::new()));
    let mock = axum::Router::new()
        .route(
            "/lascito-topic",
            post(
                |AxState(s): AxState<HeaderLog>, hdrs: axum::http::HeaderMap| async move {
                    let t = hdrs
                        .get("title")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    let a = hdrs
                        .get("actions")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    s.lock().unwrap().push((t, a));
                    StatusCode::OK
                },
            ),
        )
        .with_state(seen.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, mock).await.unwrap();
    });

    let cfg = ChannelSecretConfig {
        server_url: Some(format!("http://{addr}")),
        topic: Some("lascito-topic".into()),
        ..Default::default()
    };
    let payload = NotificationPayload {
        event: NotifyEventKind::CheckinReminder,
        severity: "warning",
        title: "Lascito — Promemoria 安否確認 🔐".into(),
        message: "Test UTF-8".into(),
        checkin_url: Some("https://vault.example/checkin/tok123".into()),
        checkin_label: Some("確認我很好".into()),
        timestamp: 1_700_000_000,
    };

    send_channel_notification(ChannelKind::Ntfy, &cfg, &payload)
        .await
        .unwrap();

    let captured = seen.lock().unwrap();
    assert_eq!(captured.len(), 1);
    let title = captured[0].0.as_deref().unwrap();
    let actions = captured[0].1.as_deref().unwrap();
    assert!(title.starts_with("=?UTF-8?B?") && title.ends_with("?="));
    assert_eq!(
        actions,
        "view, Check in, https://vault.example/checkin/tok123"
    );
}

#[tokio::test]
async fn migration_0001_to_0003_preserves_data_and_zero_fk_errors() {
    use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
    use std::str::FromStr;

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("vault.db");
    let url = format!("sqlite://{}", db_path.to_string_lossy());
    let opts = SqliteConnectOptions::from_str(&url)
        .unwrap()
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .foreign_keys(true);
    let legacy_pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
        .unwrap();

    let mig1 = include_str!("../migrations/0001_init.sql");
    sqlx::raw_sql(mig1).execute(&legacy_pool).await.unwrap();
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS _sqlx_migrations (
            version BIGINT PRIMARY KEY,
            description TEXT NOT NULL,
            installed_on TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            success BOOLEAN NOT NULL,
            checksum BLOB NOT NULL,
            execution_time BIGINT NOT NULL
        )",
    )
    .execute(&legacy_pool)
    .await
    .unwrap();
    let checksum = {
        use sha2::{Digest, Sha384};
        Sha384::digest(mig1.as_bytes()).to_vec()
    };
    sqlx::query(
        "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time)
         VALUES (1, 'init', 1, ?, 1)",
    )
    .bind(checksum)
    .execute(&legacy_pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO owner_account (id, username, password_hash, email, simulation_email, totp_enabled, locale, created_at, updated_at)
         VALUES (1, 'owner1', 'hash', 'owner@example.com', 'sim@example.com', 0, 'it', 100, 100)",
    )
    .execute(&legacy_pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO guardians (id, name, email, locale, enabled, created_at, updated_at)
         VALUES ('g-1', 'Guard One', 'g1@example.com', 'en', 1, 100, 100)",
    )
    .execute(&legacy_pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO recipients (id, name, email, locale, security_tier, delivery_mode, delivery_delay_days, key_envelope_json, status, created_at, updated_at)
         VALUES ('r-1', 'Rec One', 'r1@example.com', 'it', 'silent_link', 'portal', 0, '{}', 'active', 100, 100)",
    )
    .execute(&legacy_pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO blobs (id, storage_backend, storage_key, content_type, plaintext_size, encrypted_size, sha256_cipher, is_client_encrypted, created_at)
         VALUES ('b-1', 'local_fs', 'sk-1', 'text/plain', 5, 54, 'abc', 0, 100)",
    )
    .execute(&legacy_pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO envelope_items (id, recipient_id, item_type, sort_order, title_enc, payload_enc, blob_id, include_in_email, is_client_encrypted, created_at, updated_at)
         VALUES ('i-1', 'r-1', 'managed_media', 0, 't', 'p', 'b-1', 0, 0, 100, 100)",
    )
    .execute(&legacy_pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO delivery_tokens (id, token_hash, purpose, recipient_id, created_at)
         VALUES ('dt-1', 'hash-r1', 'portal_live', 'r-1', 100)",
    )
    .execute(&legacy_pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO delivery_tokens (id, token_hash, purpose, guardian_id, created_at)
         VALUES ('dt-2', 'hash-g1', 'guardian_live', 'g-1', 100)",
    )
    .execute(&legacy_pool)
    .await
    .unwrap();
    legacy_pool.close().await;

    let migrated = open_and_migrate(&db_path).await.unwrap();

    // Zero FK violations
    let fk_errors = sqlx::query("PRAGMA foreign_key_check")
        .fetch_all(&migrated)
        .await
        .unwrap();
    assert!(fk_errors.is_empty());

    // All seeded records intact
    for (sql, expected, label) in [
        ("SELECT COUNT(*) FROM owner_account", 1i64, "owner_account"),
        ("SELECT COUNT(*) FROM guardians", 1, "guardians"),
        ("SELECT COUNT(*) FROM recipients", 1, "recipients"),
        ("SELECT COUNT(*) FROM blobs", 1, "blobs"),
        ("SELECT COUNT(*) FROM envelope_items", 1, "envelope_items"),
        ("SELECT COUNT(*) FROM delivery_tokens", 2, "delivery_tokens"),
        ("SELECT COUNT(*) FROM oidc_config", 1, "oidc_config"),
    ] {
        let count: i64 = sqlx::query_scalar(sql).fetch_one(&migrated).await.unwrap();
        assert_eq!(count, expected, "row count mismatch for {label}");
    }

    // New delivery_tokens CHECK allows 'guardian_confirm'
    sqlx::query(
        "INSERT INTO delivery_tokens (id, token_hash, purpose, guardian_id, created_at)
         VALUES ('dt-3', 'hash-g1-confirm', 'guardian_confirm', 'g-1', 200)",
    )
    .execute(&migrated)
    .await
    .unwrap();

    // New columns exist on switch_state, switch_config, guardians
    let sw = sqlx::query("SELECT snoozed_until, snooze_reason FROM switch_state WHERE id = 1")
        .fetch_one(&migrated)
        .await
        .unwrap();
    assert!(sw.get::<Option<i64>, _>("snoozed_until").is_none());
    let cfg = sqlx::query(
        "SELECT guardian_ping_enabled, guardian_ping_interval_days FROM switch_config WHERE id = 1",
    )
    .fetch_one(&migrated)
    .await
    .unwrap();
    assert_eq!(cfg.get::<i64, _>("guardian_ping_enabled"), 0);
    assert_eq!(cfg.get::<i64, _>("guardian_ping_interval_days"), 180);
    let g = sqlx::query(
        "SELECT last_ping_sent_at, last_confirmed_at, unconfirmed_alerted_at FROM guardians WHERE id = 'g-1'",
    )
    .fetch_one(&migrated)
    .await
    .unwrap();
    assert!(g.get::<Option<i64>, _>("last_confirmed_at").is_none());
    let passkeys: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM owner_passkeys")
        .fetch_one(&migrated)
        .await
        .unwrap();
    assert_eq!(passkeys, 0);
}

#[tokio::test]
async fn cli_restore_from_local_snapshot_and_mock_s3() {
    use axum::extract::{Path as AxPath, Query, State as AxState};
    use axum::response::IntoResponse;
    use axum::routing::any;
    use lascito::restore::{
        parse_restore_args, restore_from_local_snapshot, restore_from_s3, LocalRestoreArgs,
        RestoreMode, S3RestoreArgs,
    };
    use lascito::storage::s3::{create_and_upload_db_snapshot, S3BlobStore, S3Settings};
    use lascito::storage::BlobStore;
    use std::collections::HashMap;
    use std::sync::Mutex;

    #[derive(Clone, Default)]
    struct MockS3 {
        objects: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    }

    let store_state = MockS3::default();
    let mock = axum::Router::new()
        .route(
            "/{bucket}",
            any(
                |AxState(st): AxState<MockS3>,
                 AxPath(_bucket): AxPath<String>,
                 Query(q): Query<HashMap<String, String>>| async move {
                    let prefix = q.get("prefix").cloned().unwrap_or_default();
                    let objs = st.objects.lock().unwrap();
                    let mut xml =
                        String::from("<ListBucketResult><IsTruncated>false</IsTruncated>");
                    for k in objs.keys() {
                        if k.starts_with(&prefix) {
                            xml.push_str(&format!("<Contents><Key>{k}</Key></Contents>"));
                        }
                    }
                    xml.push_str("</ListBucketResult>");
                    (StatusCode::OK, xml).into_response()
                },
            ),
        )
        .route(
            "/{bucket}/{*key}",
            any(
                |AxState(st): AxState<MockS3>,
                 method: Method,
                 AxPath((_bucket, key)): AxPath<(String, String)>,
                 body: axum::body::Bytes| async move {
                    match method {
                        Method::PUT => {
                            st.objects.lock().unwrap().insert(key, body.to_vec());
                            (StatusCode::OK, "").into_response()
                        }
                        Method::GET => {
                            if let Some(bytes) = st.objects.lock().unwrap().get(&key).cloned() {
                                (StatusCode::OK, bytes).into_response()
                            } else {
                                (StatusCode::NOT_FOUND, "").into_response()
                            }
                        }
                        _ => (StatusCode::METHOD_NOT_ALLOWED, "").into_response(),
                    }
                },
            ),
        )
        .with_state(store_state.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let endpoint = format!("http://{addr}");
    tokio::spawn(async move {
        axum::serve(listener, mock).await.unwrap();
    });

    // Seed live app with recipient + encrypted media blob
    let (src_dir, app, state) = build_test_app().await;
    let (cookie, csrf) = setup_owner(&app).await;
    let (_, _, rec_val) = send_json(
        &app,
        Method::POST,
        "/api/v1/recipients",
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "name": "Alice",
            "email": "alice@example.com",
            "security_tier": "silent_link"
        })),
    )
    .await;
    let rec_id = rec_val["id"].as_str().unwrap().to_string();
    let media_data: Vec<u8> = (0..80_000usize).map(|i| (i * 11) as u8).collect();
    let boundary = "RestoreBoundary";
    let mp_body = build_multipart_body(
        boundary,
        "doc.bin",
        "application/octet-stream",
        &media_data,
        "Doc",
    );
    let mp_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/recipients/{rec_id}/media"))
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .body(Body::from(mp_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mp_resp.status(), StatusCode::OK);

    let storage_key: String = sqlx::query_scalar("SELECT storage_key FROM blobs LIMIT 1")
        .fetch_one(&state.pool)
        .await
        .unwrap();
    let local_blob_path = state.config.blobs_dir.join(&storage_key);
    let orig_blob_bytes = std::fs::read(&local_blob_path).unwrap();

    let s3_cfg = S3Settings {
        enabled: true,
        endpoint: endpoint.clone(),
        region: "eu-central-1".into(),
        bucket: "restore-bucket".into(),
        prefix: "vault".into(),
        force_path_style: true,
        access_key: Some("AK".into()),
        secret_key: Some("SK".into()),
        sync_blobs: true,
        sync_db_snapshots: true,
        last_sync_at: None,
        last_error: None,
    };
    let s3 = S3BlobStore::from_settings(&s3_cfg).unwrap();
    s3.put_raw_file(&s3_cfg.blob_object_key(&storage_key), &local_blob_path)
        .await
        .unwrap();
    let snap_key = create_and_upload_db_snapshot(
        &state.pool,
        &state.master_key,
        &state.config.data_dir,
        &s3_cfg,
        &s3,
    )
    .await
    .unwrap();
    let snap_bytes = s3.get_raw_bytes(&snap_key).await.unwrap();

    // Test CLI argument parser
    let parsed = parse_restore_args(&[
        "--master-key".into(),
        "/k".into(),
        "--snapshot-file".into(),
        "/s.lsct".into(),
        "--out-db".into(),
        "/v.db".into(),
        "--force".into(),
    ])
    .unwrap();
    assert!(matches!(parsed, RestoreMode::Local(a) if a.force));

    // Local snapshot restore: refuse overwrite without --force, succeed with --force
    let local_dir = tempfile::tempdir().unwrap();
    let snap_file = local_dir.path().join("snap.lsct");
    std::fs::write(&snap_file, &snap_bytes).unwrap();
    let out_db = local_dir.path().join("vault.db");
    std::fs::write(&out_db, b"existing").unwrap();
    assert!(restore_from_local_snapshot(&LocalRestoreArgs {
        master_key: state.config.master_key_file.clone(),
        snapshot_file: snap_file.clone(),
        out_db: out_db.clone(),
        force: false,
    })
    .await
    .is_err());
    restore_from_local_snapshot(&LocalRestoreArgs {
        master_key: state.config.master_key_file.clone(),
        snapshot_file: snap_file,
        out_db: out_db.clone(),
        force: true,
    })
    .await
    .unwrap();
    let restored_pool = open_and_migrate(&out_db).await.unwrap();
    let rec_name: String = sqlx::query_scalar("SELECT name FROM recipients LIMIT 1")
        .fetch_one(&restored_pool)
        .await
        .unwrap();
    assert_eq!(rec_name, "Alice");
    restored_pool.close().await;

    // Full S3 restore into empty directory
    let restore_dir = tempfile::tempdir().unwrap();
    let count = restore_from_s3(&S3RestoreArgs {
        master_key: state.config.master_key_file.clone(),
        data_dir: restore_dir.path().to_path_buf(),
        endpoint,
        region: "eu-central-1".into(),
        bucket: "restore-bucket".into(),
        prefix: "vault".into(),
        path_style: true,
        access_key: "AK".into(),
        secret_key: "SK".into(),
        snapshot: None,
        force: false,
    })
    .await
    .unwrap();
    assert_eq!(count, 1);
    let restored_blob = std::fs::read(restore_dir.path().join("blobs").join(&storage_key)).unwrap();
    assert_eq!(restored_blob, orig_blob_bytes);
    drop(src_dir);
}

#[tokio::test]
async fn vacation_snooze_tick_hold_and_cancel() {
    use lascito::state_machine::{
        arm_switch, disarm_switch, emergency_unlock, load_state, tick, SECS_PER_DAY,
    };

    let (_dir, app, state) = build_test_app().await;
    let (cookie, csrf) = setup_owner(&app).await;

    // Configure 10-day check-in interval
    let (st, _, _) = send_json(
        &app,
        Method::PUT,
        "/api/v1/switch/config",
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "check_in_interval_days": 10,
            "reminder_count": 2,
            "reminder_interval_days": 2,
            "grace_days": 3,
            "guardian_wait_days": 4,
            "guardian_pause_days": 15,
            "guardian_max_pauses": 2,
            "max_passive_ext_days": 20
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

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

    let (st, _, snoozed) = send_json(
        &app,
        Method::POST,
        "/api/v1/switch/snooze",
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "days": 15, "reason": "Vacation in Japan" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let until = snoozed["state"]["snoozed_until"].as_i64().unwrap();
    assert_eq!(snoozed["state"]["snooze_reason"], "Vacation in Japan");

    // Tick inside snooze window -> holds ARMED with zero side effects
    let fx_during = tick(&state.pool, until - 60).await.unwrap();
    assert!(fx_during.is_empty());
    assert_eq!(
        load_state(&state.pool).await.unwrap().state.as_str(),
        "ARMED"
    );

    // Tick after snooze expires -> clears snooze and triggers Reminder 1
    let fx_after = tick(&state.pool, until + 60).await.unwrap();
    assert!(matches!(
        fx_after[0],
        SideEffect::SendReminder {
            reminder_number: 1,
            ..
        }
    ));
    assert!(load_state(&state.pool)
        .await
        .unwrap()
        .snoozed_until
        .is_none());

    // Snooze from REMINDER_N brings back to ARMED; cancel clears snooze
    let (st, _, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/switch/snooze",
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "days": 7 })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, cancelled) = send_json(
        &app,
        Method::POST,
        "/api/v1/switch/snooze/cancel",
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(cancelled["state"]["snoozed_until"].is_null());

    // arm_switch, disarm_switch, emergency_unlock clear snooze columns
    let now = 1_800_000_000i64;
    sqlx::query("UPDATE switch_state SET snoozed_until = ?, snooze_reason = 'trip' WHERE id = 1")
        .bind(now + 10 * SECS_PER_DAY)
        .execute(&state.pool)
        .await
        .unwrap();
    arm_switch(&state.pool, now, "owner").await.unwrap();
    assert!(load_state(&state.pool)
        .await
        .unwrap()
        .snoozed_until
        .is_none());

    sqlx::query("UPDATE switch_state SET snoozed_until = ?, snooze_reason = 'trip' WHERE id = 1")
        .bind(now + 10 * SECS_PER_DAY)
        .execute(&state.pool)
        .await
        .unwrap();
    disarm_switch(&state.pool, now, "owner").await.unwrap();
    assert!(load_state(&state.pool)
        .await
        .unwrap()
        .snoozed_until
        .is_none());

    sqlx::query("UPDATE switch_state SET state = 'DELIVERED_LOCKED', snoozed_until = ?, snooze_reason = 'trip' WHERE id = 1")
        .bind(now + 10 * SECS_PER_DAY)
        .execute(&state.pool)
        .await
        .unwrap();
    emergency_unlock(&state.pool, now, "owner").await.unwrap();
    let unlocked = load_state(&state.pool).await.unwrap();
    assert!(unlocked.snoozed_until.is_none());
    assert!(unlocked.snooze_reason.is_none());
}

#[tokio::test]
async fn guardian_periodic_confirm_ping_and_unconfirmed_alert() {
    use lascito::scheduler::run_guardian_periodic_pings;
    use lascito::state_machine::{arm_switch, SECS_PER_DAY};

    let (_dir, app, state) = build_test_app().await;
    let (cookie, csrf) = setup_owner(&app).await;

    let (st, _, _) = send_json(
        &app,
        Method::PUT,
        "/api/v1/switch/config",
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "check_in_interval_days": 30,
            "reminder_count": 3,
            "reminder_interval_days": 3,
            "grace_days": 7,
            "guardian_wait_days": 7,
            "guardian_pause_days": 30,
            "guardian_max_pauses": 2,
            "max_passive_ext_days": 60,
            "guardian_ping_enabled": true,
            "guardian_ping_interval_days": 90
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (_, _, g1) = send_json(
        &app,
        Method::POST,
        "/api/v1/guardians",
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "name": "Elena", "email": "elena@example.com", "locale": "en" })),
    )
    .await;
    let g1_id = g1["id"].as_str().unwrap().to_string();

    let now = chrono::Utc::now().timestamp();
    arm_switch(&state.pool, now, "owner").await.unwrap();

    // First daily run sends confirm ping to Elena
    let count = run_guardian_periodic_pings(&state.pool, &state.config, &state.master_key, now)
        .await
        .unwrap();
    assert_eq!(count, 1);

    let body_text: String =
        sqlx::query_scalar("SELECT body_text FROM email_outbox ORDER BY id DESC LIMIT 1")
            .fetch_one(&state.pool)
            .await
            .unwrap();
    let tok = body_text
        .split("/g/")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_string();

    // Inspect token -> mode: "confirm", already_confirmed: false
    let (st, _, info) = send_json(
        &app,
        Method::GET,
        &format!("/api/v1/guardian/{tok}"),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(info["mode"], "confirm");
    assert_eq!(info["already_confirmed"], false);
    assert_eq!(info["locale"], "en");

    // Confirm contact
    let (st, _, res) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/guardian/{tok}/confirm"),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(res["ok"], true);

    let (_, _, info2) = send_json(
        &app,
        Method::GET,
        &format!("/api/v1/guardian/{tok}"),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(info2["already_confirmed"], true);

    // Add second guardian g2 and ping manually
    let (_, _, g2) = send_json(
        &app,
        Method::POST,
        "/api/v1/guardians",
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "name": "Marco", "email": "marco@example.com", "locale": "it" })),
    )
    .await;
    let g2_id = g2["id"].as_str().unwrap().to_string();
    let (st, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/guardians/{g2_id}/ping"),
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let g2_sent: i64 = sqlx::query_scalar("SELECT last_ping_sent_at FROM guardians WHERE id = ?")
        .bind(&g2_id)
        .fetch_one(&state.pool)
        .await
        .unwrap();

    // After 15 days unconfirmed -> owner alert fires ONCE for g2
    let alerted = run_guardian_periodic_pings(
        &state.pool,
        &state.config,
        &state.master_key,
        g2_sent + 15 * SECS_PER_DAY,
    )
    .await
    .unwrap();
    assert_eq!(alerted, 1);
    let g2_alert_ts: Option<i64> =
        sqlx::query_scalar("SELECT unconfirmed_alerted_at FROM guardians WHERE id = ?")
            .bind(&g2_id)
            .fetch_one(&state.pool)
            .await
            .unwrap();
    assert!(g2_alert_ts.is_some());

    // Calling again next day does NOT re-alert
    let alerted_again = run_guardian_periodic_pings(
        &state.pool,
        &state.config,
        &state.master_key,
        g2_sent + 16 * SECS_PER_DAY,
    )
    .await
    .unwrap();
    assert_eq!(alerted_again, 0);

    // g1 has last_confirmed_at set
    let g1_conf: Option<i64> =
        sqlx::query_scalar("SELECT last_confirmed_at FROM guardians WHERE id = ?")
            .bind(&g1_id)
            .fetch_one(&state.pool)
            .await
            .unwrap();
    assert!(g1_conf.is_some());
}

#[tokio::test]
async fn oidc_discovery_jwt_verification_and_single_owner_pinning() {
    use axum::extract::State as AxState;
    use axum::routing::{get, post};
    use axum::Json;
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};
    use std::sync::Mutex;

    // Deterministic P-256 test keypair (fixture only — never a real secret)
    let sk = SigningKey::from_slice(&[0x42u8; 32]).unwrap();
    let vk = sk.verifying_key();
    let pt = vk.to_sec1_point(false);
    let x_b64 = b64url_encode(pt.x().unwrap());
    let y_b64 = b64url_encode(pt.y().unwrap());
    let jwks_json = json!({
        "keys": [{
            "kty": "EC",
            "crv": "P-256",
            "alg": "ES256",
            "use": "sig",
            "kid": "test-es256-1",
            "x": x_b64,
            "y": y_b64
        }]
    });

    fn sign_es256_jwt(sk: &SigningKey, claims: &Value) -> String {
        let hdr = json!({ "alg": "ES256", "typ": "JWT", "kid": "test-es256-1" });
        let h_b64 = b64url_encode(hdr.to_string().as_bytes());
        let p_b64 = b64url_encode(claims.to_string().as_bytes());
        let signing_input = format!("{h_b64}.{p_b64}");
        let sig: Signature = sk.sign(signing_input.as_bytes());
        let s_b64 = b64url_encode(&sig.to_bytes());
        format!("{signing_input}.{s_b64}")
    }

    #[derive(Clone)]
    struct MockIdp {
        issuer: String,
        next_token: Arc<Mutex<String>>,
        jwks: Value,
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let issuer = format!("http://{addr}");
    let idp_state = MockIdp {
        issuer: issuer.clone(),
        next_token: Arc::new(Mutex::new(String::new())),
        jwks: jwks_json,
    };
    let mock = axum::Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(|AxState(idp): AxState<MockIdp>| async move {
                Json(json!({
                    "issuer": idp.issuer,
                    "authorization_endpoint": format!("{}/authorize", idp.issuer),
                    "token_endpoint": format!("{}/token", idp.issuer),
                    "jwks_uri": format!("{}/jwks", idp.issuer)
                }))
            }),
        )
        .route(
            "/jwks",
            get(|AxState(idp): AxState<MockIdp>| async move { Json(idp.jwks) }),
        )
        .route(
            "/token",
            post(|AxState(idp): AxState<MockIdp>| async move {
                let tok = idp.next_token.lock().unwrap().clone();
                Json(json!({ "access_token": "at", "id_token": tok }))
            }),
        )
        .with_state(idp_state.clone());
    tokio::spawn(async move {
        axum::serve(listener, mock).await.unwrap();
    });

    let (_dir, app, _state) = build_test_app().await;
    let (cookie, csrf) = setup_owner(&app).await;

    // Pre-save discovery test works while disabled
    let (st, _, test_res) = send_json(
        &app,
        Method::POST,
        "/api/v1/auth/oidc/test",
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "issuer_url": issuer })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(test_res["keys_count"], 1);

    // Save enabled OIDC config
    let (st, _, _) = send_json(
        &app,
        Method::PUT,
        "/api/v1/auth/oidc/config",
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "enabled": true,
            "provider_name": "TestIDP",
            "issuer_url": issuer,
            "client_id": "lascito-client",
            "client_secret": "s3cr3t",
            "allow_email_match": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // /auth/status exposes provider name & enabled without leaking secret
    let (_, _, status_json) =
        send_json(&app, Method::GET, "/api/v1/auth/status", None, None, None).await;
    assert_eq!(status_json["oidc_enabled"], true);
    assert_eq!(status_json["oidc_provider_name"], "TestIDP");

    // Helper: run /start and extract (state, nonce, flow_cookie)
    let start_flow = || async {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/auth/oidc/start")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let loc = resp
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let parsed = url::Url::parse(&loc).unwrap();
        let state_val = parsed
            .query_pairs()
            .find(|(k, _)| k == "state")
            .unwrap()
            .1
            .to_string();
        let nonce_val = parsed
            .query_pairs()
            .find(|(k, _)| k == "nonce")
            .unwrap()
            .1
            .to_string();
        let flow_cookie = extract_cookie(resp.headers());
        (state_val, nonce_val, flow_cookie)
    };

    let exp = (chrono::Utc::now().timestamp() + 600) as usize;

    // 1. First login matches owner@example.com (email_verified=true) -> pins (iss, sub-owner)
    let (st1, nonce1, fc1) = start_flow().await;
    *idp_state.next_token.lock().unwrap() = sign_es256_jwt(
        &sk,
        &json!({
            "iss": issuer,
            "sub": "sub-owner",
            "aud": "lascito-client",
            "exp": exp,
            "nonce": nonce1,
            "email": "owner@example.com",
            "email_verified": true
        }),
    );
    let cb1 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/auth/oidc/callback?code=c1&state={st1}"))
                .header(header::COOKIE, &fc1)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cb1.status(), StatusCode::SEE_OTHER);
    assert_eq!(cb1.headers().get(header::LOCATION).unwrap(), "/");

    let (_, _, cfg_after) = send_json(
        &app,
        Method::GET,
        "/api/v1/auth/oidc/config",
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(cfg_after["linked_subject"], "sub-owner");
    assert_eq!(cfg_after["has_client_secret"], true);

    // 2. Different sub (even with owner email!) MUST be denied -> zero auto-registration
    let (st2, nonce2, fc2) = start_flow().await;
    *idp_state.next_token.lock().unwrap() = sign_es256_jwt(
        &sk,
        &json!({
            "iss": issuer,
            "sub": "sub-attacker",
            "aud": "lascito-client",
            "exp": exp,
            "nonce": nonce2,
            "email": "owner@example.com",
            "email_verified": true
        }),
    );
    let cb2 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/auth/oidc/callback?code=c2&state={st2}"))
                .header(header::COOKIE, &fc2)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cb2.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        cb2.headers().get(header::LOCATION).unwrap(),
        "/?oidc_error=unauthorized"
    );

    // 3. Unlink works
    let (st, _, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/auth/oidc/unlink",
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (_, _, cfg_unlinked) = send_json(
        &app,
        Method::GET,
        "/api/v1/auth/oidc/config",
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert!(cfg_unlinked["linked_subject"].is_null());
}

#[tokio::test]
async fn passkeys_webauthn_registration_auth_and_crud() {
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};
    use sha2::{Digest, Sha256};

    fn cbor_uint(major: u8, val: u64, out: &mut Vec<u8>) {
        let m = major << 5;
        if val < 24 {
            out.push(m | val as u8);
        } else if val <= 0xFF {
            out.push(m | 24);
            out.push(val as u8);
        } else if val <= 0xFFFF {
            out.push(m | 25);
            out.extend_from_slice(&(val as u16).to_be_bytes());
        } else {
            out.push(m | 26);
            out.extend_from_slice(&(val as u32).to_be_bytes());
        }
    }
    fn cbor_nint(val: i64, out: &mut Vec<u8>) {
        cbor_uint(1, (-1 - val) as u64, out);
    }
    fn cbor_bytes(b: &[u8], out: &mut Vec<u8>) {
        cbor_uint(2, b.len() as u64, out);
        out.extend_from_slice(b);
    }
    fn cbor_text(s: &str, out: &mut Vec<u8>) {
        cbor_uint(3, s.len() as u64, out);
        out.extend_from_slice(s.as_bytes());
    }

    let (_dir, app, _state) = build_test_app().await;
    let (cookie, csrf) = setup_owner(&app).await;

    // Initially no passkeys registered
    let (_, _, st0) = send_json(&app, Method::GET, "/api/v1/auth/status", None, None, None).await;
    assert_eq!(st0["passkeys_enabled"], false);

    // Begin registration
    let (st, _, reg_start) = send_json(
        &app,
        Method::POST,
        "/api/v1/auth/passkeys/register/start",
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let challenge_id = reg_start["challenge_id"].as_str().unwrap().to_string();
    let challenge_b64 = reg_start["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_string();

    // Synthesize real P-256 ES256 credential with "none" attestation
    let sk = SigningKey::from_slice(&[0x55u8; 32]).unwrap();
    let vk = sk.verifying_key();
    let pt = vk.to_sec1_point(false);
    let mut cose = Vec::new();
    cbor_uint(5, 5, &mut cose); // map(5)
    cbor_uint(0, 1, &mut cose);
    cbor_uint(0, 2, &mut cose); // kty: EC2
    cbor_uint(0, 3, &mut cose);
    cbor_nint(-7, &mut cose); // alg: ES256
    cbor_nint(-1, &mut cose);
    cbor_uint(0, 1, &mut cose); // crv: P-256
    cbor_nint(-2, &mut cose);
    cbor_bytes(pt.x().unwrap(), &mut cose);
    cbor_nint(-3, &mut cose);
    cbor_bytes(pt.y().unwrap(), &mut cose);

    let rp_hash = Sha256::digest(b"localhost");
    let cred_id = b"test-passkey-cred-01";
    let mut auth_data = Vec::new();
    auth_data.extend_from_slice(&rp_hash);
    auth_data.push(0x45); // UP | UV | AT
    auth_data.extend_from_slice(&1u32.to_be_bytes());
    auth_data.extend_from_slice(&[0u8; 16]); // AAGUID
    auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(cred_id);
    auth_data.extend_from_slice(&cose);

    let mut att_obj = Vec::new();
    cbor_uint(5, 3, &mut att_obj); // map(3)
    cbor_text("fmt", &mut att_obj);
    cbor_text("none", &mut att_obj);
    cbor_text("attStmt", &mut att_obj);
    cbor_uint(5, 0, &mut att_obj);
    cbor_text("authData", &mut att_obj);
    cbor_bytes(&auth_data, &mut att_obj);

    let reg_client_data = json!({
        "type": "webauthn.create",
        "challenge": challenge_b64,
        "origin": "http://localhost:8080"
    })
    .to_string();

    let cred_id_b64 = b64url_encode(cred_id);
    let (st, _, reg_done) = send_json(
        &app,
        Method::POST,
        "/api/v1/auth/passkeys/register/finish",
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "challenge_id": challenge_id,
            "name": "Test Key",
            "credential": {
                "id": cred_id_b64,
                "response": {
                    "attestationObject": b64url_encode(&att_obj),
                    "clientDataJSON": b64url_encode(reg_client_data.as_bytes()),
                    "transports": ["internal"]
                }
            }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let pk_id = reg_done["id"].as_str().unwrap().to_string();

    // /auth/status now reports passkeys_enabled: true
    let (_, _, st1) = send_json(&app, Method::GET, "/api/v1/auth/status", None, None, None).await;
    assert_eq!(st1["passkeys_enabled"], true);

    // Unknown credential during login finish returns 404 (for Signal API cleanup)
    let (st, _, auth_start_unknown) = send_json(
        &app,
        Method::POST,
        "/api/v1/auth/passkeys/login/start",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st_404, _, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/auth/passkeys/login/finish",
        None,
        None,
        Some(json!({
            "challenge_id": auth_start_unknown["challenge_id"],
            "credential": {
                "id": b64url_encode(b"missing-cred-id-999"),
                "response": {
                    "authenticatorData": b64url_encode(&[0u8; 37]),
                    "signature": b64url_encode(&[0u8; 64]),
                    "clientDataJSON": b64url_encode(b"{}")
                }
            }
        })),
    )
    .await;
    assert_eq!(st_404, StatusCode::NOT_FOUND);

    // Real passkey assertion login succeeds and sets session cookie
    let (st, _, auth_start) = send_json(
        &app,
        Method::POST,
        "/api/v1/auth/passkeys/login/start",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let auth_chal_id = auth_start["challenge_id"].as_str().unwrap().to_string();
    let auth_chal_b64 = auth_start["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_string();
    let auth_client_data = json!({
        "type": "webauthn.get",
        "challenge": auth_chal_b64,
        "origin": "http://localhost:8080"
    })
    .to_string();
    let mut assert_auth_data = Vec::new();
    assert_auth_data.extend_from_slice(&rp_hash);
    assert_auth_data.push(0x05); // UP | UV
    assert_auth_data.extend_from_slice(&2u32.to_be_bytes());
    let cd_hash = Sha256::digest(auth_client_data.as_bytes());
    let mut signed = Vec::new();
    signed.extend_from_slice(&assert_auth_data);
    signed.extend_from_slice(&cd_hash);
    let sig: Signature = sk.sign(&signed);

    let (st, hdrs, login_ok) = send_json(
        &app,
        Method::POST,
        "/api/v1/auth/passkeys/login/finish",
        None,
        None,
        Some(json!({
            "challenge_id": auth_chal_id,
            "credential": {
                "id": cred_id_b64,
                "response": {
                    "authenticatorData": b64url_encode(&assert_auth_data),
                    "signature": b64url_encode(sig.to_der().as_bytes()),
                    "clientDataJSON": b64url_encode(auth_client_data.as_bytes()),
                    "userHandle": reg_start["publicKey"]["user"]["id"]
                }
            }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "login_finish failed: {login_ok}");
    assert_eq!(login_ok["ok"], true);
    assert!(hdrs.get(header::SET_COOKIE).is_some());

    // Rename & Delete CRUD
    let (st, _, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/v1/auth/passkeys/{pk_id}"),
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "name": "Renamed Key" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (_, _, list_json) = send_json(
        &app,
        Method::GET,
        "/api/v1/auth/passkeys",
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(list_json["credentials"][0]["name"], "Renamed Key");

    let (st, _, _) = send_json(
        &app,
        Method::DELETE,
        &format!("/api/v1/auth/passkeys/{pk_id}"),
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (_, _, st2) = send_json(&app, Method::GET, "/api/v1/auth/status", None, None, None).await;
    assert_eq!(st2["passkeys_enabled"], false);
}

#[tokio::test]
async fn prometheus_metrics_auth_and_gauges() {
    // 1. Disabled (404) when LASCITO_METRICS_TOKEN is unset
    let (_dir, app_off, _state) = build_test_app().await;
    let resp_off = app_off
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_off.status(), StatusCode::NOT_FOUND);

    // 2. Enabled: 401 without/wrong Bearer, 200 with all 9 gauges when valid
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::for_tests(dir.path());
    cfg.metrics_token = Some("prom-secret-token".into());
    cfg.ensure_dirs().unwrap();
    let mk = Arc::new(load_or_create_master_key(&cfg.master_key_file).unwrap());
    let pool = open_and_migrate(&cfg.db_path).await.unwrap();
    let state = AppState::new(pool, cfg, mk);
    state.store.ensure_root().unwrap();
    let app = build_router(state);

    let resp_401 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .header(header::AUTHORIZATION, "Bearer wrong")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_401.status(), StatusCode::UNAUTHORIZED);

    let resp_200 = app
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .header(header::AUTHORIZATION, "Bearer prom-secret-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_200.status(), StatusCode::OK);
    let body = String::from_utf8(
        resp_200
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    for metric in [
        "lascito_switch_state{state=\"DRAFT\"} 1",
        "lascito_days_until_transition",
        "lascito_last_checkin_timestamp_seconds",
        "lascito_recipients_total",
        "lascito_guardians_total",
        "lascito_smtp_healthy",
        "lascito_s3_last_sync_timestamp_seconds",
        "lascito_outbox_pending_total",
        "lascito_snoozed 0",
    ] {
        assert!(
            body.contains(metric),
            "missing metric '{metric}' in:\n{body}"
        );
    }
}

#[tokio::test]
async fn login_accepts_username_or_case_insensitive_email_with_2step_otp() {
    let (_dir, app, _state) = build_test_app().await;

    // 1. Setup owner account
    let (st, headers, setup_body) = send_json(
        &app,
        Method::POST,
        "/api/v1/auth/setup",
        None,
        None,
        Some(json!({
            "username": "alice",
            "password": "CorrectHorseBatteryStaple1!",
            "email": "Alice.Vault@Example.com",
            "simulation_email": "sim@example.com",
            "locale": "en"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "setup failed: {setup_body}");
    let cookie = extract_cookie(&headers);
    let csrf = setup_body["csrf_token"].as_str().unwrap().to_string();

    // 2. Login with canonical username succeeds
    let (st_u, _, body_u) = send_json(
        &app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        None,
        Some(json!({
            "username": "alice",
            "password": "CorrectHorseBatteryStaple1!"
        })),
    )
    .await;
    assert_eq!(st_u, StatusCode::OK, "username login failed: {body_u}");
    assert_eq!(body_u["ok"], true);

    // 3. Login with mixed-case email (with surrounding whitespace) succeeds
    let (st_e, _, body_e) = send_json(
        &app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        None,
        Some(json!({
            "username": "  ALICE.VAULT@example.COM  ",
            "password": "CorrectHorseBatteryStaple1!"
        })),
    )
    .await;
    assert_eq!(st_e, StatusCode::OK, "email login failed: {body_e}");
    assert_eq!(body_e["ok"], true);

    // 4. Invalid identifier returns 401
    let (st_bad, _, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        None,
        Some(json!({
            "username": "wrong@example.com",
            "password": "CorrectHorseBatteryStaple1!"
        })),
    )
    .await;
    assert_eq!(st_bad, StatusCode::UNAUTHORIZED);

    // 5. Enable TOTP and verify 2-step login via mixed-case email
    let (st_tb, _, tb) = send_json(
        &app,
        Method::POST,
        "/api/v1/auth/totp/begin",
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st_tb, StatusCode::OK, "totp begin failed: {tb}");
    let secret = tb["secret_base32"].as_str().unwrap();
    let totp = build_totp(secret, "alice").unwrap();
    let code = totp.generate_current().to_string();

    let (st_tc, _, tc) = send_json(
        &app,
        Method::POST,
        "/api/v1/auth/totp/confirm",
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "code": code })),
    )
    .await;
    assert_eq!(st_tc, StatusCode::OK, "totp confirm failed: {tc}");

    // Step 1 with email -> totp_required + challenge token
    let (st_s1, _, s1) = send_json(
        &app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        None,
        Some(json!({
            "username": "alice.vault@EXAMPLE.com",
            "password": "CorrectHorseBatteryStaple1!"
        })),
    )
    .await;
    assert_eq!(st_s1, StatusCode::OK, "step 1 email login failed: {s1}");
    assert_eq!(s1["totp_required"], true);
    let chal = s1["login_challenge_token"].as_str().unwrap();

    // Step 2 with challenge token + valid TOTP code -> authenticated
    let code2 = totp.generate_current().to_string();
    let (st_s2, _, s2) = send_json(
        &app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        None,
        Some(json!({
            "login_challenge_token": chal,
            "totp_code": code2
        })),
    )
    .await;
    assert_eq!(st_s2, StatusCode::OK, "step 2 otp login failed: {s2}");
    assert_eq!(s2["ok"], true);
    assert!(s2["csrf_token"].as_str().is_some());
}

#[tokio::test]
async fn system_info_and_update_check_roundtrip() {
    use axum::routing::get;
    use axum::{Json as AxJson, Router};
    use std::sync::atomic::{AtomicBool, Ordering};

    let return_newer = Arc::new(AtomicBool::new(true));
    let flag = return_newer.clone();
    let mock = Router::new().route(
        "/releases/latest",
        get(move || {
            let is_newer = flag.load(Ordering::SeqCst);
            async move {
                if is_newer {
                    AxJson(json!({
                        "tag_name": "v99.0.0",
                        "html_url": "https://github.com/Taoshan98/lascito/releases/tag/v99.0.0",
                        "name": "Lascito v99.0.0",
                        "published_at": "2026-12-29T12:00:00Z"
                    }))
                } else {
                    AxJson(json!({
                        "tag_name": "v1.0.0",
                        "html_url": "https://github.com/Taoshan98/lascito/releases/tag/v1.0.0",
                        "name": "Lascito v1.0.0",
                        "published_at": "2026-01-01T12:00:00Z"
                    }))
                }
            }
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, mock).await;
    });

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::for_tests(dir.path());
    cfg.github_releases_api_url = format!("http://{mock_addr}/releases/latest");
    cfg.ensure_dirs().unwrap();
    let mk = Arc::new(load_or_create_master_key(&cfg.master_key_file).unwrap());
    let pool = open_and_migrate(&cfg.db_path).await.unwrap();
    let state = AppState::new(pool, cfg, mk);
    state.store.ensure_root().unwrap();
    let app = build_router(state);

    // Unauthenticated requests are rejected and auth/status does not leak version
    let (st_unauth, _, _) =
        send_json(&app, Method::GET, "/api/v1/system/info", None, None, None).await;
    assert_eq!(st_unauth, StatusCode::UNAUTHORIZED);

    let (st_setup, h_setup, setup_body) = send_json(
        &app,
        Method::POST,
        "/api/v1/auth/setup",
        None,
        None,
        Some(json!({
            "username": "alice",
            "email": "alice@example.com",
            "password": "CorrectHorseBatteryStaple1!",
            "locale": "it"
        })),
    )
    .await;
    assert_eq!(st_setup, StatusCode::OK, "setup failed: {setup_body}");
    let cookie = extract_cookie(&h_setup);
    let csrf = setup_body["csrf_token"].as_str().unwrap().to_string();

    let (st_info0, _, info0) = send_json(
        &app,
        Method::GET,
        "/api/v1/system/info",
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st_info0, StatusCode::OK);
    assert_eq!(info0["version"], env!("CARGO_PKG_VERSION"));
    assert!(info0["cached_update"].is_null());

    // Authenticated status includes version, update_available = false initially
    let (st_auth0, _, auth0) = send_json(
        &app,
        Method::GET,
        "/api/v1/auth/status",
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st_auth0, StatusCode::OK);
    assert_eq!(auth0["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(auth0["update_available"], false);

    // Check update when newer release exists (CSRF required)
    let (st_no_csrf, _, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/system/check-update",
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st_no_csrf, StatusCode::FORBIDDEN);

    let (st_chk1, _, chk1) = send_json(
        &app,
        Method::POST,
        "/api/v1/system/check-update",
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st_chk1, StatusCode::OK, "check-update failed: {chk1}");
    assert_eq!(chk1["update_available"], true);
    assert_eq!(chk1["latest_version"], "99.0.0");

    // Propagated to /auth/status and /system/info
    let (_, _, auth1) = send_json(
        &app,
        Method::GET,
        "/api/v1/auth/status",
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(auth1["update_available"], true);
    assert_eq!(auth1["latest_version"], "99.0.0");

    let (_, _, info1) = send_json(
        &app,
        Method::GET,
        "/api/v1/system/info",
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(info1["cached_update"]["latest_version"], "99.0.0");

    // Check update when older release returned
    return_newer.store(false, Ordering::SeqCst);
    let (st_chk2, _, chk2) = send_json(
        &app,
        Method::POST,
        "/api/v1/system/check-update",
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st_chk2, StatusCode::OK);
    assert_eq!(chk2["update_available"], false);
    assert_eq!(chk2["latest_version"], "1.0.0");

    // Unauthenticated status must NOT expose version
    let (_, _, unauth_status) =
        send_json(&app, Method::GET, "/api/v1/auth/status", None, None, None).await;
    assert!(unauth_status.get("version").is_none());

    server_task.abort();
}

#[tokio::test]
async fn plan05_shared_groups_copy_sync_unlink_remove_and_privacy() {
    use lascito::crypto::envelope::{unwrap_dek_tier1, KeyEnvelope};
    use lascito::crypto::sha256_hex;

    let (dir, app, state) = build_test_app().await;

    // 0. Verify PRAGMA foreign_key_check is completely clean after migration 0004
    let fk_errors: Vec<sqlx::sqlite::SqliteRow> = sqlx::query("PRAGMA foreign_key_check")
        .fetch_all(&state.pool)
        .await
        .unwrap();
    assert!(fk_errors.is_empty(), "expected zero FK errors after 0004");

    // 1. Setup owner
    let (st_setup, h_setup, setup_body) = send_json(
        &app,
        Method::POST,
        "/api/v1/auth/setup",
        None,
        None,
        Some(json!({
            "username": "owner",
            "email": "owner@example.com",
            "password": "CorrectHorseBatteryStaple1!",
            "locale": "it"
        })),
    )
    .await;
    assert_eq!(st_setup, StatusCode::OK, "setup failed: {setup_body}");
    let cookie = extract_cookie(&h_setup);
    let csrf = setup_body["csrf_token"].as_str().unwrap().to_string();

    // 2. Create 3 Tier 1 recipients (Ana, Bob, Clara)
    let mut rec_ids = Vec::new();
    for (name, email) in [
        ("Ana", "ana@example.com"),
        ("Bob", "bob@example.com"),
        ("Clara", "clara@example.com"),
    ] {
        let (st, _, body) = send_json(
            &app,
            Method::POST,
            "/api/v1/recipients",
            Some(&cookie),
            Some(&csrf),
            Some(json!({
                "name": name,
                "email": email,
                "locale": "it",
                "security_tier": "silent_link"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "create recipient {name}: {body}");
        rec_ids.push(body["id"].as_str().unwrap().to_string());
    }
    let (ana, bob, clara) = (&rec_ids[0], &rec_ids[1], &rec_ids[2]);

    // 3. Create letter, external_ref, and streaming managed_media (150 KiB) in Ana's envelope
    let (_, _, letter_res) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/recipients/{ana}/items"),
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "item_type": "letter",
            "title": "Conti condivisi",
            "payload": { "markdown": "Dettagli **importanti**" }
        })),
    )
    .await;
    let letter_id = letter_res["id"].as_str().unwrap().to_string();

    let (_, _, ref_res) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/recipients/{ana}/items"),
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "item_type": "external_ref",
            "title": "Portale banca",
            "payload": { "url": "https://bank.example", "notes": "Note", "secret": "ABC-123" }
        })),
    )
    .await;
    let ref_id = ref_res["id"].as_str().unwrap().to_string();

    let media_pt: Vec<u8> = (0usize..150_000)
        .map(|i| (i.wrapping_mul(37) & 0xFF) as u8)
        .collect();
    let boundary = "----LascitoCopyTest";
    let mp = build_multipart_body(
        boundary,
        "atto.bin",
        "application/octet-stream",
        &media_pt,
        "Atto casa",
    );
    let req_up = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/v1/recipients/{ana}/media"))
        .header(header::COOKIE, &cookie)
        .header("x-csrf-token", &csrf)
        .header(
            header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(Body::from(mp))
        .unwrap();
    let resp_up = app.clone().oneshot(req_up).await.unwrap();
    assert_eq!(resp_up.status(), StatusCode::OK);
    let up_json: Value =
        serde_json::from_slice(&resp_up.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let media_id = up_json["item_id"].as_str().unwrap().to_string();

    // 4. Phase A: Tier 1 -> Tier 1 streaming copy of letter, external_ref, and managed_media to Bob
    let (st_cl, _, cl_res) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/recipients/{ana}/items/{letter_id}/copy"),
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "target_recipient_ids": [bob] })),
    )
    .await;
    assert_eq!(st_cl, StatusCode::OK, "copy letter failed: {cl_res}");

    let (st_cr, _, cr_res) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/recipients/{ana}/items/{ref_id}/copy"),
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "target_recipient_ids": [bob] })),
    )
    .await;
    assert_eq!(st_cr, StatusCode::OK, "copy ref failed: {cr_res}");

    let (st_cm, _, cm_res) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/recipients/{ana}/items/{media_id}/copy"),
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "target_recipient_ids": [bob] })),
    )
    .await;
    assert_eq!(st_cm, StatusCode::OK, "copy media failed: {cm_res}");
    let bob_media_id = cm_res["copied"][0]["item_id"].as_str().unwrap().to_string();
    let bob_media_sk = cm_res["copied"][0]["storage_key"]
        .as_str()
        .unwrap()
        .to_string();

    // Verify independent storage_keys, distinct ciphertext bytes, and AAD isolation
    let ana_blob_row = sqlx::query(
        "SELECT b.storage_key FROM blobs b JOIN envelope_items e ON e.blob_id = b.id WHERE e.id = ?",
    )
    .bind(&media_id)
    .fetch_one(&state.pool)
    .await
    .unwrap();
    let ana_sk: String = ana_blob_row.get("storage_key");
    assert_ne!(ana_sk, bob_media_sk);
    let ana_cipher = std::fs::read(dir.path().join("blobs").join(&ana_sk)).unwrap();
    let bob_cipher = std::fs::read(dir.path().join("blobs").join(&bob_media_sk)).unwrap();
    assert_ne!(ana_cipher, bob_cipher);

    let ana_env: KeyEnvelope = serde_json::from_str(
        &sqlx::query_scalar::<_, String>("SELECT key_envelope_json FROM recipients WHERE id = ?")
            .bind(ana)
            .fetch_one(&state.pool)
            .await
            .unwrap(),
    )
    .unwrap();
    let bob_env: KeyEnvelope = serde_json::from_str(
        &sqlx::query_scalar::<_, String>("SELECT key_envelope_json FROM recipients WHERE id = ?")
            .bind(bob)
            .fetch_one(&state.pool)
            .await
            .unwrap(),
    )
    .unwrap();
    let ana_dek = unwrap_dek_tier1(&state.master_key, ana, &ana_env).unwrap();
    let bob_dek = unwrap_dek_tier1(&state.master_key, bob, &bob_env).unwrap();
    let bob_dec = state
        .store
        .read_decrypted_all(&bob_media_sk, &bob_dek, bob, &bob_media_id)
        .await
        .unwrap();
    assert_eq!(bob_dec, media_pt);
    assert!(state
        .store
        .read_decrypted_all(&bob_media_sk, &ana_dek, ana, &media_id)
        .await
        .is_err());

    // 5. Phase B: Shared group with show_co_recipients = false (ZERO portal metadata leak)
    let bob_letter_id = cl_res["copied"][0]["item_id"].as_str().unwrap().to_string();
    let (st_grp, _, grp_res) = send_json(
        &app,
        Method::POST,
        "/api/v1/shared-groups",
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "source_recipient_id": ana,
            "source_item_id": letter_id,
            "show_co_recipients": false,
            "assignments": [
                { "recipient_id": bob, "item_id": bob_letter_id, "synced_revision": 1 },
                { "recipient_id": clara, "item_id": null, "synced_revision": 0 }
            ]
        })),
    )
    .await;
    assert_eq!(st_grp, StatusCode::OK, "create group failed: {grp_res}");
    let group_id = grp_res["id"].as_str().unwrap().to_string();

    // Pending count surfaces in /switch and /recipients
    let (_, _, sw_res) = send_json(
        &app,
        Method::GET,
        "/api/v1/switch",
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(sw_res["summary"]["pending_shared_updates"], 1);
    let (_, _, recs_res) = send_json(
        &app,
        Method::GET,
        "/api/v1/recipients",
        Some(&cookie),
        None,
        None,
    )
    .await;
    let clara_row = recs_res["recipients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == *clara)
        .unwrap();
    assert_eq!(clara_row["pending_shared_count"], 1);

    // Check zero leak on Bob's portal when show_co_recipients = 0
    let bob_tok = "bob-portal-tok-001";
    sqlx::query(
        "INSERT INTO delivery_tokens (id, token_hash, purpose, recipient_id, created_at)
         VALUES ('ptok-bob', ?, 'portal_live', ?, 100)",
    )
    .bind(sha256_hex(bob_tok.as_bytes()))
    .bind(bob)
    .execute(&state.pool)
    .await
    .unwrap();
    let (st_p0, _, p0) = send_json(
        &app,
        Method::GET,
        &format!("/api/v1/portal/{bob_tok}"),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st_p0, StatusCode::OK);
    let p0_str = p0.to_string();
    assert!(!p0_str.contains("shared_group"));
    assert!(!p0_str.contains("synced_revision"));
    assert!(!p0_str.contains("co_recipients"));
    assert!(!p0_str.contains("Ana"));
    assert!(!p0_str.contains("Clara"));

    // 6. Toggle show_co_recipients = true (bumps revision) and sync Clara & Bob server-side
    let (st_patch, _, patch_res) = send_json(
        &app,
        Method::PATCH,
        &format!("/api/v1/shared-groups/{group_id}"),
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "show_co_recipients": true,
            "upsert_assignments": [
                { "recipient_id": ana, "item_id": letter_id, "synced_revision": 2 }
            ]
        })),
    )
    .await;
    assert_eq!(st_patch, StatusCode::OK);
    assert_eq!(patch_res["current_revision"], 2);

    let (st_sb, _, sb_res) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/shared-groups/{group_id}/assignments/{bob}/sync"),
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st_sb, StatusCode::OK, "sync bob failed: {sb_res}");

    let (st_sc, _, sc_res) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/shared-groups/{group_id}/assignments/{clara}/sync"),
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st_sc, StatusCode::OK, "sync clara failed: {sc_res}");
    let clara_letter_id = sc_res["item_id"].as_str().unwrap().to_string();

    // Portal for Bob now shows ONLY names (no emails or IDs)
    let (_, _, p1) = send_json(
        &app,
        Method::GET,
        &format!("/api/v1/portal/{bob_tok}"),
        None,
        None,
        None,
    )
    .await;
    let bob_letter_entry = p1["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["id"] == bob_letter_id)
        .unwrap();
    let co_arr = bob_letter_entry["payload"]["co_recipients"]
        .as_array()
        .unwrap();
    assert_eq!(co_arr.len(), 2);
    let co_json = json!(co_arr).to_string();
    assert!(co_json.contains("Ana") && co_json.contains("Clara"));
    assert!(!co_json.contains("example.com"));
    assert!(!co_json.contains(ana) && !co_json.contains(clara));

    // 7. mode=unlink preserves Bob's envelope_item; mode=remove deletes Clara's item
    let (st_ul, _, ul_res) = send_json(
        &app,
        Method::DELETE,
        &format!("/api/v1/shared-groups/{group_id}/assignments/{bob}?mode=unlink"),
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st_ul, StatusCode::OK);
    assert_eq!(ul_res["group_deleted"], false);
    let bob_still_there: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM envelope_items WHERE id = ?")
            .bind(&bob_letter_id)
            .fetch_one(&state.pool)
            .await
            .unwrap();
    assert_eq!(bob_still_there, 1);

    let (st_rm, _, rm_res) = send_json(
        &app,
        Method::DELETE,
        &format!("/api/v1/shared-groups/{group_id}/assignments/{clara}?mode=remove"),
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st_rm, StatusCode::OK);
    assert_eq!(rm_res["group_deleted"], false);
    let clara_gone: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM envelope_items WHERE id = ?")
        .bind(&clara_letter_id)
        .fetch_one(&state.pool)
        .await
        .unwrap();
    assert_eq!(clara_gone, 0);

    // Removing the last assignment (Ana) cleans up the orphaned shared_groups row
    let (st_last, _, last_res) = send_json(
        &app,
        Method::DELETE,
        &format!("/api/v1/shared-groups/{group_id}/assignments/{ana}?mode=unlink"),
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st_last, StatusCode::OK);
    assert_eq!(last_res["group_deleted"], true);
    let orphan_groups: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM shared_groups WHERE id = ?")
        .bind(&group_id)
        .fetch_one(&state.pool)
        .await
        .unwrap();
    assert_eq!(orphan_groups, 0);

    // 8. Recipient cascade delete cleans up orphaned shared_groups & ON DELETE SET NULL on item delete
    let (st_g2, _, g2_res) = send_json(
        &app,
        Method::POST,
        "/api/v1/shared-groups",
        Some(&cookie),
        Some(&csrf),
        Some(json!({
            "source_recipient_id": ana,
            "source_item_id": media_id,
            "assignments": [
                { "recipient_id": bob, "item_id": bob_media_id, "synced_revision": 1 }
            ]
        })),
    )
    .await;
    assert_eq!(st_g2, StatusCode::OK);
    let g2_id = g2_res["id"].as_str().unwrap().to_string();

    // Direct delete of Bob's media item -> assignment.item_id becomes NULL (not deleted)
    let (st_di, _, _) = send_json(
        &app,
        Method::DELETE,
        &format!("/api/v1/recipients/{bob}/items/{bob_media_id}"),
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st_di, StatusCode::OK);
    let bob_item_after: Option<String> = sqlx::query_scalar(
        "SELECT item_id FROM shared_group_assignments WHERE shared_group_id = ? AND recipient_id = ?",
    )
    .bind(&g2_id)
    .bind(bob)
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert!(bob_item_after.is_none());

    // Mark Bob delivered -> copy/sync/remove rejected with 409 Conflict
    sqlx::query(
        "UPDATE recipients SET status = 'delivered', delivered_at = 1700000000 WHERE id = ?",
    )
    .bind(bob)
    .execute(&state.pool)
    .await
    .unwrap();
    let (st_c409, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/recipients/{ana}/items/{letter_id}/copy"),
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "target_recipient_ids": [bob] })),
    )
    .await;
    assert_eq!(st_c409, StatusCode::CONFLICT);
    let (st_s409, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/shared-groups/{g2_id}/assignments/{bob}/sync"),
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st_s409, StatusCode::CONFLICT);
    let (st_d409, _, _) = send_json(
        &app,
        Method::DELETE,
        &format!("/api/v1/shared-groups/{g2_id}/assignments/{bob}?mode=remove"),
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st_d409, StatusCode::CONFLICT);

    // DELIVERED_LOCKED guard blocks mutations (423 Locked)
    sqlx::query(
        "UPDATE switch_state SET state = 'DELIVERED_LOCKED', locked_at = 1700000000 WHERE id = 1",
    )
    .execute(&state.pool)
    .await
    .unwrap();
    let (st_locked, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/recipients/{ana}/items/{letter_id}/copy"),
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "target_recipient_ids": [clara] })),
    )
    .await;
    assert_eq!(st_locked, StatusCode::LOCKED);

    // Unlock switch, delete both recipients -> orphaned group cleaned up
    sqlx::query("UPDATE switch_state SET state = 'DRAFT', locked_at = NULL WHERE id = 1")
        .execute(&state.pool)
        .await
        .unwrap();
    let _ = send_json(
        &app,
        Method::DELETE,
        &format!("/api/v1/recipients/{ana}"),
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    let _ = send_json(
        &app,
        Method::DELETE,
        &format!("/api/v1/recipients/{bob}"),
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    let g2_left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM shared_groups WHERE id = ?")
        .bind(&g2_id)
        .fetch_one(&state.pool)
        .await
        .unwrap();
    assert_eq!(g2_left, 0);

    // Final FK check
    let fk_final: Vec<sqlx::sqlite::SqliteRow> = sqlx::query("PRAGMA foreign_key_check")
        .fetch_all(&state.pool)
        .await
        .unwrap();
    assert!(fk_final.is_empty());
}
