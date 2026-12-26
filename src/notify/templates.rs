//! Bilingual (IT / EN) email templates (`text/plain` + escaped `text/html`)
//! and strict Tier-1-only direct email content loader.

use anyhow::Result;
use serde_json::Value;
use sqlx::{Row, SqlitePool};

use crate::crypto::envelope::{unwrap_dek_tier1, KeyEnvelope, SecurityTier};
use crate::crypto::{decrypt_item_field, SecretKey};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedEmail {
    pub subject: String,
    pub text: String,
    pub html: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectEmailBlock {
    Letter {
        title: String,
        markdown: String,
    },
    ExternalRef {
        title: String,
        url: String,
        notes: String,
        secret: String,
    },
}

#[derive(Debug, Clone, Default)]
pub struct Tier1EmailContent {
    pub intro_message: Option<String>,
    pub blocks: Vec<DirectEmailBlock>,
    pub include_portal_link: bool,
    pub is_email_direct_mode: bool,
}

pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn safe_http_url(url: &str) -> Option<&str> {
    let t = url.trim();
    if t.starts_with("https://") || t.starts_with("http://") {
        Some(t)
    } else {
        None
    }
}

fn wrap_html_shell(lang: &str, heading: &str, body_html: &str, footer: &str) -> String {
    format!(
        r#"<!doctype html>
<html lang="{lang}">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:24px;background:#f7f5f0;color:#1b222c;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;line-height:1.6;">
  <div style="max-width:600px;margin:0 auto;background:#ffffff;border:1px solid #e5dfd5;border-radius:18px;padding:28px 30px;">
    <p style="margin:0 0 18px;font-size:13px;font-weight:700;letter-spacing:0.04em;color:#265367;text-transform:uppercase;">Lascito</p>
    <h1 style="margin:0 0 14px;font-size:22px;line-height:1.3;color:#1b222c;">{heading}</h1>
    {body_html}
    <hr style="border:0;border-top:1px solid #e5dfd5;margin:26px 0 14px;">
    <p style="margin:0;font-size:12px;color:#525d6c;">{footer}</p>
  </div>
</body>
</html>"#,
        lang = escape_html(lang),
        heading = escape_html(heading),
        body_html = body_html,
        footer = escape_html(footer),
    )
}

fn render_button(href: &str, label: &str, bg: &str) -> String {
    format!(
        r#"<p style="margin:22px 0;"><a href="{href}" style="display:inline-block;padding:12px 22px;border-radius:12px;background:{bg};color:#ffffff;text-decoration:none;font-weight:600;font-size:15px;">{label}</a></p>"#,
        href = escape_html(href),
        label = escape_html(label),
        bg = bg,
    )
}

/// Loads `email_direct` / `include_in_email` content **exclusively** for Tier 1 (`silent_link`).
/// Hard guarantee: for Tier 2 and Tier 3 recipients this ALWAYS returns an empty struct
/// and never decrypts or exposes any item content.
pub async fn load_tier1_direct_email_content(
    pool: &SqlitePool,
    master_key: &SecretKey,
    recipient_id: &str,
    security_tier: &str,
    delivery_mode: &str,
) -> Result<Tier1EmailContent> {
    if security_tier != SecurityTier::SilentLink.as_str() {
        return Ok(Tier1EmailContent {
            intro_message: None,
            blocks: Vec::new(),
            include_portal_link: true,
            is_email_direct_mode: false,
        });
    }

    let r_row =
        sqlx::query("SELECT key_envelope_json, intro_message_enc FROM recipients WHERE id = ?")
            .bind(recipient_id)
            .fetch_optional(pool)
            .await?;
    let Some(row) = r_row else {
        return Ok(Tier1EmailContent {
            include_portal_link: true,
            ..Default::default()
        });
    };

    let env: KeyEnvelope = serde_json::from_str(&row.get::<String, _>("key_envelope_json"))?;
    let dek = unwrap_dek_tier1(master_key, recipient_id, &env)?;

    let intro_message = row
        .get::<Option<String>, _>("intro_message_enc")
        .and_then(|enc| decrypt_item_field(&dek, recipient_id, "intro", &enc).ok())
        .and_then(|b| String::from_utf8(b).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let is_email_direct = delivery_mode == "email_direct";
    let item_rows = sqlx::query(
        "SELECT id, item_type, title_enc, payload_enc, include_in_email, is_client_encrypted
         FROM envelope_items
         WHERE recipient_id = ?
         ORDER BY sort_order ASC, created_at ASC",
    )
    .bind(recipient_id)
    .fetch_all(pool)
    .await?;

    let mut blocks = Vec::new();
    let mut has_portal_only_items = false;

    for ir in item_rows {
        let iid: String = ir.get("id");
        let itype: String = ir.get("item_type");
        let inc: i64 = ir.get("include_in_email");
        let is_cli: i64 = ir.get("is_client_encrypted");

        if is_cli != 0 || itype == "managed_media" {
            has_portal_only_items = true;
            continue;
        }

        let should_inline = is_email_direct || inc != 0;
        if !should_inline {
            has_portal_only_items = true;
            continue;
        }

        let title = decrypt_item_field(
            &dek,
            recipient_id,
            &format!("{}:title", iid),
            &ir.get::<String, _>("title_enc"),
        )
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_default();

        let payload_s = decrypt_item_field(
            &dek,
            recipient_id,
            &iid,
            &ir.get::<String, _>("payload_enc"),
        )
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_else(|| "{}".to_string());
        let payload: Value = serde_json::from_str(&payload_s).unwrap_or_default();

        match itype.as_str() {
            "letter" => {
                let markdown = payload
                    .get("markdown")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                blocks.push(DirectEmailBlock::Letter { title, markdown });
            }
            "external_ref" => {
                let url = payload
                    .get("url")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let notes = payload
                    .get("notes")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let secret = payload
                    .get("secret")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                blocks.push(DirectEmailBlock::ExternalRef {
                    title,
                    url,
                    notes,
                    secret,
                });
            }
            _ => {
                has_portal_only_items = true;
            }
        }
    }

    let include_portal_link = !is_email_direct || has_portal_only_items || blocks.is_empty();
    Ok(Tier1EmailContent {
        intro_message,
        blocks,
        include_portal_link,
        is_email_direct_mode: is_email_direct,
    })
}

pub fn render_reminder_email(
    locale: &str,
    owner_name: &str,
    reminder_number: i64,
    total_reminders: i64,
    checkin_link: &str,
) -> RenderedEmail {
    let en = locale == "en";
    let (subject, heading, intro, btn, fallback, footer) = if en {
        (
            format!(
                "Lascito — Check-in reminder ({}/{})",
                reminder_number, total_reminders
            ),
            format!("Hi {}, please confirm you are okay", owner_name),
            format!(
                "This is reminder {} of {}. We have not received a recent confirmation from you.",
                reminder_number, total_reminders
            ),
            "Confirm I am okay",
            "Or open this link in your browser:",
            "You received this automated reminder from your Lascito instance.",
        )
    } else {
        (
            format!(
                "Lascito — Promemoria di conferma ({}/{})",
                reminder_number, total_reminders
            ),
            format!("Ciao {}, confermaci che stai bene", owner_name),
            format!(
                "Questo è il promemoria {} di {}. Non abbiamo ricevuto una conferma recente da te.",
                reminder_number, total_reminders
            ),
            "Confermo che sto bene",
            "Oppure apri questo link nel browser:",
            "Hai ricevuto questo promemoria automatico dalla tua istanza Lascito.",
        )
    };

    let text = format!("{intro}\n\n{btn}:\n{checkin_link}\n");
    let body_html = format!(
        r#"<p style="margin:0 0 12px;">{intro}</p>{btn_html}<p style="margin:12px 0 0;font-size:13px;color:#525d6c;">{fallback}<br><a href="{url}" style="color:#265367;word-break:break-all;">{url}</a></p>"#,
        intro = escape_html(&intro),
        btn_html = render_button(checkin_link, btn, "#1b6546"),
        fallback = escape_html(fallback),
        url = escape_html(checkin_link),
    );
    let html = wrap_html_shell(if en { "en" } else { "it" }, &heading, &body_html, footer);
    RenderedEmail {
        subject,
        text,
        html,
    }
}

pub fn render_grace_email(locale: &str, owner_name: &str, checkin_link: &str) -> RenderedEmail {
    let en = locale == "en";
    let (subject, heading, intro, btn, fallback, footer) = if en {
        (
            "URGENT: Lascito — Final waiting window",
            format!("Urgent check-in for {}", owner_name),
            "Lascito has entered the final waiting period before contacting your trusted contacts or delivering your envelopes. If you are okay, confirm now.",
            "Confirm I am okay now",
            "Direct link:",
            "Final automated alert from your Lascito instance.",
        )
    } else {
        (
            "URGENTE: Lascito — Ultima finestra di attesa",
            format!("Conferma urgente per {}", owner_name),
            "Lascito è entrato nel periodo di attesa finale prima di avvisare i tuoi contatti fidati o consegnare le buste. Se stai bene, conferma subito.",
            "Confermo subito che sto bene",
            "Link diretto:",
            "Ultimo avviso automatico dalla tua istanza Lascito.",
        )
    };

    let text = format!("{intro}\n\n{btn}:\n{checkin_link}\n");
    let body_html = format!(
        r#"<div style="margin:0 0 16px;padding:14px 16px;border-radius:12px;background:#fdf2e1;border:1px solid #f0d7a8;color:#8c520d;">{intro}</div>{btn_html}<p style="margin:12px 0 0;font-size:13px;color:#525d6c;">{fallback}<br><a href="{url}" style="color:#265367;word-break:break-all;">{url}</a></p>"#,
        intro = escape_html(intro),
        btn_html = render_button(checkin_link, btn, "#9c2b2c"),
        fallback = escape_html(fallback),
        url = escape_html(checkin_link),
    );
    let html = wrap_html_shell(if en { "en" } else { "it" }, &heading, &body_html, footer);
    RenderedEmail {
        subject: subject.to_string(),
        text,
        html,
    }
}

pub fn render_guardian_email(
    locale: &str,
    guardian_name: &str,
    owner_name: &str,
    guardian_link: &str,
) -> RenderedEmail {
    let en = locale == "en";
    let (subject, heading, intro, btn, fallback, footer) = if en {
        (
            format!("Lascito — Please check on {}", owner_name),
            format!("Hello {}", guardian_name),
            format!(
                "{} listed you as a trusted contact and has not confirmed recently. If you know they are safe (traveling, busy, or recovering), you can pause delivery with one click.",
                owner_name
            ),
            "Pause delivery",
            "Or open this link:",
            "You are receiving this because you were designated as a trusted contact.",
        )
    } else {
        (
            format!("Lascito — Verifica per {}", owner_name),
            format!("Ciao {}", guardian_name),
            format!(
                "{} ti ha indicato come contatto fidato e non ha confermato la sua presenza di recente. Se sai che sta bene (viaggio, imprevisti o ricovero), puoi mettere in pausa la consegna con un clic.",
                owner_name
            ),
            "Metti in pausa la consegna",
            "Oppure apri questo link:",
            "Ricevi questo messaggio perché sei stato indicato come contatto fidato.",
        )
    };

    let text = format!("{heading},\n\n{intro}\n\n{btn}:\n{guardian_link}\n");
    let body_html = format!(
        r#"<p style="margin:0 0 12px;">{intro}</p>{btn_html}<p style="margin:12px 0 0;font-size:13px;color:#525d6c;">{fallback}<br><a href="{url}" style="color:#265367;word-break:break-all;">{url}</a></p>"#,
        intro = escape_html(&intro),
        btn_html = render_button(guardian_link, btn, "#265367"),
        fallback = escape_html(fallback),
        url = escape_html(guardian_link),
    );
    let html = wrap_html_shell(if en { "en" } else { "it" }, &heading, &body_html, footer);
    RenderedEmail {
        subject,
        text,
        html,
    }
}

pub fn render_recipient_email(
    locale: &str,
    recipient_name: &str,
    owner_name: &str,
    portal_link: &str,
    direct: &Tier1EmailContent,
    is_split_channel: bool,
) -> RenderedEmail {
    let en = locale == "en";
    let (subject, heading, lead, open_btn, extra_note, split_note, link_label, footer) =
        if en {
            (
                "A personal message left for you".to_string(),
                format!("Dear {}", recipient_name),
                format!("{} left this private message for you.", owner_name),
                "Open your private envelope",
                "Additional contents and files are available privately in your envelope.",
                "You will also need the separate personal code shared with you earlier.",
                "Direct link:",
                "Delivered privately by Lascito.",
            )
        } else {
            (
            "Un messaggio personale lasciato per te".to_string(),
            format!("Caro/a {}", recipient_name),
            format!("{} ha lasciato questo messaggio privato per te.", owner_name),
            "Apri la tua busta privata",
            "Altri contenuti o allegati sono disponibili in modo privato nella tua busta.",
            "Per aprirla ti servirà anche il codice personale che ti è stato consegnato a parte.",
            "Link diretto:",
            "Consegnato in modo privato tramite Lascito.",
        )
        };

    let mut text = format!("{heading},\n\n{lead}\n");
    let mut body_html = format!(r#"<p style="margin:0 0 14px;">{}</p>"#, escape_html(&lead));

    if let Some(intro) = direct.intro_message.as_deref() {
        text.push_str(&format!("\n{}\n", intro));
        body_html.push_str(&format!(
            r#"<blockquote style="margin:14px 0;padding:12px 16px;border-left:3px solid #265367;background:#f7f5f0;border-radius:0 10px 10px 0;white-space:pre-line;">{}</blockquote>"#,
            escape_html(intro)
        ));
    }

    for block in &direct.blocks {
        match block {
            DirectEmailBlock::Letter { title, markdown } => {
                text.push_str(&format!("\n---\n{}\n\n{}\n", title, markdown));
                body_html.push_str(&format!(
                    r#"<div style="margin:18px 0;padding:16px 18px;border:1px solid #e5dfd5;border-radius:14px;background:#fcfbf8;">
  <h2 style="margin:0 0 8px;font-size:17px;color:#1b222c;">{}</h2>
  <div style="white-space:pre-line;font-family:Georgia,serif;font-size:15px;line-height:1.7;color:#1b222c;">{}</div>
</div>"#,
                    escape_html(title),
                    escape_html(markdown),
                ));
            }
            DirectEmailBlock::ExternalRef {
                title,
                url,
                notes,
                secret,
            } => {
                text.push_str(&format!("\n---\n{}\n", title));
                let mut inner = format!(
                    r#"<h2 style="margin:0 0 8px;font-size:16px;color:#1b222c;">{}</h2>"#,
                    escape_html(title)
                );
                if !notes.is_empty() {
                    text.push_str(&format!("{}\n", notes));
                    inner.push_str(&format!(
                        r#"<p style="margin:0 0 8px;white-space:pre-line;">{}</p>"#,
                        escape_html(notes)
                    ));
                }
                if !url.is_empty() {
                    text.push_str(&format!("Link: {}\n", url));
                    if let Some(safe) = safe_http_url(url) {
                        inner.push_str(&format!(
                            r#"<p style="margin:0 0 8px;"><a href="{u}" style="color:#265367;word-break:break-all;">{u}</a></p>"#,
                            u = escape_html(safe)
                        ));
                    } else {
                        inner.push_str(&format!(
                            r#"<p style="margin:0 0 8px;word-break:break-all;">{}</p>"#,
                            escape_html(url)
                        ));
                    }
                }
                if !secret.is_empty() {
                    text.push_str(&format!(
                        "{}: {}\n",
                        if en { "Code" } else { "Codice" },
                        secret
                    ));
                    inner.push_str(&format!(
                        r#"<p style="margin:6px 0 0;padding:8px 12px;border-radius:8px;background:#efebe3;font-family:ui-monospace,monospace;font-size:13px;word-break:break-all;">{}</p>"#,
                        escape_html(secret)
                    ));
                }
                body_html.push_str(&format!(
                    r#"<div style="margin:16px 0;padding:14px 18px;border:1px solid #e5dfd5;border-radius:14px;background:#fcfbf8;">{}</div>"#,
                    inner
                ));
            }
        }
    }

    if direct.include_portal_link {
        if !direct.blocks.is_empty() {
            text.push_str(&format!("\n{}\n", extra_note));
            body_html.push_str(&format!(
                r#"<p style="margin:18px 0 0;font-size:14px;color:#525d6c;">{}</p>"#,
                escape_html(extra_note)
            ));
        }
        if is_split_channel {
            text.push_str(&format!("\n{}\n", split_note));
            body_html.push_str(&format!(
                r#"<p style="margin:10px 0 0;font-size:14px;color:#525d6c;">{}</p>"#,
                escape_html(split_note)
            ));
        }
        text.push_str(&format!("\n{}:\n{}\n", open_btn, portal_link));
        body_html.push_str(&render_button(portal_link, open_btn, "#265367"));
        body_html.push_str(&format!(
            r#"<p style="margin:8px 0 0;font-size:13px;color:#525d6c;">{}<br><a href="{url}" style="color:#265367;word-break:break-all;">{url}</a></p>"#,
            escape_html(link_label),
            url = escape_html(portal_link),
        ));
    }

    let html = wrap_html_shell(if en { "en" } else { "it" }, &heading, &body_html, footer);
    RenderedEmail {
        subject,
        text,
        html,
    }
}

pub fn render_smtp_test_email(locale: &str) -> RenderedEmail {
    let en = locale == "en";
    let (subject, heading, body, footer) = if en {
        (
            "Lascito — Email test",
            "Email delivery is working",
            "This test email confirms that your outgoing email configuration is working properly.",
            "Sent from your Lascito instance.",
        )
    } else {
        (
            "Lascito — Email di prova",
            "L’invio email funziona",
            "Questa email di prova conferma che la configurazione di invio è corretta.",
            "Inviato dalla tua istanza Lascito.",
        )
    };
    let html = wrap_html_shell(
        if en { "en" } else { "it" },
        heading,
        &format!(r#"<p style="margin:0;">{}</p>"#, escape_html(body)),
        footer,
    );
    RenderedEmail {
        subject: subject.to_string(),
        text: body.to_string(),
        html,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_html_in_direct_email_blocks() {
        let content = Tier1EmailContent {
            intro_message: Some("<script>alert(1)</script>".into()),
            blocks: vec![DirectEmailBlock::Letter {
                title: "A & B <test>".into(),
                markdown: "Hello <b>world</b>".into(),
            }],
            include_portal_link: true,
            is_email_direct_mode: true,
        };
        let rendered = render_recipient_email(
            "it",
            "Elena <x>",
            "Nunzio",
            "https://vault.example/p/abc",
            &content,
            false,
        );
        assert!(!rendered.html.contains("<script>"));
        assert!(rendered
            .html
            .contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(rendered.html.contains("A &amp; B &lt;test&gt;"));
        assert!(rendered.html.contains("https://vault.example/p/abc"));
    }
}
