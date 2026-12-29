//! Multilingual (IT, EN, ES, ZH, DE, FR, PT, JA) email templates (`text/plain` + escaped `text/html`),
//! notification copy helpers, and strict Tier-1-only direct email content loader.

use anyhow::Result;
use serde_json::Value;
use sqlx::{Row, SqlitePool};

use crate::crypto::envelope::{unwrap_dek_tier1, KeyEnvelope, SecurityTier};
use crate::crypto::{decrypt_item_field, SecretKey};
use crate::i18n::SupportedLocale;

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
<body style="margin:0;padding:24px;background:#f6f3ea;color:#252b1f;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;line-height:1.6;">
  <div style="max-width:600px;margin:0 auto;background:#fffefb;border:1px solid #e3dccb;border-radius:18px;padding:28px 30px;">
    <p style="margin:0 0 18px;font-size:13px;font-weight:700;letter-spacing:0.04em;color:#586534;text-transform:uppercase;">Lascito</p>
    <h1 style="margin:0 0 14px;font-size:22px;line-height:1.3;color:#252b1f;">{heading}</h1>
    {body_html}
    <hr style="border:0;border-top:1px solid #e3dccb;margin:26px 0 14px;">
    <p style="margin:0;font-size:12px;color:#5f6454;">{footer}</p>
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
        r#"<p style="margin:22px 0;"><a href="{href}" style="display:inline-block;padding:12px 22px;border-radius:12px;background:{bg};color:#fdfbf4;text-decoration:none;font-weight:600;font-size:15px;">{label}</a></p>"#,
        href = escape_html(href),
        label = escape_html(label),
        bg = bg,
    )
}

/// Loads `email_direct` / `include_in_email` content **exclusively** for Tier 1 (`silent_link`).
/// Hard guarantee: for Tier 2, Tier 3, and Tier 4 recipients this ALWAYS returns an empty struct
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
    let loc = SupportedLocale::parse_or_default(locale);
    let (subject, heading, intro, btn, fallback, footer) = match loc {
        SupportedLocale::It => (
            format!("Lascito — Promemoria di conferma ({reminder_number}/{total_reminders})"),
            format!("Ciao {owner_name}, confermaci che stai bene"),
            format!("Questo è il promemoria {reminder_number} di {total_reminders}. Non abbiamo ricevuto una conferma recente da te."),
            "Confermo che sto bene",
            "Oppure apri questo link nel browser:",
            "Hai ricevuto questo promemoria automatico dalla tua istanza Lascito.",
        ),
        SupportedLocale::En => (
            format!("Lascito — Check-in reminder ({reminder_number}/{total_reminders})"),
            format!("Hi {owner_name}, please confirm you are okay"),
            format!("This is reminder {reminder_number} of {total_reminders}. We have not received a recent confirmation from you."),
            "Confirm I am okay",
            "Or open this link in your browser:",
            "You received this automated reminder from your Lascito instance.",
        ),
        SupportedLocale::Es => (
            format!("Lascito — Recordatorio de confirmación ({reminder_number}/{total_reminders})"),
            format!("Hola {owner_name}, confirma que estás bien"),
            format!("Este es el recordatorio {reminder_number} de {total_reminders}. No hemos recibido una confirmación reciente."),
            "Confirmo que estoy bien",
            "O abre este enlace en tu navegador:",
            "Has recibido este recordatorio automático de tu instancia de Lascito.",
        ),
        SupportedLocale::Zh => (
            format!("Lascito — 平安确认提醒 ({reminder_number}/{total_reminders})"),
            format!("你好 {owner_name}，请确认你目前平安"),
            format!("这是第 {reminder_number} 次提醒（共 {total_reminders} 次）。我们最近没有收到你的确认。"),
            "确认我很好",
            "或在浏览器中打开此链接：",
            "此消息由你的 Lascito 实例自动发送。",
        ),
        SupportedLocale::De => (
            format!("Lascito — Erinnerung zur Rückmeldung ({reminder_number}/{total_reminders})"),
            format!("Hallo {owner_name}, bitte bestätige, dass es dir gut geht"),
            format!("Dies ist Erinnerung {reminder_number} von {total_reminders}. Wir haben kürzlich keine Bestätigung von dir erhalten."),
            "Ich bin wohlauf",
            "Oder öffne diesen Link im Browser:",
            "Du hast diese automatische Erinnerung von deiner Lascito-Instanz erhalten.",
        ),
        SupportedLocale::Fr => (
            format!("Lascito — Rappel de confirmation ({reminder_number}/{total_reminders})"),
            format!("Bonjour {owner_name}, confirmez que tout va bien"),
            format!("Ceci est le rappel {reminder_number} sur {total_reminders}. Nous n'avons pas reçu de confirmation récente."),
            "Je confirme que je vais bien",
            "Ou ouvrez ce lien dans votre navigateur :",
            "Vous recevez ce rappel automatique depuis votre instance Lascito.",
        ),
        SupportedLocale::Pt => (
            format!("Lascito — Lembrete de confirmação ({reminder_number}/{total_reminders})"),
            format!("Olá {owner_name}, confirme que está tudo bem"),
            format!("Este é o lembrete {reminder_number} de {total_reminders}. Não recebemos uma confirmação recente."),
            "Confirmo que estou bem",
            "Ou abra este link no navegador:",
            "Você recebeu este lembrete automático da sua instância Lascito.",
        ),
        SupportedLocale::Ja => (
            format!("Lascito — 安否確認リマインダー ({reminder_number}/{total_reminders})"),
            format!("{owner_name}さん、ご無事かご確認ください"),
            format!("これは {total_reminders} 回中 {reminder_number} 回目のリマインダーです。最近チェックインが確認できていません。"),
            "無事であることを確認する",
            "またはブラウザでこのリンクを開いてください：",
            "このメールはあなたの Lascito インスタンスから自動送信されました。",
        ),
    };

    let text = format!("{intro}\n\n{btn}:\n{checkin_link}\n");
    let body_html = format!(
        r#"<p style="margin:0 0 12px;">{intro}</p>{btn_html}<p style="margin:12px 0 0;font-size:13px;color:#5f6454;">{fallback}<br><a href="{url}" style="color:#586534;word-break:break-all;">{url}</a></p>"#,
        intro = escape_html(&intro),
        btn_html = render_button(checkin_link, btn, "#586534"),
        fallback = escape_html(fallback),
        url = escape_html(checkin_link),
    );
    let html = wrap_html_shell(loc.as_str(), &heading, &body_html, footer);
    RenderedEmail {
        subject,
        text,
        html,
    }
}

pub fn render_grace_email(locale: &str, owner_name: &str, checkin_link: &str) -> RenderedEmail {
    let loc = SupportedLocale::parse_or_default(locale);
    let (subject, heading, intro, btn, fallback, footer) = match loc {
        SupportedLocale::It => (
            "URGENTE: Lascito — Ultima finestra di attesa",
            format!("Conferma urgente per {owner_name}"),
            "Lascito è entrato nel periodo di attesa finale prima di avvisare i tuoi contatti fidati o consegnare le buste. Se stai bene, conferma subito.",
            "Confermo subito che sto bene",
            "Link diretto:",
            "Ultimo avviso automatico dalla tua istanza Lascito.",
        ),
        SupportedLocale::En => (
            "URGENT: Lascito — Final waiting window",
            format!("Urgent check-in for {owner_name}"),
            "Lascito has entered the final waiting period before contacting your trusted contacts or delivering your envelopes. If you are okay, confirm now.",
            "Confirm I am okay now",
            "Direct link:",
            "Final automated alert from your Lascito instance.",
        ),
        SupportedLocale::Es => (
            "URGENTE: Lascito — Última ventana de espera",
            format!("Confirmación urgente para {owner_name}"),
            "Lascito ha entrado en el período final de espera antes de avisar a tus contactos de confianza o entregar los sobres. Si estás bien, confirma ahora.",
            "Confirmar ahora que estoy bien",
            "Enlace directo:",
            "Último aviso automático de tu instancia de Lascito.",
        ),
        SupportedLocale::Zh => (
            "紧急：Lascito — 最后宽限期",
            format!("{owner_name}，请立即进行平安确认"),
            "Lascito 已进入最后宽限期，之后将联系你的信任联系人或开始交付信封。如果你目前平安，请立即确认。",
            "立即确认我很好",
            "直接链接：",
            "这是你的 Lascito 实例发出的最后自动提醒。",
        ),
        SupportedLocale::De => (
            "DRINGEND: Lascito — Letzte Karenzzeit",
            format!("Dringende Rückmeldung für {owner_name}"),
            "Lascito befindet sich in der letzten Wartephase, bevor deine Vertrauenspersonen benachrichtigt oder deine Umschläge zugestellt werden. Bitte bestätige sofort, dass es dir gut geht.",
            "Jetzt bestätigen, dass ich wohlauf bin",
            "Direkter Link:",
            "Letzte automatische Warnung deiner Lascito-Instanz.",
        ),
        SupportedLocale::Fr => (
            "URGENT : Lascito — Dernier délai de grâce",
            format!("Confirmation urgente pour {owner_name}"),
            "Lascito est entré dans la période d'attente finale avant de contacter vos personnes de confiance ou de livrer vos enveloppes. Si tout va bien, confirmez maintenant.",
            "Confirmer immédiatement que je vais bien",
            "Lien direct :",
            "Dernière alerte automatique de votre instance Lascito.",
        ),
        SupportedLocale::Pt => (
            "URGENTE: Lascito — Último prazo de espera",
            format!("Confirmação urgente para {owner_name}"),
            "Lascito entrou no período final de espera antes de avisar seus contatos de confiança ou entregar os envelopes. Se você estiver bem, confirme agora.",
            "Confirmar agora que estou bem",
            "Link direto:",
            "Último aviso automático da sua instância Lascito.",
        ),
        SupportedLocale::Ja => (
            "緊急: Lascito — 最終猶予期間",
            format!("{owner_name}さん、緊急の安否確認"),
            "Lascito は信頼できる連絡先への通知または封筒の配信前の最終猶予期間に入りました。ご無事でしたら今すぐ確認してください。",
            "今すぐ無事を確認する",
            "直接リンク：",
            "これはあなたの Lascito インスタンスからの最終自動通知です。",
        ),
    };

    let text = format!("{intro}\n\n{btn}:\n{checkin_link}\n");
    let body_html = format!(
        r#"<div style="margin:0 0 16px;padding:14px 16px;border-radius:12px;background:#f8ebda;border:1px solid #e3c9a4;color:#995820;">{intro}</div>{btn_html}<p style="margin:12px 0 0;font-size:13px;color:#5f6454;">{fallback}<br><a href="{url}" style="color:#586534;word-break:break-all;">{url}</a></p>"#,
        intro = escape_html(intro),
        btn_html = render_button(checkin_link, btn, "#9c3f35"),
        fallback = escape_html(fallback),
        url = escape_html(checkin_link),
    );
    let html = wrap_html_shell(loc.as_str(), &heading, &body_html, footer);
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
    let loc = SupportedLocale::parse_or_default(locale);
    let (subject, heading, intro, btn, fallback, footer) = match loc {
        SupportedLocale::It => (
            format!("Lascito — Verifica per {owner_name}"),
            format!("Ciao {guardian_name}"),
            format!("{owner_name} ti ha indicato come contatto fidato e non ha confermato la sua presenza di recente. Se sai che sta bene (viaggio, imprevisti o ricovero), puoi mettere in pausa la consegna con un clic."),
            "Metti in pausa la consegna",
            "Oppure apri questo link:",
            "Ricevi questo messaggio perché sei stato indicato come contatto fidato.",
        ),
        SupportedLocale::En => (
            format!("Lascito — Please check on {owner_name}"),
            format!("Hello {guardian_name}"),
            format!("{owner_name} listed you as a trusted contact and has not confirmed recently. If you know they are safe (traveling, busy, or recovering), you can pause delivery with one click."),
            "Pause delivery",
            "Or open this link:",
            "You are receiving this because you were designated as a trusted contact.",
        ),
        SupportedLocale::Es => (
            format!("Lascito — Por favor verifica a {owner_name}"),
            format!("Hola {guardian_name}"),
            format!("{owner_name} te indicó como contacto de confianza y no ha confirmado recientemente. Si sabes que está bien, puedes pausar la entrega con un clic."),
            "Pausar entrega",
            "O abre este enlace:",
            "Recibes este mensaje porque fuiste designado como contacto de confianza.",
        ),
        SupportedLocale::Zh => (
            format!("Lascito — 请帮忙确认 {owner_name} 的情况"),
            format!("你好 {guardian_name}"),
            format!("{owner_name} 将你设为信任联系人，但最近未进行确认。如果你知道对方平安（旅行、忙碌或休养中），可以一键暂停交付。"),
            "暂停交付",
            "或打开此链接：",
            "你收到此邮件是因为你被指定为信任联系人。",
        ),
        SupportedLocale::De => (
            format!("Lascito — Bitte prüfe, ob es {owner_name} gut geht"),
            format!("Hallo {guardian_name}"),
            format!("{owner_name} hat dich als Vertrauensperson hinterlegt und sich kürzlich nicht zurückgemeldet. Wenn du weißt, dass alles in Ordnung ist, kannst du die Zustellung mit einem Klick pausieren."),
            "Zustellung pausieren",
            "Oder öffne diesen Link:",
            "Du erhältst diese Nachricht, weil du als Vertrauensperson benannt wurdest.",
        ),
        SupportedLocale::Fr => (
            format!("Lascito — Veuillez vérifier que {owner_name} va bien"),
            format!("Bonjour {guardian_name}"),
            format!("{owner_name} vous a désigné comme personne de confiance et n'a pas confirmé sa présence récemment. Si vous savez que tout va bien, vous pouvez suspendre la livraison en un clic."),
            "Mettre la livraison en pause",
            "Ou ouvrez ce lien :",
            "Vous recevez ce message car vous êtes personne de confiance.",
        ),
        SupportedLocale::Pt => (
            format!("Lascito — Verifique como está {owner_name}"),
            format!("Olá {guardian_name}"),
            format!("{owner_name} indicou você como contato de confiança e não confirmou recentemente. Se souber que está tudo bem, você pode pausar a entrega com um clique."),
            "Pausar entrega",
            "Ou abra este link:",
            "Você recebeu esta mensagem por ser um contato de confiança.",
        ),
        SupportedLocale::Ja => (
            format!("Lascito — {owner_name}さんの安否確認のお願い"),
            format!("{guardian_name}さん"),
            format!("{owner_name}さんはあなたを信頼できる連絡先に登録していますが、最近チェックインがありません。無事をご存知の場合は、ワンクリックで配信を一時停止できます。"),
            "配信を一時停止する",
            "またはこのリンクを開いてください：",
            "あなたは信頼できる連絡先として登録されているためこのメールを受け取っています。",
        ),
    };

    let text = format!("{heading},\n\n{intro}\n\n{btn}:\n{guardian_link}\n");
    let body_html = format!(
        r#"<p style="margin:0 0 12px;">{intro}</p>{btn_html}<p style="margin:12px 0 0;font-size:13px;color:#5f6454;">{fallback}<br><a href="{url}" style="color:#586534;word-break:break-all;">{url}</a></p>"#,
        intro = escape_html(&intro),
        btn_html = render_button(guardian_link, btn, "#586534"),
        fallback = escape_html(fallback),
        url = escape_html(guardian_link),
    );
    let html = wrap_html_shell(loc.as_str(), &heading, &body_html, footer);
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
    let loc = SupportedLocale::parse_or_default(locale);
    let (subject, heading, lead, open_btn, extra_note, split_note, link_label, code_label, footer) =
        match loc {
            SupportedLocale::It => (
                "Un messaggio personale lasciato per te",
                format!("Caro/a {recipient_name}"),
                format!("{owner_name} ha lasciato questo messaggio privato per te."),
                "Apri la tua busta privata",
                "Altri contenuti o allegati sono disponibili in modo privato nella tua busta.",
                "Per aprirla ti servirà anche il codice personale che ti è stato consegnato a parte.",
                "Link diretto:",
                "Codice",
                "Consegnato in modo privato tramite Lascito.",
            ),
            SupportedLocale::En => (
                "A personal message left for you",
                format!("Dear {recipient_name}"),
                format!("{owner_name} left this private message for you."),
                "Open your private envelope",
                "Additional contents and files are available privately in your envelope.",
                "You will also need the separate personal code shared with you earlier.",
                "Direct link:",
                "Code",
                "Delivered privately by Lascito.",
            ),
            SupportedLocale::Es => (
                "Un mensaje personal dejado para ti",
                format!("Estimado/a {recipient_name}"),
                format!("{owner_name} dejó este mensaje privado para ti."),
                "Abrir tu sobre privado",
                "Hay otros contenidos o archivos disponibles de forma privada en tu sobre.",
                "También necesitarás el código personal entregado por separado.",
                "Enlace directo:",
                "Código",
                "Entregado de forma privada por Lascito.",
            ),
            SupportedLocale::Zh => (
                "留给你的一封私人留言",
                format!("亲爱的 {recipient_name}"),
                format!("{owner_name} 为你留下了这份私密消息。"),
                "打开你的私密信封",
                "更多内容或附件可在你的私密信封中查看。",
                "打开时你还需要之前单独给你的个人密钥代码。",
                "直接链接：",
                "代码",
                "由 Lascito 私密送达。",
            ),
            SupportedLocale::De => (
                "Eine persönliche Nachricht für dich",
                format!("Liebe/r {recipient_name}"),
                format!("{owner_name} hat diese private Nachricht für dich hinterlassen."),
                "Privaten Umschlag öffnen",
                "Weitere Inhalte und Dateien stehen privat in deinem Umschlag bereit.",
                "Du benötigst außerdem den persönlichen Code, der dir separat übergeben wurde.",
                "Direkter Link:",
                "Code",
                "Privat über Lascito zugestellt.",
            ),
            SupportedLocale::Fr => (
                "Un message personnel laissé pour vous",
                format!("Cher/Chère {recipient_name}"),
                format!("{owner_name} a laissé ce message privé pour vous."),
                "Ouvrir votre enveloppe privée",
                "D'autres contenus ou fichiers sont disponibles en toute confidentialité dans votre enveloppe.",
                "Vous aurez également besoin du code personnel transmis séparément.",
                "Lien direct :",
                "Code",
                "Livré de façon privée par Lascito.",
            ),
            SupportedLocale::Pt => (
                "Uma mensagem pessoal deixada para você",
                format!("Caro(a) {recipient_name}"),
                format!("{owner_name} deixou esta mensagem privada para você."),
                "Abrir seu envelope privado",
                "Outros conteúdos e arquivos estão disponíveis de forma privada no seu envelope.",
                "Você também precisará do código pessoal compartilhado separadamente.",
                "Link direto:",
                "Código",
                "Entregue de forma privada pelo Lascito.",
            ),
            SupportedLocale::Ja => (
                "あなたへ残された大切なメッセージ",
                format!("{recipient_name}様"),
                format!("{owner_name}さんがあなたにプライベートなメッセージを残しました。"),
                "プライベートな封筒を開く",
                "その他の内容や添付ファイルは封筒内で閲覧できます。",
                "開くには、別途お渡しした個人コードも必要です。",
                "直接リンク：",
                "コード",
                "Lascito により安全に届けられました。",
            ),
        };

    let mut text = format!("{heading},\n\n{lead}\n");
    let mut body_html = format!(r#"<p style="margin:0 0 14px;">{}</p>"#, escape_html(&lead));

    if let Some(intro) = direct.intro_message.as_deref() {
        text.push_str(&format!("\n{intro}\n"));
        body_html.push_str(&format!(
            r#"<blockquote style="margin:14px 0;padding:12px 16px;border-left:3px solid #586534;background:#f6f3ea;border-radius:0 10px 10px 0;white-space:pre-line;">{}</blockquote>"#,
            escape_html(intro)
        ));
    }

    for block in &direct.blocks {
        match block {
            DirectEmailBlock::Letter { title, markdown } => {
                text.push_str(&format!("\n---\n{title}\n\n{markdown}\n"));
                body_html.push_str(&format!(
                    r#"<div style="margin:18px 0;padding:16px 18px;border:1px solid #e3dccb;border-radius:14px;background:#fbf9f2;">
  <h2 style="margin:0 0 8px;font-size:17px;color:#252b1f;">{}</h2>
  <div style="white-space:pre-line;font-family:Georgia,serif;font-size:15px;line-height:1.7;color:#252b1f;">{}</div>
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
                text.push_str(&format!("\n---\n{title}\n"));
                let mut inner = format!(
                    r#"<h2 style="margin:0 0 8px;font-size:16px;color:#252b1f;">{}</h2>"#,
                    escape_html(title)
                );
                if !notes.is_empty() {
                    text.push_str(&format!("{notes}\n"));
                    inner.push_str(&format!(
                        r#"<p style="margin:0 0 8px;white-space:pre-line;">{}</p>"#,
                        escape_html(notes)
                    ));
                }
                if !url.is_empty() {
                    text.push_str(&format!("Link: {url}\n"));
                    if let Some(safe) = safe_http_url(url) {
                        inner.push_str(&format!(
                            r#"<p style="margin:0 0 8px;"><a href="{u}" style="color:#586534;word-break:break-all;">{u}</a></p>"#,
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
                    text.push_str(&format!("{code_label}: {secret}\n"));
                    inner.push_str(&format!(
                        r#"<p style="margin:6px 0 0;padding:8px 12px;border-radius:8px;background:#efeadc;font-family:ui-monospace,monospace;font-size:13px;word-break:break-all;">{}</p>"#,
                        escape_html(secret)
                    ));
                }
                body_html.push_str(&format!(
                    r#"<div style="margin:16px 0;padding:14px 18px;border:1px solid #e3dccb;border-radius:14px;background:#fbf9f2;">{}</div>"#,
                    inner
                ));
            }
        }
    }

    if direct.include_portal_link {
        if !direct.blocks.is_empty() {
            text.push_str(&format!("\n{extra_note}\n"));
            body_html.push_str(&format!(
                r#"<p style="margin:18px 0 0;font-size:14px;color:#5f6454;">{}</p>"#,
                escape_html(extra_note)
            ));
        }
        if is_split_channel {
            text.push_str(&format!("\n{split_note}\n"));
            body_html.push_str(&format!(
                r#"<p style="margin:10px 0 0;font-size:14px;color:#5f6454;">{}</p>"#,
                escape_html(split_note)
            ));
        }
        text.push_str(&format!("\n{open_btn}:\n{portal_link}\n"));
        body_html.push_str(&render_button(portal_link, open_btn, "#586534"));
        body_html.push_str(&format!(
            r#"<p style="margin:8px 0 0;font-size:13px;color:#5f6454;">{}<br><a href="{url}" style="color:#586534;word-break:break-all;">{url}</a></p>"#,
            escape_html(link_label),
            url = escape_html(portal_link),
        ));
    }

    let html = wrap_html_shell(loc.as_str(), &heading, &body_html, footer);
    RenderedEmail {
        subject: subject.to_string(),
        text,
        html,
    }
}

pub fn render_smtp_test_email(locale: &str) -> RenderedEmail {
    let loc = SupportedLocale::parse_or_default(locale);
    let (subject, heading, body, footer) = match loc {
        SupportedLocale::It => (
            "Lascito — Email di prova",
            "L’invio email funziona",
            "Questa email di prova conferma che la configurazione di invio è corretta.",
            "Inviato dalla tua istanza Lascito.",
        ),
        SupportedLocale::En => (
            "Lascito — Email test",
            "Email delivery is working",
            "This test email confirms that your outgoing email configuration is working properly.",
            "Sent from your Lascito instance.",
        ),
        SupportedLocale::Es => (
            "Lascito — Correo de prueba",
            "El envío de correo funciona",
            "Este correo de prueba confirma que tu configuración de envío es correcta.",
            "Enviado desde tu instancia de Lascito.",
        ),
        SupportedLocale::Zh => (
            "Lascito — 邮件测试",
            "邮件发送正常",
            "这封测试邮件确认你的外发邮件配置正确。",
            "由你的 Lascito 实例发送。",
        ),
        SupportedLocale::De => (
            "Lascito — Test-E-Mail",
            "E-Mail-Versand funktioniert",
            "Diese Test-E-Mail bestätigt, dass deine Postausgangskonfiguration korrekt ist.",
            "Gesendet von deiner Lascito-Instanz.",
        ),
        SupportedLocale::Fr => (
            "Lascito — E-mail de test",
            "L’envoi d’e-mails fonctionne",
            "Cet e-mail de test confirme que votre configuration sortante est correcte.",
            "Envoyé depuis votre instance Lascito.",
        ),
        SupportedLocale::Pt => (
            "Lascito — E-mail de teste",
            "O envio de e-mail está funcionando",
            "Este e-mail de teste confirma que sua configuração de envio está correta.",
            "Enviado da sua instância Lascito.",
        ),
        SupportedLocale::Ja => (
            "Lascito — テストメール",
            "メール送信は正常です",
            "このテストメールは送信設定が正しく構成されていることを確認するものです。",
            "あなたの Lascito インスタンスから送信されました。",
        ),
    };
    let html = wrap_html_shell(
        loc.as_str(),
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

pub fn checkin_button_label(locale: &str) -> &'static str {
    match SupportedLocale::parse_or_default(locale) {
        SupportedLocale::It => "Confermo che sto bene",
        SupportedLocale::En => "Check in (I am ok)",
        SupportedLocale::Es => "Confirmo que estoy bien",
        SupportedLocale::Zh => "确认我很好",
        SupportedLocale::De => "Ich bin wohlauf",
        SupportedLocale::Fr => "Je vais bien",
        SupportedLocale::Pt => "Estou bem",
        SupportedLocale::Ja => "無事を確認",
    }
}

pub fn telegram_test_message(locale: &str) -> &'static str {
    match SupportedLocale::parse_or_default(locale) {
        SupportedLocale::It => "Lascito — Notifica di prova. Tocca il pulsante qui sotto per provare il check-in rapido.",
        SupportedLocale::En => "Lascito — Test notification. Tap below to verify 1-tap check-in.",
        SupportedLocale::Es => "Lascito — Notificación de prueba. Pulsa abajo para probar el check-in rápido.",
        SupportedLocale::Zh => "Lascito — 测试通知。点击下方按钮以验证一键平安确认。",
        SupportedLocale::De => "Lascito — Testbenachrichtigung. Tippe unten, um den 1-Klick-Check-in zu testen.",
        SupportedLocale::Fr => "Lascito — Notification de test. Appuyez ci-dessous pour vérifier le check-in rapide.",
        SupportedLocale::Pt => "Lascito — Notificação de teste. Toque abaixo para testar o check-in rápido.",
        SupportedLocale::Ja => "Lascito — テスト通知です。下のボタンでワンタップ確認をお試しください。",
    }
}

pub fn telegram_checkin_confirmed(locale: &str) -> &'static str {
    match SupportedLocale::parse_or_default(locale) {
        SupportedLocale::It => "Lascito: conferma registrata.",
        SupportedLocale::En => "Lascito: check-in recorded.",
        SupportedLocale::Es => "Lascito: confirmación registrada.",
        SupportedLocale::Zh => "Lascito：已记录平安确认。",
        SupportedLocale::De => "Lascito: Rückmeldung gespeichert.",
        SupportedLocale::Fr => "Lascito : confirmation enregistrée.",
        SupportedLocale::Pt => "Lascito: confirmação registrada.",
        SupportedLocale::Ja => "Lascito: チェックインを記録しました。",
    }
}

pub fn telegram_checkin_toast(locale: &str) -> &'static str {
    match SupportedLocale::parse_or_default(locale) {
        SupportedLocale::It => "✅ Check-in registrato!",
        SupportedLocale::En => "✅ Check-in recorded!",
        SupportedLocale::Es => "✅ ¡Confirmación registrada!",
        SupportedLocale::Zh => "✅ 已记录平安确认！",
        SupportedLocale::De => "✅ Rückmeldung gespeichert!",
        SupportedLocale::Fr => "✅ Confirmation enregistrée !",
        SupportedLocale::Pt => "✅ Confirmação registrada!",
        SupportedLocale::Ja => "✅ チェックイン完了！",
    }
}

pub fn telegram_checkin_confirmed_with_next(locale: &str, next_utc: Option<&str>) -> String {
    let base = telegram_checkin_confirmed(locale);
    let Some(next) = next_utc else {
        return format!("✅ {base}");
    };
    match SupportedLocale::parse_or_default(locale) {
        SupportedLocale::It => format!("✅ {base}\nProssima scadenza: {next}"),
        SupportedLocale::En => format!("✅ {base}\nNext deadline: {next}"),
        SupportedLocale::Es => format!("✅ {base}\nPróximo vencimiento: {next}"),
        SupportedLocale::Zh => format!("✅ {base}\n下次截止：{next}"),
        SupportedLocale::De => format!("✅ {base}\nNächste Frist: {next}"),
        SupportedLocale::Fr => format!("✅ {base}\nProchaine échéance : {next}"),
        SupportedLocale::Pt => format!("✅ {base}\nPróximo prazo: {next}"),
        SupportedLocale::Ja => format!("✅ {base}\n次回期限：{next}"),
    }
}

pub fn telegram_status_message(
    locale: &str,
    state: &str,
    last_checkin: Option<&str>,
    next_deadline: Option<&str>,
    snoozed_until: Option<&str>,
) -> String {
    let last = last_checkin.unwrap_or("—");
    let next = next_deadline.unwrap_or("—");
    let mut msg = match SupportedLocale::parse_or_default(locale) {
        SupportedLocale::It => {
            format!("Lascito — Stato: {state}\nUltima conferma: {last}\nProssima scadenza: {next}")
        }
        SupportedLocale::En => {
            format!("Lascito — State: {state}\nLast check-in: {last}\nNext deadline: {next}")
        }
        SupportedLocale::Es => format!(
            "Lascito — Estado: {state}\nÚltima confirmación: {last}\nPróximo vencimiento: {next}"
        ),
        SupportedLocale::Zh => {
            format!("Lascito — 状态：{state}\n上次确认：{last}\n下次截止：{next}")
        }
        SupportedLocale::De => {
            format!("Lascito — Status: {state}\nLetzte Rückmeldung: {last}\nNächste Frist: {next}")
        }
        SupportedLocale::Fr => format!(
            "Lascito — État : {state}\nDernière confirmation : {last}\nProchaine échéance : {next}"
        ),
        SupportedLocale::Pt => {
            format!("Lascito — Estado: {state}\nÚltima confirmação: {last}\nPróximo prazo: {next}")
        }
        SupportedLocale::Ja => {
            format!("Lascito — 状態：{state}\n最終確認：{last}\n次回期限：{next}")
        }
    };
    if let Some(snz) = snoozed_until {
        let extra = match SupportedLocale::parse_or_default(locale) {
            SupportedLocale::It => format!("\nModalità vacanza fino al: {snz}"),
            SupportedLocale::En => format!("\nVacation mode until: {snz}"),
            SupportedLocale::Es => format!("\nModo vacaciones hasta: {snz}"),
            SupportedLocale::Zh => format!("\n休假模式至：{snz}"),
            SupportedLocale::De => format!("\nUrlaubsmodus bis: {snz}"),
            SupportedLocale::Fr => format!("\nMode vacances jusqu'au : {snz}"),
            SupportedLocale::Pt => format!("\nModo férias até: {snz}"),
            SupportedLocale::Ja => format!("\n休暇モード期限：{snz}"),
        };
        msg.push_str(&extra);
    }
    msg
}

pub fn telegram_start_message(locale: &str, status_summary: &str) -> String {
    match SupportedLocale::parse_or_default(locale) {
        SupportedLocale::It => {
            format!("Bot Lascito collegato.\nComandi: /status, /checkin\n\n{status_summary}")
        }
        SupportedLocale::En => {
            format!("Lascito bot connected.\nCommands: /status, /checkin\n\n{status_summary}")
        }
        SupportedLocale::Es => {
            format!("Bot de Lascito conectado.\nComandos: /status, /checkin\n\n{status_summary}")
        }
        SupportedLocale::Zh => {
            format!("Lascito 机器人已连接。\n指令：/status、/checkin\n\n{status_summary}")
        }
        SupportedLocale::De => {
            format!("Lascito-Bot verbunden.\nBefehle: /status, /checkin\n\n{status_summary}")
        }
        SupportedLocale::Fr => {
            format!("Bot Lascito connecté.\nCommandes : /status, /checkin\n\n{status_summary}")
        }
        SupportedLocale::Pt => {
            format!("Bot Lascito conectado.\nComandos: /status, /checkin\n\n{status_summary}")
        }
        SupportedLocale::Ja => format!(
            "Lascito ボットが接続されました。\nコマンド: /status, /checkin\n\n{status_summary}"
        ),
    }
}

pub fn smtp_unhealthy_alert(locale: &str, err: &str) -> (String, String) {
    match SupportedLocale::parse_or_default(locale) {
        SupportedLocale::It => (
            "Lascito — Errore verifica SMTP".to_string(),
            format!("La verifica periodica della connessione email non è riuscita:\n{err}"),
        ),
        SupportedLocale::En => (
            "Lascito — SMTP health check failed".to_string(),
            format!("The periodic email connection check failed:\n{err}"),
        ),
        SupportedLocale::Es => (
            "Lascito — Fallo en la verificación SMTP".to_string(),
            format!("La comprobación periódica del correo falló:\n{err}"),
        ),
        SupportedLocale::Zh => (
            "Lascito — SMTP 健康检查失败".to_string(),
            format!("定期邮件连接检查失败：\n{err}"),
        ),
        SupportedLocale::De => (
            "Lascito — SMTP-Prüfung fehlgeschlagen".to_string(),
            format!("Die regelmäßige Prüfung der E-Mail-Verbindung ist fehlgeschlagen:\n{err}"),
        ),
        SupportedLocale::Fr => (
            "Lascito — Échec de vérification SMTP".to_string(),
            format!("La vérification périodique de la connexion e-mail a échoué :\n{err}"),
        ),
        SupportedLocale::Pt => (
            "Lascito — Falha na verificação SMTP".to_string(),
            format!("A verificação periódica de e-mail falhou:\n{err}"),
        ),
        SupportedLocale::Ja => (
            "Lascito — SMTP 接続チェック失敗".to_string(),
            format!("定期的なメール接続チェックに失敗しました：\n{err}"),
        ),
    }
}

pub fn render_guardian_confirm_email(
    locale: &str,
    guardian_name: &str,
    owner_name: &str,
    confirm_link: &str,
) -> RenderedEmail {
    let loc = SupportedLocale::parse_or_default(locale);
    let (subject, heading, intro, btn, fallback, footer) = match loc {
        SupportedLocale::It => (
            format!("Lascito — Verifica periodica contatto per {owner_name}"),
            format!("Ciao {guardian_name}"),
            format!("{owner_name} ti ha indicato come contatto fidato in Lascito. Ti chiediamo solo di confermare con un clic che questo indirizzo email è ancora valido e raggiungibile."),
            "Confermo che il mio contatto è valido",
            "Oppure apri questo link:",
            "Nessuna emergenza: si tratta solo di un controllo periodico di reperibilità.",
        ),
        SupportedLocale::En => (
            format!("Lascito — Periodic contact check for {owner_name}"),
            format!("Hello {guardian_name}"),
            format!("{owner_name} listed you as a trusted contact in Lascito. Please confirm with one click that this email address is still active and reachable."),
            "Confirm my contact is active",
            "Or open this link:",
            "There is no emergency: this is just a routine reachability check.",
        ),
        SupportedLocale::Es => (
            format!("Lascito — Verificación periódica para {owner_name}"),
            format!("Hola {guardian_name}"),
            format!("{owner_name} te indicó como contacto de confianza en Lascito. Por favor confirma con un clic que este correo sigue siendo válido."),
            "Confirmar que mi contacto sigue activo",
            "O abre este enlace:",
            "No hay ninguna emergencia: es solo una comprobación rutinaria.",
        ),
        SupportedLocale::Zh => (
            format!("Lascito — {owner_name} 的定期联系人确认"),
            format!("你好 {guardian_name}"),
            format!("{owner_name} 将你设为 Lascito 的信任联系人。请点击下方按钮确认此联系邮箱仍然有效且可联系。"),
            "确认我的联系方式有效",
            "或打开此链接：",
            "并非紧急情况：这只是一次常规的可达性确认。",
        ),
        SupportedLocale::De => (
            format!("Lascito — Regelmäßige Kontaktprüfung für {owner_name}"),
            format!("Hallo {guardian_name}"),
            format!("{owner_name} hat dich als Vertrauensperson in Lascito hinterlegt. Bitte bestätige mit einem Klick, dass diese E-Mail-Adresse noch aktuell ist."),
            "Bestätigen, dass mein Kontakt aktiv ist",
            "Oder öffne diesen Link:",
            "Kein Notfall: Dies ist nur eine Routineprüfung der Erreichbarkeit.",
        ),
        SupportedLocale::Fr => (
            format!("Lascito — Vérification périodique pour {owner_name}"),
            format!("Bonjour {guardian_name}"),
            format!("{owner_name} vous a désigné comme personne de confiance dans Lascito. Merci de confirmer en un clic que cette adresse e-mail est toujours valide."),
            "Confirmer que mon contact est actif",
            "Ou ouvrez ce lien :",
            "Aucune urgence : ceci est une simple vérification périodique.",
        ),
        SupportedLocale::Pt => (
            format!("Lascito — Verificação periódica para {owner_name}"),
            format!("Olá {guardian_name}"),
            format!("{owner_name} indicou você como contato de confiança no Lascito. Confirme com um clique que este e-mail ainda é válido."),
            "Confirmar que meu contato está ativo",
            "Ou abra este link:",
            "Não há emergência: trata-se apenas de uma verificação de rotina.",
        ),
        SupportedLocale::Ja => (
            format!("Lascito — {owner_name}さんの定期連絡先確認"),
            format!("{guardian_name}さん"),
            format!("{owner_name}さんはあなたを Lascito の信頼できる連絡先に登録しています。この連絡先が現在も有効であることをワンクリックでご確認ください。"),
            "連絡先が有効であることを確認する",
            "またはこのリンクを開いてください：",
            "緊急事態ではありません。定期的な疎通確認です。",
        ),
    };

    let text = format!("{heading},\n\n{intro}\n\n{btn}:\n{confirm_link}\n");
    let body_html = format!(
        r#"<p style="margin:0 0 12px;">{intro}</p>{btn_html}<p style="margin:12px 0 0;font-size:13px;color:#5f6454;">{fallback}<br><a href="{url}" style="color:#586534;word-break:break-all;">{url}</a></p>"#,
        intro = escape_html(&intro),
        btn_html = render_button(confirm_link, btn, "#586534"),
        fallback = escape_html(fallback),
        url = escape_html(confirm_link),
    );
    let html = wrap_html_shell(loc.as_str(), &heading, &body_html, footer);
    RenderedEmail {
        subject,
        text,
        html,
    }
}

pub fn guardian_confirm_telegram_message(
    locale: &str,
    guardian_name: &str,
    owner_name: &str,
    link: &str,
) -> String {
    match SupportedLocale::parse_or_default(locale) {
        SupportedLocale::It => format!("Lascito — Ciao {guardian_name}, controllo periodico per {owner_name} (nessuna emergenza). Conferma che sei raggiungibile qui:\n{link}"),
        SupportedLocale::En => format!("Lascito — Hello {guardian_name}, routine reachability check for {owner_name} (no emergency). Please confirm here:\n{link}"),
        SupportedLocale::Es => format!("Lascito — Hola {guardian_name}, comprobación rutinaria para {owner_name} (sin emergencia). Confirma aquí:\n{link}"),
        SupportedLocale::Zh => format!("Lascito — 你好 {guardian_name}，这是 {owner_name} 的常规联系确认（非紧急）。请点击确认：\n{link}"),
        SupportedLocale::De => format!("Lascito — Hallo {guardian_name}, Routineprüfung für {owner_name} (kein Notfall). Bitte hier bestätigen:\n{link}"),
        SupportedLocale::Fr => format!("Lascito — Bonjour {guardian_name}, vérification périodique pour {owner_name} (aucune urgence). Confirmez ici :\n{link}"),
        SupportedLocale::Pt => format!("Lascito — Olá {guardian_name}, verificação de rotina para {owner_name} (sem emergência). Confirme aqui:\n{link}"),
        SupportedLocale::Ja => format!("Lascito — {guardian_name}さん、{owner_name}さんの定期連絡先確認です（緊急ではありません）。こちらからご確認ください：\n{link}"),
    }
}

pub fn guardian_unconfirmed_owner_alert(locale: &str, guardian_name: &str) -> (String, String) {
    match SupportedLocale::parse_or_default(locale) {
        SupportedLocale::It => (
            "Lascito — Contatto fidato non confermato".to_string(),
            format!("Il contatto fidato {guardian_name} non ha confermato il controllo periodico dopo 14 giorni. Verifica che email o Telegram siano ancora aggiornati."),
        ),
        SupportedLocale::En => (
            "Lascito — Trusted contact unconfirmed".to_string(),
            format!("Trusted contact {guardian_name} has not confirmed their periodic check after 14 days. Verify their email or Telegram is still up to date."),
        ),
        SupportedLocale::Es => (
            "Lascito — Contacto de confianza sin confirmar".to_string(),
            format!("El contacto de confianza {guardian_name} no ha confirmado tras 14 días. Revisa si sus datos siguen actualizados."),
        ),
        SupportedLocale::Zh => (
            "Lascito — 信任联系人未确认".to_string(),
            format!("信任联系人 {guardian_name} 已超过 14 天未确认定期检查，请核实其联系方式是否有效。"),
        ),
        SupportedLocale::De => (
            "Lascito — Vertrauensperson unbestätigt".to_string(),
            format!("Die Vertrauensperson {guardian_name} hat die regelmäßige Prüfung nach 14 Tagen nicht bestätigt."),
        ),
        SupportedLocale::Fr => (
            "Lascito — Personne de confiance non confirmée".to_string(),
            format!("La personne de confiance {guardian_name} n'a pas confirmé après 14 jours. Vérifiez ses coordonnées."),
        ),
        SupportedLocale::Pt => (
            "Lascito — Contato de confiança não confirmado".to_string(),
            format!("O contato de confiança {guardian_name} não confirmou após 14 dias. Verifique se os dados estão atualizados."),
        ),
        SupportedLocale::Ja => (
            "Lascito — 信頼できる連絡先が未確認".to_string(),
            format!("信頼できる連絡先 {guardian_name} さんから14日以上確認がありません。連絡先をご確認ください。"),
        ),
    }
}

pub fn guardian_telegram_message(
    locale: &str,
    guardian_name: &str,
    owner_name: &str,
    link: &str,
) -> String {
    match SupportedLocale::parse_or_default(locale) {
        SupportedLocale::It => format!("Lascito — Ciao {guardian_name}, {owner_name} non ha confermato di recente. Se sta bene, puoi mettere in pausa la consegna qui:\n{link}"),
        SupportedLocale::En => format!("Lascito — Hello {guardian_name}, {owner_name} has not checked in recently. If they are safe, you can pause delivery here:\n{link}"),
        SupportedLocale::Es => format!("Lascito — Hola {guardian_name}, {owner_name} no ha confirmado recientemente. Si está bien, puedes pausar la entrega aquí:\n{link}"),
        SupportedLocale::Zh => format!("Lascito — 你好 {guardian_name}，{owner_name} 最近未进行确认。如果对方平安，可在此暂停交付：\n{link}"),
        SupportedLocale::De => format!("Lascito — Hallo {guardian_name}, {owner_name} hat sich kürzlich nicht zurückgemeldet. Wenn alles in Ordnung ist, kannst du die Zustellung hier pausieren:\n{link}"),
        SupportedLocale::Fr => format!("Lascito — Bonjour {guardian_name}, {owner_name} n'a pas confirmé récemment. Si tout va bien, vous pouvez suspendre la livraison ici :\n{link}"),
        SupportedLocale::Pt => format!("Lascito — Olá {guardian_name}, {owner_name} não confirmou recentemente. Se estiver tudo bem, você pode pausar a entrega aqui:\n{link}"),
        SupportedLocale::Ja => format!("Lascito — {guardian_name}さん、{owner_name}さんの最近の確認がありません。無事であればこちらから配信を一時停止できます：\n{link}"),
    }
}

pub fn guardian_owner_alert(locale: &str, guardian_name: &str) -> (String, String) {
    match SupportedLocale::parse_or_default(locale) {
        SupportedLocale::It => (
            "Lascito — Contatto fidato avvisato".to_string(),
            format!("È stato inviato un avviso di verifica al contatto fidato {guardian_name}."),
        ),
        SupportedLocale::En => (
            "Lascito — Trusted contact notified".to_string(),
            format!("A check-in verification alert was sent to trusted contact {guardian_name}."),
        ),
        SupportedLocale::Es => (
            "Lascito — Contacto de confianza notificado".to_string(),
            format!("Se envió un aviso de verificación al contacto de confianza {guardian_name}."),
        ),
        SupportedLocale::Zh => (
            "Lascito — 已通知信任联系人".to_string(),
            format!("已向信任联系人 {guardian_name} 发送核实提醒。"),
        ),
        SupportedLocale::De => (
            "Lascito — Vertrauensperson benachrichtigt".to_string(),
            format!("Eine Prüfbenachrichtigung wurde an {guardian_name} gesendet."),
        ),
        SupportedLocale::Fr => (
            "Lascito — Personne de confiance informée".to_string(),
            format!("Une alerte de vérification a été envoyée à {guardian_name}."),
        ),
        SupportedLocale::Pt => (
            "Lascito — Contato de confiança notificado".to_string(),
            format!("Um aviso de verificação foi enviado para {guardian_name}."),
        ),
        SupportedLocale::Ja => (
            "Lascito — 信頼できる連絡先に通知しました".to_string(),
            format!("信頼できる連絡先 {guardian_name} さんに確認通知を送信しました。"),
        ),
    }
}

pub fn locked_complete_message(locale: &str) -> (String, String) {
    match SupportedLocale::parse_or_default(locale) {
        SupportedLocale::It => (
            "Lascito — Consegna avviata e archivio bloccato".to_string(),
            "Tutte le buste attive sono state accodate per la consegna. L’archivio è ora in sola lettura.".to_string(),
        ),
        SupportedLocale::En => (
            "Lascito — Delivery queued and vault locked".to_string(),
            "All active envelopes have been queued for delivery. The vault is now read-only.".to_string(),
        ),
        SupportedLocale::Es => (
            "Lascito — Entrega en cola y archivo bloqueado".to_string(),
            "Todos los sobres activos se han puesto en cola para entrega. El archivo está en modo de solo lectura.".to_string(),
        ),
        SupportedLocale::Zh => (
            "Lascito — 已开始交付并锁定保管库".to_string(),
            "所有活跃信封已加入交付队列，保管库现已进入只读模式。".to_string(),
        ),
        SupportedLocale::De => (
            "Lascito — Zustellung gestartet und Tresor gesperrt".to_string(),
            "Alle aktiven Umschläge wurden für die Zustellung eingereiht. Der Tresor ist jetzt schreibgeschützt.".to_string(),
        ),
        SupportedLocale::Fr => (
            "Lascito — Livraison lancée et coffre verrouillé".to_string(),
            "Toutes les enveloppes actives ont été mises en file d'attente. Le coffre est désormais en lecture seule.".to_string(),
        ),
        SupportedLocale::Pt => (
            "Lascito — Entrega iniciada e cofre bloqueado".to_string(),
            "Todos os envelopes ativos foram colocados na fila de entrega. O cofre agora está em modo somente leitura.".to_string(),
        ),
        SupportedLocale::Ja => (
            "Lascito — 配信を開始し保管庫をロックしました".to_string(),
            "すべての有効な封筒が配信キューに登録されました。保管庫は現在読み取り専用です。".to_string(),
        ),
    }
}

pub fn simulation_no_recipients_msg(locale: &str) -> (&'static str, &'static str) {
    match SupportedLocale::parse_or_default(locale) {
        SupportedLocale::It => (
            "Anteprima consegna buste",
            "Fase di consegna simulata raggiunta (nessun destinatario attivo ancora configurato).",
        ),
        SupportedLocale::En => (
            "Envelope delivery preview",
            "Simulated delivery stage reached (no active recipients configured yet).",
        ),
        SupportedLocale::Es => (
            "Vista previa de entrega de sobres",
            "Se alcanzó la etapa de entrega simulada (aún no hay destinatarios activos).",
        ),
        SupportedLocale::Zh => ("信封交付预览", "已到达模拟交付阶段（尚未配置活跃收件人）。"),
        SupportedLocale::De => (
            "Vorschau der Umschlagzustellung",
            "Simulierte Zustellphase erreicht (noch keine aktiven Empfänger konfiguriert).",
        ),
        SupportedLocale::Fr => (
            "Aperçu de livraison des enveloppes",
            "Étape de livraison simulée atteinte (aucun destinataire actif configuré).",
        ),
        SupportedLocale::Pt => (
            "Prévia de entrega de envelopes",
            "Etapa de entrega simulada atingida (nenhum destinatário ativo configurado).",
        ),
        SupportedLocale::Ja => (
            "封筒配信プレビュー",
            "シミュレーション配信段階に到達しました（有効な受取人が未登録です）。",
        ),
    }
}

pub fn simulation_complete_msg(locale: &str) -> (&'static str, &'static str) {
    match SupportedLocale::parse_or_default(locale) {
        SupportedLocale::It => ("Simulazione completata", "In un’esecuzione reale, Lascito ora blocca l’archivio in sola lettura. Lo stato reale NON è stato modificato."),
        SupportedLocale::En => ("Simulation complete", "In a live run, Lascito now locks the vault in read-only mode. Live state was NOT modified."),
        SupportedLocale::Es => ("Simulación completada", "En una ejecución real, Lascito bloquea ahora el archivo en solo lectura. El estado real NO se modificó."),
        SupportedLocale::Zh => ("模拟完成", "在真实运行中，Lascito 此时会将保管库锁定为只读模式。真实状态未被修改。"),
        SupportedLocale::De => ("Simulation abgeschlossen", "Im Echtbetrieb sperrt Lascito den Tresor nun schreibgeschützt. Der Live-Status wurde NICHT geändert."),
        SupportedLocale::Fr => ("Simulation terminée", "En exécution réelle, Lascito verrouille désormais le coffre en lecture seule. L'état réel n'a PAS été modifié."),
        SupportedLocale::Pt => ("Simulação concluída", "Em execução real, o Lascito agora bloqueia o cofre em somente leitura. O estado real NÃO foi alterado."),
        SupportedLocale::Ja => ("シミュレーション完了", "実際の実行では、この時点で保管庫が読み取り専用でロックされます。本番状態は変更されていません。"),
    }
}

pub fn emergency_kit_readme(locale: &str, owner_name: &str, generated_at: &str) -> String {
    let en = format!(
        "LASCITO OFFLINE EMERGENCY USB KIT\n\
         =================================\n\
         Owner: {owner_name}\n\
         Generated (UTC): {generated_at}\n\n\
         HOW TO RECOVER OFFLINE (NO SERVER, NO INTERNET REQUIRED):\n\
         1. Extract this entire ZIP archive into a folder on a trusted computer.\n\
         2. Open `decrypt.html` in any modern browser (Chrome, Firefox, Safari, Edge).\n\
         3. Select the extracted folder (or `manifest.json` + the `blobs/` files).\n\
         4. Choose a recipient and enter the required unlock secret:\n\
            - Simple envelopes (Tier 1): enter the Kit Passphrase chosen during export.\n\
            - Two-part key (Tier 2): enter Part A + Part B (or Kit Passphrase for Part A + Part B).\n\
            - Secret phrase (Tier 3a): enter the recipient's secret phrase.\n\
            - Personal invite (Tier 3b X-Wing): enter the recipient's personal key or recovery phrase.\n\
            - Shared threshold (Tier 4 Shamir): enter at least K of N share cards.\n\n\
         SECURITY NOTE:\n\
         - The server master.key is NEVER included in this archive.\n\
         - Keep this USB drive in a physically secure place and keep the Kit Passphrase separate.\n"
    );

    let loc = SupportedLocale::parse_or_default(locale);
    if loc == SupportedLocale::En {
        return en;
    }

    let localized = match loc {
        SupportedLocale::It => format!(
            "KIT D'EMERGENZA OFFLINE USB — LASCITO\n\
             =====================================\n\
             Proprietario: {owner_name}\n\
             Generato (UTC): {generated_at}\n\n\
             COME APRIRE I CONTENUTI OFFLINE (SENZA SERVER E SENZA INTERNET):\n\
             1. Estrai l'intero archivio ZIP in una cartella su un computer fidato.\n\
             2. Apri `decrypt.html` con un browser moderno (Chrome, Firefox, Safari, Edge).\n\
             3. Seleziona la cartella estratta (oppure `manifest.json` + i file in `blobs/`).\n\
             4. Scegli un destinatario e inserisci il segreto richiesto:\n\
                - Buste semplici (Tier 1): inserisci la passphrase del kit scelta all'export.\n\
                - Doppia chiave (Tier 2): inserisci Parte A + Parte B (o passphrase kit + Parte B).\n\
                - Frase segreta (Tier 3a): inserisci la frase segreta del destinatario.\n\
                - Invito personale (Tier 3b X-Wing): inserisci la chiave personale o frase di recupero.\n\
                - Soglia condivisa (Tier 4 Shamir): inserisci almeno K quote su N.\n\n\
             SICUREZZA:\n\
             - Il file master.key del server NON è mai incluso in questo archivio.\n\
             - Conserva questa chiavetta in luogo sicuro e la passphrase del kit separatamente.\n"
        ),
        SupportedLocale::Es => format!(
            "KIT DE EMERGENCIA OFFLINE USB — LASCITO\n\
             Propietario: {owner_name} | Generado (UTC): {generated_at}\n\
             1. Extrae este ZIP en una carpeta. 2. Abre `decrypt.html` en tu navegador.\n\
             3. Selecciona la carpeta extraída (`manifest.json` + `blobs/`).\n\
             4. Elige un destinatario e introduce su clave o la frase del kit.\n\
             Nota: `master.key` nunca se incluye en este archivo.\n"
        ),
        SupportedLocale::Zh => format!(
            "LASCITO 离线紧急 USB 恢复包\n\
             所有者: {owner_name} | 生成时间 (UTC): {generated_at}\n\
             1. 解压整个 ZIP 压缩包。2. 用现代浏览器打开 `decrypt.html`。\n\
             3. 选择解压后的文件夹（或 `manifest.json` 与 `blobs/` 文件）。\n\
             4. 选择收件人并输入对应的解锁密钥或恢复包口令。\n\
             安全提示：服务器 `master.key` 绝不会包含在此压缩包中。\n"
        ),
        SupportedLocale::De => format!(
            "LASCITO OFFLINE-NOTFALL-USB-KIT\n\
             Inhaber: {owner_name} | Erstellt (UTC): {generated_at}\n\
             1. ZIP vollständig entpacken. 2. `decrypt.html` im Browser öffnen.\n\
             3. Entpackten Ordner (`manifest.json` + `blobs/`) auswählen.\n\
             4. Empfänger wählen und Schlüssel oder Kit-Passphrase eingeben.\n\
             Hinweis: `master.key` ist niemals enthalten.\n"
        ),
        SupportedLocale::Fr => format!(
            "KIT D'URGENCE HORS LIGNE USB — LASCITO\n\
             Propriétaire : {owner_name} | Généré (UTC) : {generated_at}\n\
             1. Extrayez tout le ZIP. 2. Ouvrez `decrypt.html` dans votre navigateur.\n\
             3. Sélectionnez le dossier extrait (`manifest.json` + `blobs/`).\n\
             4. Choisissez un destinataire et saisissez le secret requis.\n\
             Sécurité : `master.key` n'est jamais inclus dans cette archive.\n"
        ),
        SupportedLocale::Pt => format!(
            "KIT DE EMERGÊNCIA OFFLINE USB — LASCITO\n\
             Proprietário: {owner_name} | Gerado (UTC): {generated_at}\n\
             1. Extraia todo o ZIP. 2. Abra `decrypt.html` no navegador.\n\
             3. Selecione a pasta extraída (`manifest.json` + `blobs/`).\n\
             4. Escolha um destinatário e informe a chave ou frase do kit.\n\
             Segurança: `master.key` nunca é incluído neste arquivo.\n"
        ),
        SupportedLocale::Ja => format!(
            "LASCITO オフライン緊急 USB キット\n\
             所有者: {owner_name} | 作成日時 (UTC): {generated_at}\n\
             1. ZIP 全体を展開します。2. ブラウザで `decrypt.html` を開きます。\n\
             3. 展開したフォルダ（または `manifest.json` と `blobs/`）を選択します。\n\
             4. 受取人を選び、必要なパスフレーズまたはキーを入力します。\n\
             セキュリティ: サーバーの `master.key` は含まれていません。\n"
        ),
        SupportedLocale::En => unreachable!(),
    };

    format!("{localized}\n\n---\n\n{en}")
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

    #[test]
    fn renders_all_templates_in_all_8_locales() {
        let content = Tier1EmailContent {
            intro_message: Some("Intro".into()),
            blocks: vec![],
            include_portal_link: true,
            is_email_direct_mode: false,
        };
        for loc in SupportedLocale::ALL {
            let code = loc.as_str();
            let lang_attr = format!(r#"<html lang="{code}">"#);

            let r1 = render_reminder_email(code, "Alex", 1, 3, "https://v.example/checkin/t");
            assert!(r1.html.contains(&lang_attr) && !r1.subject.is_empty() && !r1.text.is_empty());

            let r2 = render_grace_email(code, "Alex", "https://v.example/checkin/t");
            assert!(r2.html.contains(&lang_attr) && !r2.subject.is_empty() && !r2.text.is_empty());

            let r3 = render_guardian_email(code, "Sam", "Alex", "https://v.example/g/t");
            assert!(r3.html.contains(&lang_attr) && !r3.subject.is_empty() && !r3.text.is_empty());

            let r4 = render_recipient_email(
                code,
                "Mia",
                "Alex",
                "https://v.example/p/t",
                &content,
                true,
            );
            assert!(r4.html.contains(&lang_attr) && !r4.subject.is_empty() && !r4.text.is_empty());

            let r5 = render_smtp_test_email(code);
            assert!(r5.html.contains(&lang_attr) && !r5.subject.is_empty() && !r5.text.is_empty());

            assert!(!checkin_button_label(code).is_empty());
            assert!(!telegram_test_message(code).is_empty());
            assert!(!telegram_checkin_confirmed(code).is_empty());
            assert!(!telegram_checkin_toast(code).is_empty());
            assert!(
                !telegram_checkin_confirmed_with_next(code, Some("2027-01-15 12:00 UTC"))
                    .is_empty()
            );
            assert!(
                !telegram_status_message(code, "ARMED", None, None, Some("2027-01-10")).is_empty()
            );
            assert!(!telegram_start_message(code, "ok").is_empty());
            assert!(!emergency_kit_readme(code, "Alex", "2026-12-28").is_empty());
            let r6 = render_guardian_confirm_email(code, "Sam", "Alex", "https://v.example/g/t");
            assert!(r6.html.contains(&lang_attr) && !r6.subject.is_empty() && !r6.text.is_empty());
            assert!(!guardian_confirm_telegram_message(
                code,
                "Sam",
                "Alex",
                "https://v.example/g/t"
            )
            .is_empty());
            let (ut, ub) = guardian_unconfirmed_owner_alert(code, "Sam");
            assert!(!ut.is_empty() && !ub.is_empty());
        }
    }

    #[test]
    fn html_emails_use_organic_palette_without_legacy_colors() {
        let content = Tier1EmailContent {
            intro_message: Some("Intro".into()),
            blocks: vec![DirectEmailBlock::Letter {
                title: "Lettera".into(),
                markdown: "Ciao".into(),
            }],
            include_portal_link: true,
            is_email_direct_mode: true,
        };
        let samples = [
            render_reminder_email("it", "Alex", 1, 3, "https://v.example/checkin/t"),
            render_grace_email("it", "Alex", "https://v.example/checkin/t"),
            render_guardian_email("it", "Sam", "Alex", "https://v.example/g/t"),
            render_guardian_confirm_email("it", "Sam", "Alex", "https://v.example/g/t"),
            render_recipient_email("it", "Mia", "Alex", "https://v.example/p/t", &content, true),
            render_smtp_test_email("it"),
        ];
        let legacy = ["#265367", "#225468", "#1b6546", "#1b6847", "#9c2b2c"];
        for email in &samples {
            assert!(email.html.contains("#f6f3ea"));
            assert!(email.html.contains("#586534"));
            for old in legacy {
                assert!(!email.html.contains(old), "found legacy color {old}");
            }
        }
        assert!(samples[1].html.contains("#9c3f35"));
    }
}
