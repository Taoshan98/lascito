import type { EnvelopeTemplate } from './types';

export const deTemplates: EnvelopeTemplate[] = [
  {
    id: 'bank_finance',
    category: 'finance',
    title: 'Bankkonten & Finanzen',
    summary: 'Banken, Karten, Geldanlagen, Versicherungen und Steuerberater.',
    markdown: `# Bankkonten & Finanzen

> [!IMPORTANT]
> Aktualisiere diese Liste regelmäßig. Hinterlege keine vollständigen PINs bei einfacher Schutzstufe.

## Giro- & Sparkonten

| Institut | Kontoart | Inhaber | Zugangsdaten liegen unter |
| --- | --- | --- | --- |
| [Bank] | Girokonto | [Name] | [z. B. Handy-App / Ordner] |
| [Bank] | Sparkonto | [Name] | [Details] |

## Anlagen & Altersvorsorge
- **Depot / Plattform:** [Name] — Referenz: [Nummer]
- **Vorsorge:** [Anbieter] — Vertrag: [Nummer]

## Checkliste
- [ ] Kredit- und Debitkarten prüfen und kündigen
- [ ] Prüfen, ob ein Schließfach bei [Filiale] existiert

## Wichtige Kontakte
- **Steuerberater:** [Name] — [E-Mail / Telefon]
`,
  },
  {
    id: 'devices_cloud',
    category: 'digital',
    title: 'Geräte, Cloud & Passwortmanager',
    summary: 'Zugriff auf Handy, Computer, Hauptkonten und 2FA-Wiederherstellung.',
    markdown: `# Geräte, Cloud & Passwortmanager

## Passwortmanager
- **Dienst:** [Bitwarden / 1Password / KeePass]
- **E-Mail:** [du@beispiel.de]
- **Master-Passwort / Wiederherstellung liegt unter:** [Ort]

## Geräte

| Gerät | Code-Ablageort | Verknüpftes Konto | Hinweise |
| --- | --- | --- | --- |
| Smartphone | [Ort] | [Apple ID / Google] | [Backups] |
| Computer | [Ort] | [Lokales Konto] | [Verschlüsselt?] |

## Checkliste
- [ ] Haupt-E-Mail wiederherstellen ([Anbieter])
- [ ] Fotos und Dokumente aus der Cloud sichern
- [ ] 2FA-Notfallcodes an [Ort] finden
`,
  },
  {
    id: 'subscriptions_utilities',
    category: 'finance',
    title: 'Abos, Nebenkosten & Verträge',
    summary: 'Laufende Hausverträge, kündbare Abos, Domains und Hosting.',
    markdown: `# Abos, Nebenkosten & Verträge

## Versorgung

| Leistung | Anbieter | Kundennummer | Zahlungsart |
| --- | --- | --- | --- |
| Strom | [Anbieter] | [Nr.] | [Lastschrift] |
| Gas | [Anbieter] | [Nr.] | [Lastschrift] |
| Internet | [Anbieter] | [Nr.] | [Hinweise] |

## Zu kündigende Abos
- [ ] Streaming (Video / Musik)
- [ ] Cloud- und Software-Abos
- [ ] Fitnessstudio / Vereine
- [ ] Domains & Hosting bei [Registrar]

> [!TIP]
> Prüfe die Kontoauszüge der letzten 12 Monate auf jährliche Verlängerungen.
`,
  },
  {
    id: 'important_docs',
    category: 'legal',
    title: 'Wichtige Dokumente & Versicherungen',
    summary: 'Ablageorte für Urkunden, Policen und handschriftliches Testament.',
    markdown: `# Wichtige Dokumente & Versicherungen

## Ablage
- **Physischer Ordner:** [z. B. Arbeitszimmer / Tresor]
- **Digitale Kopie:** [z. B. Cloud / NAS]

## Versicherungen

| Art | Gesellschaft | Policennummer | Kontakt |
| --- | --- | --- | --- |
| Leben | [Anbieter] | [Nr.] | [Telefon] |
| Hausrat | [Anbieter] | [Nr.] | [Telefon] |
| Kfz | [Anbieter] | [Nr.] | [Telefon] |

## Rechtliches
- [ ] Ausweis, Reisepass, Krankenkassenkarte
- [ ] Kaufvertrag / Mietvertrag
- [ ] Testament / Notar: [Name und Kontakt]
`,
  },
  {
    id: 'homelab_infra',
    category: 'digital',
    title: 'Home-Lab & Server-Infrastruktur',
    summary: 'Heimserver, Dienste, Backups und geordnetes Herunterfahren.',
    markdown: `# Home-Lab & Server-Infrastruktur

> [!NOTE]
> Wenn niemand diese Server weiterbetreiben möchte, folge der Checkliste zum Export und Abschalten.

## Hardware

| Gerät | Aufgabe | Standort / Zugriff | Backup |
| --- | --- | --- | --- |
| [Router] | Netzwerk | [Standort] | [Hinweise] |
| [Server / NAS] | Speicher & Docker | [IP / SSH] | [Ziel] |

## Wichtige Schritte
- [ ] Fotos und gescannte Dokumente exportieren
- [ ] Externe Backups prüfen ([Festplatte / S3 / B2])
- [ ] Optionale Dienste abschalten und Domains prüfen: [Liste]
`,
  },
  {
    id: 'personal_letter',
    category: 'personal',
    title: 'Persönlicher Brief',
    summary: 'Eine ruhige, ehrliche Vorlage für eine Nachricht an deine Liebsten.',
    markdown: `# Für dich

Liebe/r [Name],

wenn du diese Zeilen liest, kann ich dir das leider nicht mehr persönlich sagen.

Danke vor allem für [Erinnerung oder gemeinsame Zeit].

## Was ich dir mitgeben möchte
- [Ein wichtiger Gedanke]
- [Worauf ich immer stolz war]

## Ein kleiner Wunsch
Pass gut auf dich und die Menschen auf, die dir wichtig sind. Erinnere dich an [einen schönen Moment].

In Liebe,

[Dein Name]
`,
  },
];
