import type { EnvelopeTemplate } from './types';

export const enTemplates: EnvelopeTemplate[] = [
  {
    id: 'bank_finance',
    category: 'finance',
    title: 'Bank accounts & finances',
    summary: 'Banks, cards, investments, pension funds, and accountant contacts.',
    markdown: `# Bank accounts & finances

> [!IMPORTANT]
> Review and update this note regularly. Avoid putting full PINs here if you use a Simple-tier envelope.

## Checking & savings accounts

| Institution | Account type | Holder | Where to find credentials |
| --- | --- | --- | --- |
| [Bank name] | Checking | [Name] | [e.g. Phone app / Documents folder] |
| [Bank name] | Savings | [Name] | [Details] |

## Investments & retirement
- **Broker / Platform:** [Name] — account reference: [ID]
- **Pension / Retirement:** [Fund name] — policy: [Number]

## Cards & follow-up checklist
- [ ] Review and close credit / debit cards
- [ ] Check whether a safe deposit box exists at [Branch]

## Key contacts
- **Accountant:** [Name] — [Email / Phone]
- **Financial advisor:** [Name] — [Email / Phone]
`,
  },
  {
    id: 'devices_cloud',
    category: 'digital',
    title: 'Devices, cloud & password manager',
    summary: 'Phone and computer access, primary accounts, and password manager recovery.',
    markdown: `# Devices, cloud & password manager

## Password manager
- **Service:** [Bitwarden / 1Password / KeePass / other]
- **Account email:** [you@example.com]
- **Where the master password / recovery key is stored:** [e.g. Sealed envelope in safe]

## Primary devices

| Device | Unlock code location | Linked account | Notes |
| --- | --- | --- | --- |
| Phone | [Physical location] | [Apple ID / Google] | [Backup info] |
| Computer | [Physical location] | [Local account] | [Disk encryption?] |
| Tablet | [Notes] | [Account] | [Notes] |

## Account recovery checklist
- [ ] Recover primary email ([provider])
- [ ] Export photos and files from cloud ([iCloud / Google Drive / Nextcloud])
- [ ] Locate 2FA backup codes stored at [Location]
- [ ] Memorialize or close social accounts
`,
  },
  {
    id: 'subscriptions_utilities',
    category: 'finance',
    title: 'Subscriptions, utilities & contracts',
    summary: 'Household bills, recurring services to cancel, domains, and hosting.',
    markdown: `# Subscriptions, utilities & contracts

## Household utilities

| Service | Provider | Customer ID / Meter | Payment method |
| --- | --- | --- | --- |
| Electricity | [Provider] | [ID] | [Auto-debit] |
| Gas | [Provider] | [ID] | [Auto-debit] |
| Water | [Provider] | [ID] | [Notes] |
| Internet / Fiber | [ISP] | [ID] | [Notes] |

## Recurring subscriptions to cancel
- [ ] Streaming video / music ([Netflix, Spotify, etc.])
- [ ] Cloud & software plans ([Adobe, Microsoft, Google One, etc.])
- [ ] Gym / clubs / news
- [ ] Domains & hosting registered at [Registrar / Provider]

> [!TIP]
> Check the last 12 months of bank statements to catch forgotten annual renewals.
`,
  },
  {
    id: 'important_docs',
    category: 'legal',
    title: 'Important documents & insurance',
    summary: 'Where to find legal deeds, life/home/auto policies, and paper wills.',
    markdown: `# Important documents & insurance

## Archive locations
- **Physical binder:** [e.g. Study desk, top shelf / safe]
- **Digital copy:** [e.g. Cloud folder / NAS]

## Insurance policies

| Policy type | Provider | Policy number | Agent / Contact |
| --- | --- | --- | --- |
| Life | [Provider] | [Number] | [Phone / Email] |
| Home | [Provider] | [Number] | [Phone / Email] |
| Auto / Moto | [Provider] | [Plate / Number] | [Phone / Email] |
| Health | [Provider] | [Number] | [Phone / Email] |

## Legal documents
- [ ] ID card, passport, health insurance card
- [ ] Property deed / lease agreement
- [ ] Written will / notary contact: [Notary name & phone]
- [ ] Vehicle registration titles & spare keys
`,
  },
  {
    id: 'homelab_infra',
    category: 'digital',
    title: 'Home-lab & server infrastructure',
    summary: 'Home servers, access notes, active services, backups, and shutdown guide.',
    markdown: `# Home-lab & server infrastructure

> [!NOTE]
> If nobody in the family plans to maintain these servers, follow the shutdown checklist below.

## Hardware & network

| Host / Device | Role | Physical location / Access | Backups |
| --- | --- | --- | --- |
| [Router / Gateway] | LAN / Wi-Fi | [Closet / Credentials] | [Notes] |
| [Server / NAS] | Storage & Docker services | [IP / SSH / Console] | [Backup target] |
| [UPS] | Battery backup | [Location] | — |

## Critical data to export first
- [ ] Export photo library from [Immich / PhotoPrism / folder]
- [ ] Retrieve scanned documents from [Paperless / shared folder]
- [ ] Verify off-site backups on [External drive / S3 / B2]

## Optional services to retire
- [ ] Stop non-essential Docker stacks
- [ ] Renew or let expire domains: [domain list]
- [ ] Revoke VPN peers & external API tokens
`,
  },
  {
    id: 'personal_letter',
    category: 'personal',
    title: 'Personal letter',
    summary: 'A calm, heartfelt starting outline for a message to your loved ones.',
    markdown: `# For you

Dear [Name],

If you are reading this letter, it means I can no longer say these words to you in person.

First, I want to thank you for [memory, kindness, or time spent together].

## What I want you to know
- [An important thought or memory]
- [Something that always made me proud]

## A small wish
Take care of yourself and the people you love. Whenever you think of me, remember [a happy moment].

With all my love,

[Your name]
`,
  },
];
