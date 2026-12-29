import type { EnvelopeTemplate } from './types';

export const itTemplates: EnvelopeTemplate[] = [
  {
    id: 'bank_finance',
    category: 'finance',
    title: 'Conti bancari e finanze',
    summary: 'Istituti bancari, carte, investimenti, polizze e contatti del commercialista.',
    markdown: `# Conti bancari e finanze

> [!IMPORTANT]
> Aggiorna questo elenco periodicamente. Non inserire PIN completi qui se usi una busta di livello Semplice.

## Conti correnti e depositi

| Istituto | Tipo conto | Intestatario | Note / dove trovare le credenziali |
| --- | --- | --- | --- |
| [Nome banca] | Conto corrente | [Nome] | [es. App telefono / cartella documenti] |
| [Nome banca] | Conto deposito / Risparmio | [Nome] | [Dettagli] |

## Investimenti e pensione
- **Broker / Piattaforma:** [Nome] — riferimento: [Numero conto]
- **Fondo pensione:** [Nome fondo] — posizione: [Codice]

## Carte e addebiti ricorrenti
- [ ] Controllare e chiudere carte di credito / debito
- [ ] Verificare eventuali cassetta di sicurezza presso [Filiale]

## Professionisti di riferimento
- **Commercialista:** [Nome] — [Email / Telefono]
- **Consulente finanziario:** [Nome] — [Email / Telefono]
`,
  },
  {
    id: 'devices_cloud',
    category: 'digital',
    title: 'Dispositivi, Cloud e Password Manager',
    summary: 'Accesso a telefono, computer, account principali e gestore password.',
    markdown: `# Dispositivi, Cloud e Password Manager

## Password Manager
- **Servizio:** [Bitwarden / 1Password / KeePass / altro]
- **Email account:** [email@esempio.it]
- **Dove trovare la master password / chiave di recupero:** [es. Foglio sigillato in cassaforte]

## Dispositivi principali

| Dispositivo | Sblocco / Codice | Account collegato | Note |
| --- | --- | --- | --- |
| Smartphone | [Dove si trova il codice] | [Apple ID / Google] | [Note backup] |
| Computer | [Dove si trova la password] | [Account locale] | [Disco cifrato?] |
| Tablet | [Note] | [Account] | [Note] |

## Checklist recupero account
- [ ] Recuperare email principale ([provider])
- [ ] Scaricare foto e documenti dal cloud ([iCloud / Google Drive / Nextcloud])
- [ ] Verificare codici di recupero 2FA conservati in [Luogo fisico]
- [ ] Gestire profili social (commemorazione o chiusura)
`,
  },
  {
    id: 'subscriptions_utilities',
    category: 'finance',
    title: 'Abbonamenti, utenze e contratti',
    summary: 'Bollette domestiche, servizi ricorrenti da disdire, domini e hosting.',
    markdown: `# Abbonamenti, utenze e contratti

## Utenze domestiche

| Servizio | Fornitore | Codice cliente / POD / PDR | Modalità pagamento |
| --- | --- | --- | --- |
| Luce | [Fornitore] | [Codice POD] | [Addebito diretto] |
| Gas | [Fornitore] | [Codice PDR] | [Addebito diretto] |
| Acqua | [Fornitore] | [Codice] | [Note] |
| Internet / Fibra | [Operatore] | [Codice] | [Note] |

## Abbonamenti ricorrenti da disdire
- [ ] Streaming video / musica ([Netflix, Spotify, ecc.])
- [ ] Servizi cloud / software ([Adobe, Microsoft, Google One, ecc.])
- [ ] Palestra / associazioni / giornali
- [ ] Domini e server registrati presso [Registrar / Provider]

> [!TIP]
> Controlla l’ultimo estratto conto bancario degli ultimi 12 mesi per individuare eventuali rinnovi annuali dimenticati.
`,
  },
  {
    id: 'important_docs',
    category: 'legal',
    title: 'Documenti importanti e assicurazioni',
    summary: 'Dove trovare atti, polizze vita, contratti auto/casa e testamento cartaceo.',
    markdown: `# Documenti importanti e assicurazioni

## Archivio fisico
- **Posizione cartella principale:** [es. Scrivania studio, ripiano in alto / cassaforte]
- **Copia digitale:** [es. Cartella cloud / NAS]

## Polizze e assicurazioni

| Tipo polizza | Compagnia | Numero polizza | Agente / Contatto |
| --- | --- | --- | --- |
| Vita / TCM | [Compagnia] | [Numero] | [Telefono / Email] |
| Casa | [Compagnia] | [Numero] | [Telefono / Email] |
| Auto / Moto | [Compagnia] | [Targa / Numero] | [Telefono / Email] |
| Sanitaria | [Compagnia] | [Numero] | [Telefono / Email] |

## Documenti legali
- [ ] Carta d’identità, passaporto, tessera sanitaria
- [ ] Atto di proprietà / contratto di affitto
- [ ] Testamento olografo / notaio: [Nome notaio e contatto]
- [ ] Libretti veicoli e chiavi di riserva
`,
  },
  {
    id: 'homelab_infra',
    category: 'digital',
    title: 'Infrastruttura Home-Lab e server',
    summary: 'Server domestici, accessi, servizi attivi, backup e istruzioni di spegnimento.',
    markdown: `# Infrastruttura Home-Lab e server

> [!NOTE]
> Se nessuno in famiglia vuole mantenere questi servizi, segui la checklist di spegnimento ordinato qui sotto.

## Macchine e rete

| Host / Dispositivo | Ruolo | Accesso / Posizione fisica | Backup |
| --- | --- | --- | --- |
| [Router / Gateway] | Rete locale / Wi-Fi | [Armadietto / Credenziali] | [Note] |
| [Server / NAS] | Storage e servizi Docker | [IP / SSH / Console] | [Posizione backup] |
| [UPS] | Continuità elettrica | [Posizione] | — |

## Servizi critici da preservare (es. foto, documenti)
- [ ] Esportare libreria foto da [Immich / PhotoPrism / cartella]
- [ ] Recuperare archivio documenti da [Paperless / cartella condivisa]
- [ ] Verificare backup off-site su [Disco esterno / S3 / B2]

## Servizi opzionali da spegnere
- [ ] Arrestare i container Docker non essenziali
- [ ] Rinnovare o lasciar scadere i domini: [elenco domini]
- [ ] Revocare accessi VPN / chiavi API esterne
`,
  },
  {
    id: 'personal_letter',
    category: 'personal',
    title: 'Lettera personale',
    summary: 'Una traccia sobria e sincera per scrivere un messaggio ai tuoi cari.',
    markdown: `# Per te

Ciao [Nome],

Se stai leggendo questo messaggio significa che è arrivato il momento in cui non posso più dirtelo di persona.

Voglio prima di tutto dirti grazie per [ricordo, gesto o tempo condiviso].

## Cosa vorrei che tu sapessi
- [Pensiero o ricordo importante]
- [Qualcosa che ti ha sempre reso fiero/a]

## Un piccolo augurio
Prenditi cura di te e delle persone che ami. Quando ripenserai a me, ricordati di [momento felice].

Con tutto il mio affetto,

[Il tuo nome]
`,
  },
];
