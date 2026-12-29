import type { EnvelopeTemplate } from './types';

export const frTemplates: EnvelopeTemplate[] = [
  {
    id: 'bank_finance',
    category: 'finance',
    title: 'Comptes bancaires et finances',
    summary: 'Banques, cartes, placements, retraite et coordonnées du comptable.',
    markdown: `# Comptes bancaires et finances

> [!IMPORTANT]
> Mettez à jour cette note régulièrement. Évitez d’y laisser des codes PIN complets sur un niveau Simple.

## Comptes courants et épargne

| Établissement | Type de compte | Titulaire | Où trouver les accès |
| --- | --- | --- | --- |
| [Banque] | Compte courant | [Nom] | [ex. Application / Dossier] |
| [Banque] | Épargne | [Nom] | [Détails] |

## Placements et retraite
- **Courtier / Plateforme :** [Nom] — référence : [Numéro]
- **Épargne retraite :** [Organisme] — contrat : [Numéro]

## Liste de contrôle
- [ ] Vérifier et résilier les cartes bancaires
- [ ] Vérifier l’existence d’un coffre-fort à [Agence]

## Contacts clés
- **Expert-comptable :** [Nom] — [E-mail / Téléphone]
`,
  },
  {
    id: 'devices_cloud',
    category: 'digital',
    title: 'Appareils, cloud et gestionnaire de mots de passe',
    summary: 'Accès téléphone, ordinateur, comptes principaux et récupération 2FA.',
    markdown: `# Appareils, cloud et gestionnaire de mots de passe

## Gestionnaire de mots de passe
- **Service :** [Bitwarden / 1Password / KeePass]
- **E-mail :** [vous@exemple.fr]
- **Où se trouve le mot de passe maître / clé de récupération :** [Lieu physique]

## Appareils

| Appareil | Emplacement du code | Compte lié | Notes |
| --- | --- | --- | --- |
| Téléphone | [Emplacement] | [Apple ID / Google] | [Sauvegarde] |
| Ordinateur | [Emplacement] | [Compte local] | [Chiffré ?] |

## Liste de récupération
- [ ] Récupérer la boîte e-mail principale ([fournisseur])
- [ ] Exporter les photos et fichiers du cloud
- [ ] Retrouver les codes de secours 2FA à [Emplacement]
`,
  },
  {
    id: 'subscriptions_utilities',
    category: 'finance',
    title: 'Abonnements, factures et contrats',
    summary: 'Énergie, internet, abonnements à résilier, domaines et hébergement.',
    markdown: `# Abonnements, factures et contrats

## Services du foyer

| Service | Fournisseur | N° client | Paiement |
| --- | --- | --- | --- |
| Électricité | [Fournisseur] | [N°] | [Prélèvement] |
| Gaz | [Fournisseur] | [N°] | [Prélèvement] |
| Internet | [Opérateur] | [N°] | [Notes] |

## Abonnements à résilier
- [ ] Streaming vidéo / musique
- [ ] Offres cloud et logiciels
- [ ] Salle de sport / associations
- [ ] Domaines et hébergement chez [Registrar]

> [!TIP]
> Consultez les 12 derniers mois de relevés bancaires pour repérer les renouvellements annuels.
`,
  },
  {
    id: 'important_docs',
    category: 'legal',
    title: 'Documents importants et assurances',
    summary: 'Où trouver actes, contrats d’assurance et testament papier.',
    markdown: `# Documents importants et assurances

## Archivage
- **Classeur physique :** [ex. Bureau / Coffre]
- **Copie numérique :** [ex. Cloud / NAS]

## Assurances

| Type | Compagnie | N° de contrat | Contact |
| --- | --- | --- | --- |
| Vie | [Compagnie] | [N°] | [Téléphone] |
| Habitation | [Compagnie] | [N°] | [Téléphone] |
| Auto | [Compagnie] | [N°] | [Téléphone] |

## Pièces légales
- [ ] Pièce d’identité, passeport, carte vitale
- [ ] Acte de propriété / bail
- [ ] Testament / notaire : [Nom et contact]
`,
  },
  {
    id: 'homelab_infra',
    category: 'digital',
    title: 'Infrastructure Home-Lab et serveurs',
    summary: 'Serveurs domestiques, services actifs, sauvegardes et arrêt propre.',
    markdown: `# Infrastructure Home-Lab et serveurs

> [!NOTE]
> Si personne ne souhaite maintenir ces serveurs, suivez la liste d’arrêt ordonné ci-dessous.

## Matériel

| Appareil | Rôle | Emplacement / Accès | Sauvegarde |
| --- | --- | --- | --- |
| [Routeur] | Réseau local | [Emplacement] | [Notes] |
| [Serveur / NAS] | Stockage & Docker | [IP / SSH] | [Destination] |

## Étapes prioritaires
- [ ] Exporter les photos et documents scannés
- [ ] Vérifier les sauvegardes externes ([Disque / S3 / B2])
- [ ] Arrêter les services non essentiels et trier les domaines : [Liste]
`,
  },
  {
    id: 'personal_letter',
    category: 'personal',
    title: 'Lettre personnelle',
    summary: 'Un point de départ sobre et sincère pour écrire à vos proches.',
    markdown: `# Pour toi

Cher/Chère [Nom],

Si tu lis ces lignes, je ne peux plus te le dire de vive voix.

Je veux avant tout te remercier pour [souvenir ou temps partagé].

## Ce que j’aimerais que tu saches
- [Une pensée importante]
- [Ce qui m’a toujours rendu fier/fière]

## Un souhait
Prends soin de toi et de ceux que tu aimes. En pensant à moi, souviens-toi de [moment heureux].

Avec tout mon amour,

[Ton prénom]
`,
  },
];
