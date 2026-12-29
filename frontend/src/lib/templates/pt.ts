import type { EnvelopeTemplate } from './types';

export const ptTemplates: EnvelopeTemplate[] = [
  {
    id: 'bank_finance',
    category: 'finance',
    title: 'Contas bancárias e finanças',
    summary: 'Bancos, cartões, investimentos, previdência e contador.',
    markdown: `# Contas bancárias e finanças

> [!IMPORTANT]
> Atualize esta lista regularmente. Evite salvar PINs completos em envelopes de nível Simples.

## Contas correntes e poupança

| Instituição | Tipo de conta | Titular | Onde encontrar os acessos |
| --- | --- | --- | --- |
| [Banco] | Corrente | [Nome] | [ex. App / Pasta] |
| [Banco] | Poupança | [Nome] | [Detalhes] |

## Investimentos e previdência
- **Corretora / Plataforma:** [Nome] — referência: [Código]
- **Previdência:** [Fundo] — contrato: [Número]

## Lista de verificação
- [ ] Conferir e encerrar cartões de crédito / débito
- [ ] Verificar se há cofre em [Agência]

## Contatos-chave
- **Contador:** [Nome] — [E-mail / Telefone]
`,
  },
  {
    id: 'devices_cloud',
    category: 'digital',
    title: 'Dispositivos, nuvem e gerenciador de senhas',
    summary: 'Acesso ao celular, computador, contas principais e recuperação 2FA.',
    markdown: `# Dispositivos, nuvem e gerenciador de senhas

## Gerenciador de senhas
- **Serviço:** [Bitwarden / 1Password / KeePass]
- **E-mail:** [voce@exemplo.com]
- **Onde está a senha mestra / recuperação:** [Local físico]

## Dispositivos

| Dispositivo | Onde está o código | Conta vinculada | Notas |
| --- | --- | --- | --- |
| Celular | [Local] | [Apple ID / Google] | [Backup] |
| Computador | [Local] | [Conta local] | [Criptografado?] |

## Recuperação de contas
- [ ] Recuperar e-mail principal ([provedor])
- [ ] Baixar fotos e documentos da nuvem
- [ ] Localizar códigos reserva 2FA em [Local]
`,
  },
  {
    id: 'subscriptions_utilities',
    category: 'finance',
    title: 'Assinaturas, contas da casa e contratos',
    summary: 'Despesas domésticas, serviços recorrentes a cancelar e domínios.',
    markdown: `# Assinaturas, contas da casa e contratos

## Serviços da casa

| Serviço | Fornecedor | Código cliente | Pagamento |
| --- | --- | --- | --- |
| Energia | [Fornecedor] | [Código] | [Débito automático] |
| Gás | [Fornecedor] | [Código] | [Débito automático] |
| Internet | [Operadora] | [Código] | [Notas] |

## Assinaturas para cancelar
- [ ] Streaming de vídeo / música
- [ ] Planos de nuvem e software
- [ ] Academia / associações
- [ ] Domínios e hospedagem em [Registrador]

> [!TIP]
> Confira os últimos 12 meses de extratos para encontrar renovações anuais esquecidas.
`,
  },
  {
    id: 'important_docs',
    category: 'legal',
    title: 'Documentos importantes e seguros',
    summary: 'Onde encontrar escrituras, apólices de seguro e testamento em papel.',
    markdown: `# Documentos importantes e seguros

## Localização
- **Pasta física:** [ex. Escritório / Cofre]
- **Cópia digital:** [ex. Nuvem / NAS]

## Seguros

| Tipo | Seguradora | Apólice | Contato |
| --- | --- | --- | --- |
| Vida | [Seguradora] | [Número] | [Telefone] |
| Residencial | [Seguradora] | [Número] | [Telefone] |
| Auto | [Seguradora] | [Número] | [Telefone] |

## Documentos legais
- [ ] RG, CPF, passaporte e cartão de saúde
- [ ] Escritura / contrato de aluguel
- [ ] Testamento / cartório: [Nome e contato]
`,
  },
  {
    id: 'homelab_infra',
    category: 'digital',
    title: 'Infraestrutura Home-Lab e servidores',
    summary: 'Servidores domésticos, serviços ativos, backups e desligamento.',
    markdown: `# Infraestrutura Home-Lab e servidores

> [!NOTE]
> Se ninguém for manter esses servidores, siga a checklist de exportação e desligamento seguro.

## Equipamentos

| Equipamento | Função | Local / Acesso | Backup |
| --- | --- | --- | --- |
| [Roteador] | Rede local | [Local] | [Notas] |
| [Servidor / NAS] | Armazenamento e Docker | [IP / SSH] | [Destino] |

## Passos prioritários
- [ ] Exportar fotos e documentos digitalizados
- [ ] Conferir backups externos ([HD / S3 / B2])
- [ ] Desligar serviços opcionais e revisar domínios: [Lista]
`,
  },
  {
    id: 'personal_letter',
    category: 'personal',
    title: 'Carta pessoal',
    summary: 'Um roteiro sereno e sincero para escrever aos seus entes queridos.',
    markdown: `# Para você

Querido(a) [Nome],

Se você está lendo isto, significa que não posso mais dizer pessoalmente.

Primeiro, quero agradecer por [lembrança ou tempo juntos].

## O que eu gostaria que soubesse
- [Um pensamento importante]
- [Algo que sempre me deu orgulho]

## Um desejo
Cuide bem de você e de quem ama. Quando pensar em mim, lembre-se de [momento feliz].

Com todo o meu carinho,

[Seu nome]
`,
  },
];
