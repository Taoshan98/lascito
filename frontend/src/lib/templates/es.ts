import type { EnvelopeTemplate } from './types';

export const esTemplates: EnvelopeTemplate[] = [
  {
    id: 'bank_finance',
    category: 'finance',
    title: 'Cuentas bancarias y finanzas',
    summary: 'Bancos, tarjetas, inversiones, seguros y contacto del asesor.',
    markdown: `# Cuentas bancarias y finanzas

> [!IMPORTANT]
> Revisa esta lista periódicamente. No incluyas PIN completos si usas un sobre de nivel Simple.

## Cuentas corrientes y ahorros

| Entidad | Tipo de cuenta | Titular | Dónde encontrar el acceso |
| --- | --- | --- | --- |
| [Banco] | Cuenta corriente | [Nombre] | [ej. App móvil / Carpeta] |
| [Banco] | Ahorro | [Nombre] | [Detalles] |

## Inversiones y jubilación
- **Bróker / Plataforma:** [Nombre] — referencia: [ID]
- **Plan de pensiones:** [Nombre] — número: [Código]

## Lista de verificación
- [ ] Revisar y cancelar tarjetas de crédito / débito
- [ ] Comprobar si existe caja de seguridad en [Sucursal]

## Contactos clave
- **Asesor fiscal:** [Nombre] — [Email / Teléfono]
`,
  },
  {
    id: 'devices_cloud',
    category: 'digital',
    title: 'Dispositivos, nube y gestor de contraseñas',
    summary: 'Acceso a móvil, ordenador, cuentas principales y recuperación 2FA.',
    markdown: `# Dispositivos, nube y gestor de contraseñas

## Gestor de contraseñas
- **Servicio:** [Bitwarden / 1Password / KeePass]
- **Correo:** [tu@ejemplo.com]
- **Dónde está la clave maestra / recuperación:** [Ubicación física]

## Dispositivos

| Dispositivo | Ubicación del código | Cuenta vinculada | Notas |
| --- | --- | --- | --- |
| Teléfono | [Ubicación] | [Apple ID / Google] | [Notas] |
| Ordenador | [Ubicación] | [Cuenta local] | [Cifrado?] |

## Recuperación de cuentas
- [ ] Recuperar correo principal ([proveedor])
- [ ] Descargar fotos y documentos de la nube
- [ ] Localizar códigos de respaldo 2FA en [Ubicación]
`,
  },
  {
    id: 'subscriptions_utilities',
    category: 'finance',
    title: 'Suscripciones, suministros y contratos',
    summary: 'Facturas del hogar, servicios recurrentes a cancelar y dominios.',
    markdown: `# Suscripciones, suministros y contratos

## Suministros

| Servicio | Proveedor | Nº contrato | Pago |
| --- | --- | --- | --- |
| Electricidad | [Proveedor] | [ID] | [Domiciliado] |
| Gas | [Proveedor] | [ID] | [Domiciliado] |
| Internet | [Operador] | [ID] | [Notas] |

## Suscripciones a cancelar
- [ ] Streaming de vídeo / música
- [ ] Planes en la nube / software
- [ ] Gimnasio / asociaciones
- [ ] Dominios y hosting en [Registrador]

> [!TIP]
> Revisa los últimos 12 meses de extractos bancarios para detectar renovaciones anuales.
`,
  },
  {
    id: 'important_docs',
    category: 'legal',
    title: 'Documentos importantes y seguros',
    summary: 'Ubicación de escrituras, pólizas y testamento en papel.',
    markdown: `# Documentos importantes y seguros

## Ubicación del archivo
- **Carpeta física:** [ej. Caja fuerte / Estudio]
- **Copia digital:** [ej. Nube / NAS]

## Seguros

| Tipo | Compañía | Nº póliza | Contacto |
| --- | --- | --- | --- |
| Vida | [Compañía] | [Número] | [Teléfono] |
| Hogar | [Compañía] | [Número] | [Teléfono] |
| Vehículo | [Compañía] | [Número] | [Teléfono] |

## Documentos legales
- [ ] DNI, pasaporte y tarjeta sanitaria
- [ ] Escritura / contrato de alquiler
- [ ] Testamento / notario: [Nombre y contacto]
`,
  },
  {
    id: 'homelab_infra',
    category: 'digital',
    title: 'Infraestructura Home-Lab y servidores',
    summary: 'Servidores domésticos, servicios activos, copias de seguridad y apagado.',
    markdown: `# Infraestructura Home-Lab y servidores

> [!NOTE]
> Si nadie va a mantener estos servidores, sigue la lista de apagado ordenado.

## Equipos

| Equipo | Función | Ubicación / Acceso | Copias |
| --- | --- | --- | --- |
| [Router] | Red local | [Ubicación] | [Notas] |
| [Servidor / NAS] | Almacenamiento y Docker | [IP / SSH] | [Destino] |

## Pasos prioritarios
- [ ] Exportar fotos y documentos personales
- [ ] Verificar copias externas ([Disco / S3 / B2])
- [ ] Apagar servicios no esenciales y revisar dominios: [Lista]
`,
  },
  {
    id: 'personal_letter',
    category: 'personal',
    title: 'Carta personal',
    summary: 'Una guía serena para escribir un mensaje a tus seres queridos.',
    markdown: `# Para ti

Querido/a [Nombre],

Si estás leyendo esto, ya no puedo decírtelo en persona.

Primero quiero darte las gracias por [recuerdo o tiempo compartido].

## Lo que quiero que sepas
- [Pensamiento importante]
- [Algo que siempre me hizo sentir orgullo]

## Un deseo
Cuida de ti y de las personas que quieres. Cuando pienses en mí, recuerda [momento feliz].

Con todo mi cariño,

[Tu nombre]
`,
  },
];
