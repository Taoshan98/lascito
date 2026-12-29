/**
 * Modern WebAuthn / Passkeys helper with pure-TS Base64URL fallbacks
 * and safe progressive-enhancement Signal API calls.
 */

export function isValidBase64Url(value: string): boolean {
  return value.length > 0 && /^[A-Za-z0-9_-]+$/.test(value);
}

export function b64urlToArrayBuffer(b64url: string): ArrayBuffer {
  const padded = b64url.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (padded.length % 4)) % 4;
  const bin = atob(padded + '='.repeat(padLen));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out.buffer;
}

export function arrayBufferToB64url(buf: ArrayBuffer | ArrayBufferView): string {
  const bytes =
    buf instanceof ArrayBuffer
      ? new Uint8Array(buf)
      : new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export interface PasskeyCapabilities {
  supported: boolean;
  conditionalMediation: boolean;
  signalApi: boolean;
}

export async function detectPasskeyCapabilities(): Promise<PasskeyCapabilities> {
  if (typeof window === 'undefined' || typeof PublicKeyCredential === 'undefined') {
    return { supported: false, conditionalMediation: false, signalApi: false };
  }
  const pkc = PublicKeyCredential as unknown as {
    getClientCapabilities?: () => Promise<Record<string, boolean>>;
    isConditionalMediationAvailable?: () => Promise<boolean>;
    signalAllAcceptedCredentials?: unknown;
    signalUnknownCredential?: unknown;
  };
  let conditionalMediation = false;
  try {
    if (typeof pkc.getClientCapabilities === 'function') {
      const caps = await pkc.getClientCapabilities();
      conditionalMediation = Boolean(caps.conditionalGet);
    } else if (typeof pkc.isConditionalMediationAvailable === 'function') {
      conditionalMediation = await pkc.isConditionalMediationAvailable();
    }
  } catch {
    conditionalMediation = false;
  }
  const signalApi =
    typeof pkc.signalAllAcceptedCredentials === 'function' ||
    typeof pkc.signalUnknownCredential === 'function';
  return { supported: true, conditionalMediation, signalApi };
}

export function parseCreationOptions(raw: Record<string, unknown>): PublicKeyCredentialCreationOptions {
  const pkc = PublicKeyCredential as unknown as {
    parseCreationOptionsFromJSON?: (o: Record<string, unknown>) => PublicKeyCredentialCreationOptions;
  };
  if (typeof pkc.parseCreationOptionsFromJSON === 'function') {
    return pkc.parseCreationOptionsFromJSON(raw);
  }
  const user = raw.user as Record<string, unknown>;
  const exclude = Array.isArray(raw.excludeCredentials)
    ? (raw.excludeCredentials as Array<Record<string, unknown>>).map((c) => ({
        ...c,
        id: b64urlToArrayBuffer(String(c.id)),
      }))
    : [];
  return {
    ...raw,
    challenge: b64urlToArrayBuffer(String(raw.challenge)),
    user: {
      ...user,
      id: b64urlToArrayBuffer(String(user.id)),
    },
    excludeCredentials: exclude,
  } as unknown as PublicKeyCredentialCreationOptions;
}

export function parseRequestOptions(raw: Record<string, unknown>): PublicKeyCredentialRequestOptions {
  const pkc = PublicKeyCredential as unknown as {
    parseRequestOptionsFromJSON?: (o: Record<string, unknown>) => PublicKeyCredentialRequestOptions;
  };
  if (typeof pkc.parseRequestOptionsFromJSON === 'function') {
    return pkc.parseRequestOptionsFromJSON(raw);
  }
  const allow = Array.isArray(raw.allowCredentials)
    ? (raw.allowCredentials as Array<Record<string, unknown>>).map((c) => ({
        ...c,
        id: b64urlToArrayBuffer(String(c.id)),
      }))
    : undefined;
  return {
    ...raw,
    challenge: b64urlToArrayBuffer(String(raw.challenge)),
    allowCredentials: allow,
  } as unknown as PublicKeyCredentialRequestOptions;
}

export function serializeRegistrationCredential(cred: PublicKeyCredential): Record<string, unknown> {
  const withToJson = cred as unknown as { toJSON?: () => Record<string, unknown> };
  if (typeof withToJson.toJSON === 'function') {
    return withToJson.toJSON();
  }
  const resp = cred.response as AuthenticatorAttestationResponse;
  const transports = typeof resp.getTransports === 'function' ? resp.getTransports() : [];
  return {
    id: cred.id,
    rawId: arrayBufferToB64url(cred.rawId),
    type: cred.type,
    response: {
      attestationObject: arrayBufferToB64url(resp.attestationObject),
      clientDataJSON: arrayBufferToB64url(resp.clientDataJSON),
      transports,
    },
  };
}

export function serializeAuthenticationCredential(cred: PublicKeyCredential): Record<string, unknown> {
  const withToJson = cred as unknown as { toJSON?: () => Record<string, unknown> };
  if (typeof withToJson.toJSON === 'function') {
    return withToJson.toJSON();
  }
  const resp = cred.response as AuthenticatorAssertionResponse;
  return {
    id: cred.id,
    rawId: arrayBufferToB64url(cred.rawId),
    type: cred.type,
    response: {
      authenticatorData: arrayBufferToB64url(resp.authenticatorData),
      clientDataJSON: arrayBufferToB64url(resp.clientDataJSON),
      signature: arrayBufferToB64url(resp.signature),
      userHandle: resp.userHandle ? arrayBufferToB64url(resp.userHandle) : null,
    },
  };
}

/**
 * Notifies authenticators of all currently registered credentials (best-effort Signal API).
 */
export async function signalAllAcceptedCredentials(
  rpId: string,
  userId: string,
  credentialIds: string[],
): Promise<void> {
  if (typeof PublicKeyCredential === 'undefined') return;
  const pkc = PublicKeyCredential as unknown as {
    signalAllAcceptedCredentials?: (opts: {
      rpId: string;
      userId: string;
      allAcceptedCredentialIds: string[];
    }) => Promise<void>;
  };
  if (typeof pkc.signalAllAcceptedCredentials !== 'function') return;
  if (!rpId || !isValidBase64Url(userId)) return;
  const validIds = credentialIds.filter(isValidBase64Url);
  try {
    await pkc.signalAllAcceptedCredentials({
      rpId,
      userId,
      allAcceptedCredentialIds: validIds,
    });
  } catch (err) {
    console.warn('WebAuthn signalAllAcceptedCredentials failed:', err);
  }
}

/**
 * Signals an unknown/deleted credential to authenticators (best-effort Signal API).
 */
export async function signalUnknownCredential(rpId: string, credentialId: string): Promise<void> {
  if (typeof PublicKeyCredential === 'undefined') return;
  const pkc = PublicKeyCredential as unknown as {
    signalUnknownCredential?: (opts: { rpId: string; credentialId: string }) => Promise<void>;
  };
  if (typeof pkc.signalUnknownCredential !== 'function') return;
  if (!rpId || !isValidBase64Url(credentialId)) return;
  try {
    await pkc.signalUnknownCredential({ rpId, credentialId });
  } catch (err) {
    console.warn('WebAuthn signalUnknownCredential failed:', err);
  }
}
