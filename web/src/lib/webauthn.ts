/**
 * Passkey (WebAuthn) helpers: base64url <-> ArrayBuffer, defensive support checks, and the
 * serialization the backend's py_webauthn parser expects.
 *
 * This module is imported by node tests, so nothing here may touch window/navigator at import
 * time; browser globals are only read inside the functions that need them.
 */
import type {
  SerializedAuthenticationCredential,
  SerializedAuthenticationResponse,
  SerializedRegistrationCredential,
  SerializedRegistrationResponse,
} from './types'

/** Minimal structural view of the registration credential returned by navigator.credentials.create. */
export interface RegistrationCredentialLike {
  id: string
  rawId: ArrayBuffer
  type: string
  response: {
    clientDataJSON: ArrayBuffer
    attestationObject: ArrayBuffer
    getTransports?: () => string[]
  }
  getClientExtensionResults?: () => Record<string, unknown>
  clientExtensionResults?: Record<string, unknown>
}

/** Minimal structural view of the assertion credential returned by navigator.credentials.get. */
export interface AuthenticationCredentialLike {
  id: string
  rawId: ArrayBuffer
  type: string
  response: {
    clientDataJSON: ArrayBuffer
    authenticatorData: ArrayBuffer
    signature: ArrayBuffer
    userHandle?: ArrayBuffer | null
  }
  getClientExtensionResults?: () => Record<string, unknown>
  clientExtensionResults?: Record<string, unknown>
}

export const PASSKEY_UNSUPPORTED_MESSAGE =
  'Passkeys require HTTPS (or localhost) and a modern browser.'

/** Decode a base64url string (with or without padding) into its bytes. */
export function base64urlToBuffer(value: string): ArrayBuffer {
  const normalized = value.replace(/-/gu, '+').replace(/_/gu, '/')
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4)
  const binary = atob(padded)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i)
  // Return a view over the same bytes as an ArrayBuffer (bytes.buffer is ArrayBufferLike).
  return bytes.buffer.slice(0) as ArrayBuffer
}

/** Encode an ArrayBuffer as unpadded base64url, the encoding WebAuthn JSON uses. */
export function arrayBufferToBase64url(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer)
  let binary = ''
  for (let i = 0; i < bytes.length; i += 1) binary += String.fromCharCode(bytes[i] as number)
  return btoa(binary).replace(/\+/gu, '-').replace(/\//gu, '_').replace(/=+$/u, '')
}

/** True when the browser exposes WebAuthn and the page is a secure context. */
export function isPasskeySupported(): boolean {
  if (typeof window === 'undefined' || typeof navigator === 'undefined') return false
  return (
    typeof window.PublicKeyCredential !== 'undefined' &&
    window.isSecureContext === true &&
    typeof navigator.credentials !== 'undefined' &&
    typeof navigator.credentials.create === 'function' &&
    typeof navigator.credentials.get === 'function'
  )
}

function readExtensionResults(credential: {
  getClientExtensionResults?: () => Record<string, unknown>
  clientExtensionResults?: Record<string, unknown>
}): Record<string, unknown> | null {
  let results: Record<string, unknown> | undefined
  try {
    results =
      typeof credential.getClientExtensionResults === 'function'
        ? credential.getClientExtensionResults()
        : credential.clientExtensionResults
  } catch {
    results = undefined
  }
  if (!results || typeof results !== 'object') return null
  return Object.keys(results).length > 0 ? results : null
}

/**
 * Convert a registration credential into the flat JSON the backend parser expects.
 * Transports (when the browser exposes getTransports) live inside response, matching
 * py_webauthn's parse_registration_credential_json.
 */
export function serializeRegistrationCredential(
  credential: RegistrationCredentialLike,
): SerializedRegistrationCredential {
  const response: SerializedRegistrationResponse = {
    clientDataJSON: arrayBufferToBase64url(credential.response.clientDataJSON),
    attestationObject: arrayBufferToBase64url(credential.response.attestationObject),
  }
  if (typeof credential.response.getTransports === 'function') {
    try {
      const transports = credential.response.getTransports()
      if (Array.isArray(transports)) response.transports = transports
    } catch {
      /* getTransports is optional and can throw on some browsers */
    }
  }
  const serialized: SerializedRegistrationCredential = {
    id: credential.id,
    rawId: arrayBufferToBase64url(credential.rawId),
    type: credential.type,
    response,
  }
  const extensions = readExtensionResults(credential)
  if (extensions) serialized.clientExtensionResults = extensions
  return serialized
}

/**
 * Convert an assertion credential into the JSON the backend parser expects.
 * userHandle is only sent when the authenticator returned one (discoverable credentials);
 * py_webauthn accepts a base64url string or null/absent.
 */
export function serializeAuthenticationCredential(
  credential: AuthenticationCredentialLike,
): SerializedAuthenticationCredential {
  const response: SerializedAuthenticationResponse = {
    clientDataJSON: arrayBufferToBase64url(credential.response.clientDataJSON),
    authenticatorData: arrayBufferToBase64url(credential.response.authenticatorData),
    signature: arrayBufferToBase64url(credential.response.signature),
  }
  if (credential.response.userHandle !== null && credential.response.userHandle !== undefined) {
    response.userHandle = arrayBufferToBase64url(credential.response.userHandle)
  }
  const serialized: SerializedAuthenticationCredential = {
    id: credential.id,
    rawId: arrayBufferToBase64url(credential.rawId),
    type: credential.type,
    response,
  }
  const extensions = readExtensionResults(credential)
  if (extensions) serialized.clientExtensionResults = extensions
  return serialized
}

function unwrapPublicKey(optionsJson: unknown): Record<string, unknown> {
  if (!optionsJson || typeof optionsJson !== 'object') {
    throw new Error('Passkey options were missing from the server response.')
  }
  const outer = optionsJson as Record<string, unknown>
  const inner = outer.publicKey
  if (inner && typeof inner === 'object') return inner as Record<string, unknown>
  return outer
}

function decodeChallenge(raw: Record<string, unknown>): ArrayBuffer {
  const challenge = raw.challenge
  if (typeof challenge !== 'string' || challenge.length === 0) {
    throw new Error('Passkey options are missing a challenge.')
  }
  return base64urlToBuffer(challenge)
}

function decodeDescriptors(value: unknown): unknown {
  if (!Array.isArray(value)) return value
  return value.map((entry) => {
    if (!entry || typeof entry !== 'object') return entry
    const descriptor = entry as Record<string, unknown>
    if (typeof descriptor.id !== 'string') return { ...descriptor }
    return { ...descriptor, id: base64urlToBuffer(descriptor.id) }
  })
}

/**
 * Build navigator.credentials.create()'s publicKey options from the server JSON, decoding every
 * base64url field into an ArrayBuffer. Accepts either top-level PublicKeyCredentialCreationOptions
 * fields (what the API returns) or a wrapper with a publicKey property.
 */
export function buildCreationOptions(optionsJson: unknown): PublicKeyCredentialCreationOptions {
  const raw = unwrapPublicKey(optionsJson)
  const publicKey: Record<string, unknown> = {
    ...raw,
    challenge: decodeChallenge(raw),
  }
  if (raw.user && typeof raw.user === 'object') {
    const user = raw.user as Record<string, unknown>
    if (typeof user.id !== 'string' || user.id.length === 0) {
      throw new Error('Passkey options are missing a user handle.')
    }
    publicKey.user = { ...user, id: base64urlToBuffer(user.id) }
  } else {
    throw new Error('Passkey options are missing user information.')
  }
  if (raw.excludeCredentials !== undefined) {
    publicKey.excludeCredentials = decodeDescriptors(raw.excludeCredentials)
  }
  return publicKey as unknown as PublicKeyCredentialCreationOptions
}

/**
 * Build navigator.credentials.get()'s publicKey options from the server JSON. allowCredentials
 * may be absent or empty: that requests a discoverable credential.
 */
export function buildRequestOptions(optionsJson: unknown): PublicKeyCredentialRequestOptions {
  const raw = unwrapPublicKey(optionsJson)
  const publicKey: Record<string, unknown> = {
    ...raw,
    challenge: decodeChallenge(raw),
  }
  if (raw.allowCredentials !== undefined) {
    publicKey.allowCredentials = decodeDescriptors(raw.allowCredentials)
  }
  return publicKey as unknown as PublicKeyCredentialRequestOptions
}

function credentialsContainer(): CredentialsContainer {
  if (!isPasskeySupported()) throw new Error(PASSKEY_UNSUPPORTED_MESSAGE)
  return navigator.credentials
}

/**
 * Run navigator.credentials.create() for the server's registration options and return the
 * serialized credential to send to /api/auth/mfa/passkeys/register/verify.
 */
export async function createPasskey(
  optionsJson: Record<string, unknown>,
  signal?: AbortSignal,
): Promise<SerializedRegistrationCredential> {
  const publicKey = buildCreationOptions(optionsJson)
  let credential: Credential | null
  try {
    credential = await credentialsContainer().create({ publicKey, signal })
  } catch (err) {
    if (err instanceof Error && err.name === 'NotAllowedError') {
      throw new Error('Passkey creation was cancelled or timed out.')
    }
    if (err instanceof Error && err.name === 'InvalidStateError') {
      throw new Error('This device already holds a passkey for this account.')
    }
    if (err instanceof Error && err.name === 'NotSupportedError') {
      throw new Error('This browser or device does not support the requested passkey settings.')
    }
    if (err instanceof Error && err.name === 'SecurityError') {
      throw new Error('Passkeys are only allowed on the panel\'s own HTTPS address.')
    }
    throw err instanceof Error ? err : new Error('Passkey creation failed.')
  }
  if (!credential) throw new Error('Passkey creation returned no credential.')
  return serializeRegistrationCredential(credential as unknown as RegistrationCredentialLike)
}

/**
 * Run navigator.credentials.get() for the server's request options and return the serialized
 * assertion to send to the verify endpoint.
 */
export async function getPasskey(
  optionsJson: Record<string, unknown>,
  signal?: AbortSignal,
): Promise<SerializedAuthenticationCredential> {
  const publicKey = buildRequestOptions(optionsJson)
  let credential: Credential | null
  try {
    credential = await credentialsContainer().get({ publicKey, signal })
  } catch (err) {
    if (err instanceof Error && err.name === 'NotAllowedError') {
      throw new Error('Passkey sign-in was cancelled or timed out.')
    }
    throw err instanceof Error ? err : new Error('Passkey sign-in failed.')
  }
  if (!credential) throw new Error('Passkey sign-in returned no credential.')
  return serializeAuthenticationCredential(credential as unknown as AuthenticationCredentialLike)
}
