import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  PASSKEY_UNSUPPORTED_MESSAGE,
  arrayBufferToBase64url,
  base64urlToBuffer,
  buildCreationOptions,
  buildRequestOptions,
  createPasskey,
  getPasskey,
  isPasskeySupported,
  serializeAuthenticationCredential,
  serializeRegistrationCredential,
} from './webauthn.ts'
import type {
  AuthenticationCredentialLike,
  RegistrationCredentialLike,
} from './webauthn.ts'

function bytes(...values: number[]): ArrayBuffer {
  return new Uint8Array(values).buffer
}

function toBytes(buffer: BufferSource): number[] {
  const view = ArrayBuffer.isView(buffer)
    ? new Uint8Array(buffer.buffer, buffer.byteOffset, buffer.byteLength)
    : new Uint8Array(buffer)
  return Array.from(view)
}

test('base64url round-trips arbitrary bytes, including + and / values', () => {
  const input = bytes(0, 1, 2, 250, 251, 252, 253, 254, 255)
  const encoded = arrayBufferToBase64url(input)
  assert.equal(encoded, 'AAEC-vv8_f7_')
  assert.equal(encoded.includes('+'), false)
  assert.equal(encoded.includes('/'), false)
  assert.equal(encoded.includes('='), false)
  assert.deepEqual(toBytes(base64urlToBuffer(encoded)), toBytes(input))
})

test('base64url decoding accepts padded standard-ish input', () => {
  assert.deepEqual(toBytes(base64urlToBuffer('AAEC-vv8_f7_')), [0, 1, 2, 250, 251, 252, 253, 254, 255])
  // Padding, if present, is tolerated for inputs that need it.
  assert.deepEqual(toBytes(base64urlToBuffer('AQ==')), [1])
  assert.deepEqual(toBytes(base64urlToBuffer('AQI=')), [1, 2])
  assert.deepEqual(toBytes(base64urlToBuffer('AQ')), [1])
  assert.deepEqual(toBytes(base64urlToBuffer('AQI')), [1, 2])
  assert.equal(arrayBufferToBase64url(bytes()), '')
})

test('serializeRegistrationCredential encodes ArrayBuffer fields and includes transports', () => {
  const fake: RegistrationCredentialLike = {
    id: 'cred-id',
    rawId: bytes(1, 2, 3),
    type: 'public-key',
    response: {
      clientDataJSON: bytes(123, 34, 116, 121, 112, 101, 34, 58),
      attestationObject: bytes(0xa3, 0x63, 0x66, 0x6d, 0x74),
      getTransports: () => ['internal', 'hybrid'],
    },
    getClientExtensionResults: () => ({}),
  }
  const serialized = serializeRegistrationCredential(fake)
  assert.deepEqual(serialized, {
    id: 'cred-id',
    rawId: arrayBufferToBase64url(bytes(1, 2, 3)),
    type: 'public-key',
    response: {
      clientDataJSON: arrayBufferToBase64url(bytes(123, 34, 116, 121, 112, 101, 34, 58)),
      attestationObject: arrayBufferToBase64url(bytes(0xa3, 0x63, 0x66, 0x6d, 0x74)),
      transports: ['internal', 'hybrid'],
    },
  })
})

test('serializeRegistrationCredential omits transports without getTransports and keeps non-empty extensions', () => {
  const fake: RegistrationCredentialLike = {
    id: 'cred-2',
    rawId: bytes(9),
    type: 'public-key',
    response: {
      clientDataJSON: bytes(1),
      attestationObject: bytes(2),
    },
    getClientExtensionResults: () => ({ credProps: { rk: true } }),
  }
  const serialized = serializeRegistrationCredential(fake)
  assert.equal(serialized.response.transports, undefined)
  assert.equal('transports' in serialized.response, false)
  assert.deepEqual(serialized.clientExtensionResults, { credProps: { rk: true } })
})

test('serializeRegistrationCredential drops empty extensions and tolerates a throwing getTransports', () => {
  const fake: RegistrationCredentialLike = {
    id: 'cred-3',
    rawId: bytes(4),
    type: 'public-key',
    response: {
      clientDataJSON: bytes(5),
      attestationObject: bytes(6),
      getTransports: () => {
        throw new Error('not supported')
      },
    },
    getClientExtensionResults: () => ({}),
  }
  const serialized = serializeRegistrationCredential(fake)
  assert.equal('clientExtensionResults' in serialized, false)
  assert.equal('transports' in serialized.response, false)
})

test('serializeAuthenticationCredential includes userHandle when present and omits it when null', () => {
  const withHandle: AuthenticationCredentialLike = {
    id: 'cred-id',
    rawId: bytes(7),
    type: 'public-key',
    response: {
      clientDataJSON: bytes(1, 1),
      authenticatorData: bytes(2, 2),
      signature: bytes(3, 3),
      userHandle: bytes(0x75, 0x73, 0x65, 0x72),
    },
    getClientExtensionResults: () => ({}),
  }
  const serialized = serializeAuthenticationCredential(withHandle)
  assert.deepEqual(serialized, {
    id: 'cred-id',
    rawId: arrayBufferToBase64url(bytes(7)),
    type: 'public-key',
    response: {
      clientDataJSON: arrayBufferToBase64url(bytes(1, 1)),
      authenticatorData: arrayBufferToBase64url(bytes(2, 2)),
      signature: arrayBufferToBase64url(bytes(3, 3)),
      userHandle: arrayBufferToBase64url(bytes(0x75, 0x73, 0x65, 0x72)),
    },
  })

  const withoutHandle: AuthenticationCredentialLike = {
    id: 'cred-id',
    rawId: bytes(7),
    type: 'public-key',
    response: {
      clientDataJSON: bytes(1, 1),
      authenticatorData: bytes(2, 2),
      signature: bytes(3, 3),
      userHandle: null,
    },
  }
  const noHandle = serializeAuthenticationCredential(withoutHandle)
  assert.equal('userHandle' in noHandle.response, false)
  assert.equal('clientExtensionResults' in noHandle, false)
})

test('buildCreationOptions decodes challenge, user id and excludeCredentials ids', () => {
  const options = {
    challenge: arrayBufferToBase64url(bytes(10, 11, 12)),
    rp: { name: 'TunnelGate' },
    user: { id: arrayBufferToBase64url(bytes(1, 2)), name: 'alice', displayName: 'Alice' },
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
    excludeCredentials: [{ id: arrayBufferToBase64url(bytes(3, 4)), type: 'public-key', transports: ['internal'] }],
    authenticatorSelection: { residentKey: 'preferred' },
  }
  const publicKey = buildCreationOptions(options)
  assert.deepEqual(toBytes(publicKey.challenge), [10, 11, 12])
  assert.deepEqual(toBytes(publicKey.user.id), [1, 2])
  assert.equal(publicKey.rp.name, 'TunnelGate')
  assert.equal(publicKey.pubKeyCredParams[0]?.alg, -7)
  assert.deepEqual(toBytes(publicKey.excludeCredentials?.[0]?.id ?? new ArrayBuffer(0)), [3, 4])
  assert.equal(publicKey.excludeCredentials?.[0]?.type, 'public-key')
  // The caller's JSON is untouched so it can be reused/retried.
  assert.equal(typeof options.challenge, 'string')
  assert.equal(typeof options.user.id, 'string')
})

test('buildRequestOptions decodes allowCredentials ids and accepts a publicKey wrapper', () => {
  const options = {
    publicKey: {
      challenge: arrayBufferToBase64url(bytes(20, 21)),
      rpId: 'panel.example',
      allowCredentials: [{ id: arrayBufferToBase64url(bytes(5, 6)), type: 'public-key' }],
      userVerification: 'preferred',
    },
  }
  const publicKey = buildRequestOptions(options)
  assert.deepEqual(toBytes(publicKey.challenge), [20, 21])
  assert.equal(publicKey.rpId, 'panel.example')
  assert.deepEqual(toBytes(publicKey.allowCredentials?.[0]?.id ?? new ArrayBuffer(0)), [5, 6])
  assert.equal(publicKey.userVerification, 'preferred')
})

test('buildRequestOptions tolerates absent allowCredentials for discoverable credentials', () => {
  const publicKey = buildRequestOptions({ challenge: arrayBufferToBase64url(bytes(1)), rpId: 'panel.example' })
  assert.equal(publicKey.allowCredentials, undefined)
})

test('build options reject malformed payloads', () => {
  assert.throws(() => buildRequestOptions({ rpId: 'x' }), /challenge/i)
  assert.throws(() => buildRequestOptions(null), /missing/i)
  assert.throws(
    () => buildCreationOptions({ challenge: arrayBufferToBase64url(bytes(1)) }),
    /user/i,
  )
})

test('unsupported environments report clearly instead of throwing at import time', async () => {
  assert.equal(isPasskeySupported(), false)
  await assert.rejects(
    createPasskey({ challenge: 'AA', user: { id: 'AQ' } }),
    (err: unknown) => err instanceof Error && err.message === PASSKEY_UNSUPPORTED_MESSAGE,
  )
  await assert.rejects(
    getPasskey({ challenge: 'AA' }),
    (err: unknown) => err instanceof Error && err.message === PASSKEY_UNSUPPORTED_MESSAGE,
  )
})
