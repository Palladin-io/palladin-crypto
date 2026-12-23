import { ACCOUNT_SECRET_BYTES } from './identity-account-secret'
import { concatBytes, decodeUuid, encodeU16, encodeUtf8 } from './vault-v2-bytes'

/**
 * `identity-kdf/v3` `deviceAssistance.browserNonExtractableWrapper`: the
 * Account Secret persists only as AES-256-GCM ciphertext under a
 * non-extractable WebCrypto key kept in IndexedDB. Script in the same origin
 * or malware controlling the browser profile can still use the key; the
 * wrapper keeps the raw secret out of storage dumps and off the backend.
 */
const DATABASE = 'palladin-device'
const STORE = 'account-secrets'
const AAD_MAGIC = encodeUtf8('PLDNID3BW')
const AAD_VERSION = encodeU16(2)
const IV_BYTES = 12

interface StoredAccountSecret {
  accountId: string
  key: CryptoKey
  iv: Uint8Array
  ciphertext: ArrayBuffer
}

export class DeviceWrapperError extends Error {
  readonly code = 'device-wrapper-unavailable'

  constructor() {
    super('device-wrapper-unavailable')
    this.name = 'DeviceWrapperError'
  }
}

function request<T>(operation: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    operation.onsuccess = () => resolve(operation.result)
    operation.onerror = () => reject(operation.error)
  })
}

async function withStore<T>(mode: IDBTransactionMode, action: (store: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const open = indexedDB.open(DATABASE, 1)
  open.onupgradeneeded = () => open.result.createObjectStore(STORE, { keyPath: 'accountId' })
  const database = await request(open)
  try {
    const transaction = database.transaction(STORE, mode)
    const result = request(action(transaction.objectStore(STORE)))
    void result.catch(() => {})
    await new Promise<void>((resolve, reject) => {
      transaction.oncomplete = () => resolve()
      transaction.onerror = () => reject(transaction.error)
      transaction.onabort = () => reject(transaction.error)
    })
    return await result
  } finally {
    database.close()
  }
}

function aad(accountId: string): Uint8Array<ArrayBuffer> {
  return new Uint8Array(concatBytes(AAD_MAGIC, AAD_VERSION, decodeUuid(accountId)))
}

/** Replaces this browser's wrapped Account Secret for `accountId`. */
export async function storeAccountSecretOnDevice(accountId: string, accountSecret: Uint8Array): Promise<void> {
  const record = await wrap(accountId, accountSecret)
  await withStore('readwrite', (store) => store.put(record))
}

/** Explicit removal leaves a denial in the same slot. A manual enrollment replaces it. */
export async function deleteAccountSecretFromDevice(accountId: string): Promise<void> {
  decodeUuid(accountId)
  await withStore('readwrite', store => store.put({ accountId, declined: true }))
}

/** Avoid requesting a transfer for an enrolled or explicitly removed account.
 * The later insert, not this read, arbitrates concurrent writers. */
export async function canInstallSharedAccountSecret(accountId: string): Promise<boolean> {
  decodeUuid(accountId)
  return (await withStore('readonly', store => store.count(accountId))) === 0
}

/** Atomic insert only: neither a competing credential nor an explicit denial can be replaced. */
export async function installSharedAccountSecret(accountId: string, secret: Uint8Array, assertCurrent: () => void, signal: AbortSignal): Promise<void> {
  signal.throwIfAborted()
  assertCurrent()
  const record = await wrap(accountId, secret)
  let transaction: IDBTransaction | undefined
  const cancel = () => {
    try { transaction?.abort() } catch { /* Already committed or aborted. */ }
  }
  try {
    await withStore('readwrite', store => {
      signal.throwIfAborted()
      assertCurrent()
      transaction = store.transaction
      signal.addEventListener('abort', cancel, { once: true })
      const insert = store.add(record)
      // A competing transaction may have held this request in the queue.
      insert.addEventListener('success', () => {
        try { assertCurrent() } catch { cancel() }
      })
      return insert
    })
  } finally {
    signal.removeEventListener('abort', cancel)
  }
}

async function wrap(accountId: string, accountSecret: Uint8Array): Promise<StoredAccountSecret> {
  if (accountSecret.length !== ACCOUNT_SECRET_BYTES) throw new TypeError('Invalid Account Secret length')
  const additionalData = aad(accountId)
  const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES))
  const plaintext = new Uint8Array(accountSecret)
  try {
    const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData }, key, plaintext)
    return { accountId, key, iv, ciphertext }
  } finally {
    plaintext.fill(0)
  }
}

/** Returns the Account Secret, or `null` when this browser holds none for `accountId`. */
export async function loadAccountSecretFromDevice(accountId: string): Promise<Uint8Array | null> {
  const additionalData = aad(accountId)
  const record = await withStore<StoredAccountSecret | undefined>('readonly', (store) => store.get(accountId))
  if (!record || 'declined' in record) return null
  try {
    if (record.accountId !== accountId || record.iv.length !== IV_BYTES) throw new Error()
    const plaintext = new Uint8Array(await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: new Uint8Array(record.iv), additionalData }, record.key, record.ciphertext,
    ))
    if (plaintext.length !== ACCOUNT_SECRET_BYTES) {
      plaintext.fill(0)
      throw new Error()
    }
    return plaintext
  } catch {
    throw new DeviceWrapperError()
  }
}
