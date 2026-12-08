/**
 * The user's signing key: ECDSA P-256 generated in the browser with a NON-EXTRACTABLE private
 * key, kept in IndexedDB (REFERENCE section 8.4). The private key never leaves this browser;
 * only the public JWK is sent to the API. Clearing site data loses the key: register a new one.
 */
const DB = "mandit-console";
const STORE = "signing-keys";

export interface StoredKey {
  userId: string;
  keyId: string;
  privateKey: CryptoKey;
  publicJwk: JsonWebKey;
  createdAt: string;
}

function open(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE, { keyPath: "userId" });
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function run<T>(mode: IDBTransactionMode, fn: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const db = await open();
  try {
    return await new Promise<T>((resolve, reject) => {
      const req = fn(db.transaction(STORE, mode).objectStore(STORE));
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  } finally {
    db.close();
  }
}

export async function generateKeyPair(): Promise<{ privateKey: CryptoKey; publicJwk: JsonWebKey }> {
  const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  return { privateKey: pair.privateKey, publicJwk: { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y } };
}

export function loadKey(userId: string): Promise<StoredKey | undefined> {
  return run("readonly", (s) => s.get(userId) as IDBRequest<StoredKey | undefined>);
}

export async function saveKey(key: StoredKey): Promise<void> {
  await run("readwrite", (s) => s.put(key));
}
