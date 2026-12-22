export type EncryptedStorageType = "text" | "object";

/**
 * Storage encryption envelope format:
 * - `"v4"` (recommended): PBKDF2-SHA256 + **AES-256-GCM** AEAD with authenticated header (version, iterations, salt, nonce) and optional encrypted TTL.
 * - `"v3"`: PBKDF2-SHA256 (512-bit derived key split into separate AES & HMAC keys), AES-256-CBC, HMAC-SHA256 over version/iterations/salt/IV/ciphertext, optional encrypted TTL.
 * - `"v2"`: PBKDF2-SHA256 (100k iterations), AES-256-CBC, HMAC-SHA256 over IV + ciphertext.
 * - `"legacy"` (default for backward compatibility): original OpenSSL-style AES-256-CBC passphrase format.
 */
export type EncryptedStorageFormat = "legacy" | "v2" | "v3" | "v4";

export type EncryptedStorageSetOptions = {
  storageFormat?: EncryptedStorageFormat;
  /** PBKDF2 iteration count for `"v3"` / `"v4"` (integer between 10,000 and 1,000,000). Defaults to 100,000. */
  iterations?: number;
  /** Optional time-to-live in milliseconds for `"v3"` / `"v4"`. Expired entries are removed and return `null` on read. */
  ttlMs?: number;
};

export type EncryptedStorageSetEntry = {
  type: EncryptedStorageType;
  key: string;
  data: unknown;
  options?: EncryptedStorageSetOptions;
};

export type EncryptedStorageGetEntry = {
  type: EncryptedStorageType;
  key: string;
};

export function Set_Encrypted_AsyncStorage(
  type: EncryptedStorageType,
  key: string,
  data: unknown,
  encryptionKey: string,
  options?: EncryptedStorageSetOptions
): Promise<boolean | undefined>;

export function Get_Encrypted_AsyncStorage(
  type: "text",
  key: string,
  encryptionKey: string
): Promise<string | null | undefined>;

export function Get_Encrypted_AsyncStorage(
  type: "object",
  key: string,
  encryptionKey: string
): Promise<unknown | null | undefined>;

export function Get_Encrypted_AsyncStorage(
  type: EncryptedStorageType,
  key: string,
  encryptionKey: string
): Promise<string | unknown | null | undefined>;

export function Remove_Encrypted_AsyncStorage(key: string): Promise<void>;

export function Has_Encrypted_AsyncStorage(key: string): Promise<boolean>;

export function Get_Encrypted_Storage_Format(
  key: string
): Promise<EncryptedStorageFormat | null>;

export function Get_All_Encrypted_Keys(): Promise<string[]>;

export function Set_Multiple_Encrypted_AsyncStorage(
  entries: EncryptedStorageSetEntry[],
  encryptionKey: string,
  options?: EncryptedStorageSetOptions
): Promise<boolean>;

export function Get_Multiple_Encrypted_AsyncStorage(
  entries: EncryptedStorageGetEntry[],
  encryptionKey: string
): Promise<Record<string, string | unknown | null | undefined>>;

export function Remove_Multiple_Encrypted_AsyncStorage(
  keys: string[]
): Promise<void>;

export function Migrate_Encrypted_AsyncStorage(
  type: EncryptedStorageType,
  key: string,
  encryptionKey: string,
  options?: EncryptedStorageSetOptions
): Promise<boolean>;

export function Rotate_Encrypted_AsyncStorage_Key(
  type: EncryptedStorageType,
  key: string,
  oldEncryptionKey: string,
  newEncryptionKey: string,
  options?: EncryptedStorageSetOptions
): Promise<boolean>;

export function Clear_Encrypted_AsyncStorage(): Promise<void>;
