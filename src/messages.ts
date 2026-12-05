import type { CryptoErrorCode } from "./errors.js";

type CryptoMessages = Record<CryptoErrorCode, string>;

const en: CryptoMessages = {
  "crypto-file-damaged": "The file is damaged or incomplete.",
  "crypto-file-not-encrypted": "The file is not an encrypted file.",
  "crypto-file-unsupported": "The file was made by a newer version and cannot be opened here.",
  "crypto-key-missing": "The key this was encrypted with is not on this installation.",
  "crypto-keys-invalid": "The encryption keys are not valid.",
  "crypto-keys-missing": "No encryption keys are set up.",
  "crypto-kind-mismatch": "The file holds a different kind of data.",
  "crypto-password-required": "Enter the file's password.",
  "crypto-password-too-short": "The password must be at least 8 characters long.",
  "crypto-password-wrong": "The password is wrong.",
  "crypto-token-invalid": "A stored secret is damaged or belongs to another record.",
};

const cs: CryptoMessages = {
  "crypto-file-damaged": "Soubor je poškozený nebo neúplný.",
  "crypto-file-not-encrypted": "Soubor není šifrovaný.",
  "crypto-file-unsupported": "Soubor vytvořila novější verze a zde ho nelze otevřít.",
  "crypto-key-missing": "Klíč, kterým byl soubor zašifrován, na této instalaci není.",
  "crypto-keys-invalid": "Šifrovací klíče nejsou platné.",
  "crypto-keys-missing": "Nejsou nastavené žádné šifrovací klíče.",
  "crypto-kind-mismatch": "Soubor obsahuje jiný druh dat.",
  "crypto-password-required": "Zadejte heslo k souboru.",
  "crypto-password-too-short": "Heslo musí mít alespoň 8 znaků.",
  "crypto-password-wrong": "Heslo je špatné.",
  "crypto-token-invalid": "Uložené tajemství je poškozené nebo patří jinému záznamu.",
};

const CRYPTO_MESSAGES = { cs, en } as const;

export { CRYPTO_MESSAGES };
export type { CryptoMessages };
