#!/usr/bin/env bun

import fs from "node:fs";
import { parseEnvText, readEnvFileText } from "@trebired/env";
import { FILE_EXTENSION } from "./files/format.js";
import { decryptFile, encryptFile, inspectFile } from "./files/files.js";
import { KEYS_ENV, useKeyRing } from "./keys/env.js";
import { generateKeyEntry } from "./keys/ring.js";
import { cryptoLog } from "./logging.js";
import { CRYPTO_MESSAGES } from "./messages.js";
import type { CryptoErrorCode } from "./errors.js";

type Args = { flags: Map<string, string>; positional: string[] };

const USAGE = [
  "Usage:",
  "  trebired-crypto inspect <file>",
  "  trebired-crypto decrypt <file> [-o <out>] [--env <env file>] [--password-file <file>]",
  "  trebired-crypto encrypt <file> --kind <kind> [-o <out>] [--password-file <file>]",
  "  trebired-crypto keygen",
  "",
].join("\n");

function parseArgs(argv: string[]): Args {
  const flags = new Map<string, string>();
  const positional: string[] = [];
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === "-o" || arg.startsWith("--")) {
      flags.set(arg === "-o" ? "out" : arg.slice(2), argv[index + 1] || "");
      index += 1;
    } else {
      positional.push(arg);
    }
  }
  return { flags, positional };
}

function write(text: string) {
  process.stdout.write(`${text}\n`);
}

class CliStop extends Error {
  constructor(readonly exitCode: number) {
    super("cli-stop");
  }
}

function fail(text: string, code = 1): never {
  if (text) cryptoLog()[code === 2 ? "info" : "fail"]("cli", text);
  throw new CliStop(code);
}

function promptHidden(question: string): Promise<string> {
  return new Promise((resolve) => {
      const input = process.stdin;
      process.stderr.write(question);
      let value = "";
      input.setRawMode?.(true);
      input.resume();
      input.setEncoding("utf8");
      const onData = (key: string) => {
        if (key === "\u0003") process.exit(130);
        if (key !== "\r" && key !== "\n") {
          value = key === "\u007f" ? value.slice(0, -1) : value + key;
          return;
        }
        input.setRawMode?.(false);
        input.pause();
        input.off("data", onData);
        process.stderr.write("\n");
        resolve(value);
      };
      input.on("data", onData);
  });
}

async function readPassword(args: Args, confirm: boolean): Promise<string> {
  const file = args.flags.get("password-file");
  if (file) return fs.readFileSync(file, "utf8").replace(/\r?\n$/u, "");
  if (!process.stdin.isTTY) fail("Give --password-file when stdin is not a terminal.", 2);
  const password = await promptHidden("Password: ");
  if (confirm && (await promptHidden("Repeat password: ")) !== password) fail("The passwords do not match.");
  return password;
}

function messageFor(code: unknown): string {
  return CRYPTO_MESSAGES.en[code as CryptoErrorCode] || String(code);
}

function commandInspect(args: Args) {
  const info = inspectFile(args.positional[1] || "");
  if (!info) fail("Not a readable encrypted file.");
  write(JSON.stringify(info, null, 2));
}

async function commandDecrypt(args: Args) {
  const source = args.positional[1] || fail(USAGE, 2);
  const envFile = args.flags.get("env");
  if (envFile) useKeyRing(parseEnvText(readEnvFileText(envFile, true))[KEYS_ENV] || "");
  const info = inspectFile(source) || fail("Not a readable encrypted file.");
  const password = info.unlock.keyAvailable || !info.unlock.password ? undefined : await readPassword(args, false);
  const stripped = source.endsWith(FILE_EXTENSION) ? source.slice(0, -FILE_EXTENSION.length) : `${source}.out`;
  const outcome = await decryptFile({ password, source, target: args.flags.get("out") || stripped });
  if (!outcome.ok) fail(messageFor(outcome.status_code));
  write(String((outcome.data as { target: string }).target));
}

async function commandEncrypt(args: Args) {
  const source = args.positional[1] || fail(USAGE, 2);
  const kind = args.flags.get("kind") || fail(USAGE, 2);
  const password = await readPassword(args, true);
  const target = args.flags.get("out") || `${source}${FILE_EXTENSION}`;
  const outcome = await encryptFile({ kind, password, source, target });
  if (!outcome.ok) fail(messageFor(outcome.status_code));
  write(target);
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const command = args.positional[0];
  if (command === "inspect") return commandInspect(args);
  if (command === "decrypt") return commandDecrypt(args);
  if (command === "encrypt") return commandEncrypt(args);
  if (command === "keygen") return write(`${KEYS_ENV}=${generateKeyEntry()}`);
  fail(USAGE, 2);
}

try {
  await main();
} catch (error) {
  if (!(error instanceof CliStop)) throw error;
  process.exitCode = error.exitCode;
}
