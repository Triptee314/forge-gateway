import { readFileSync, writeFileSync } from "node:fs";
import { importSPKI, jwtVerify, decodeProtectedHeader, type KeyLike } from "jose";
import { identity, call } from "./grpc.js";

const CACHE_FILE = process.env.KEY_CACHE ?? "keycache.json";

let pems: Record<string, string> = {};
let lastFetch = 0;
try {
  pems = JSON.parse(readFileSync(CACHE_FILE, "utf8")); // survives a restart while Identity is down
} catch {}

// Ask Identity for its public keys. At most once every 5 seconds.
export async function refreshKeys(): Promise<void> {
  if (Date.now() - lastFetch < 5000) return;
  lastFetch = Date.now();
  try {
    const res: any = await call(identity, "GetSigningKeys", {});
    const fresh: Record<string, string> = {};
    for (const k of res.keys) fresh[k.kid] = k.public_key_pem;
    pems = fresh;
    try {
      writeFileSync(CACHE_FILE, JSON.stringify(fresh));
    } catch {}
  } catch (err: any) {
    console.warn("could not fetch signing keys:", err?.details ?? err?.message);
  }
}

export interface Auth {
  sub: string;
  isAdmin: boolean;
  isBot: boolean;
  token: string; // forwarded to the other services
}

// Verify a token's signature and expiry. Returns null if it is not valid.
export async function verifyToken(token: string): Promise<Auth | null> {
  try {
    const kid = decodeProtectedHeader(token).kid ?? "";
    if (!pems[kid]) await refreshKeys(); // maybe Identity rotated its keys
    const pem = pems[kid];
    if (!pem) return null;
    const key: KeyLike = await importSPKI(pem, "RS256");
    const { payload } = await jwtVerify(token, key, { algorithms: ["RS256"] });
    if (!payload.sub) return null;
    return {
      sub: payload.sub,
      isAdmin: payload.is_admin === true,
      isBot: payload.is_bot === true,
      token,
    };
  } catch {
    return null;
  }
}