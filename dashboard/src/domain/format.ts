// Display formatting (docs/09 section 1): truncated hashes, EIP-55 addresses (display only), local times.
import { getAddress } from "./eip55";

export function shortHash(value: string | null | undefined, head = 6, tail = 4): string {
  if (!value) return "—";
  if (value.length <= head + tail + 2) return value;
  return `${value.slice(0, head)}…${value.slice(-tail)}`;
}

export function displayAddress(value: string | null | undefined): string {
  if (!value) return "—";
  try {
    return getAddress(value);
  } catch {
    return value;
  }
}

export function localTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? iso : date.toLocaleString();
}

export const ID_PATTERN = /^[A-Za-z0-9._-]{1,31}$/;
export const ADDRESS_PATTERN = /^0x[0-9a-fA-F]{40}$/;
export const HASH_PATTERN = /^0x[0-9a-f]{64}$/;
