// The one form of a JSON text that the relay judges (PROTOCOL.md § 15.1). The relay passes a sender's bytes on, and
// another parser may read an odd text otherwise: of two `aps` keys, one parser keeps the first and another the last.
// So a payload whose content the relay judges, and `OUTER_ALERT` (§ 20), are in ECMAScript's own compact form.

/** No string holds a lone surrogate and no key a U+0000: ECMAScript lets both pass, and another parser may not. */
function readsAlike(value: unknown): boolean {
  // A list and no recursion: a payload can be nested a few thousand levels deep.
  const rest = [value];
  while (rest.length > 0) {
    const v = rest.pop();
    if (typeof v === "string") {
      if (!v.isWellFormed()) return false;
    } else if (typeof v === "object" && v !== null) {
      for (const [k, x] of Object.entries(v)) {
        if (!k.isWellFormed() || k.includes("\u0000")) return false;
        rest.push(x);
      }
    }
  }
  return true;
}

/** Whether `text`, which parses to `value`, is the one text for it. */
export function isCompact(text: string, value: unknown): boolean {
  try {
    return JSON.stringify(value) === text && readsAlike(value);
  } catch {
    // Nested too deep to write. It can't be judged, so it doesn't pass.
    return false;
  }
}

/** A JSON object and not an array, or null. */
export function asObject(value: unknown): Record<string, unknown> | null {
  return typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : null;
}

/** The JSON object that `text` holds, or null. */
export function parseObject(text: string): Record<string, unknown> | null {
  try {
    return asObject(JSON.parse(text));
  } catch {
    return null;
  }
}
