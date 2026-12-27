const isoDate = /^(\d{4})-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$/;

function parseLocalEndOfDay(date: string): string | undefined {
  const match = isoDate.exec(date);
  if (match === null) return undefined;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  if (year < 1000 || year > 9999) return undefined;
  const value = new Date(year, month - 1, day, 23, 59, 59, 0);
  if (
    Number.isNaN(value.getTime()) ||
    value.getFullYear() !== year ||
    value.getMonth() !== month - 1 ||
    value.getDate() !== day
  ) {
    return undefined;
  }
  const iso = value.toISOString();
  return /^\d{4}-/.test(iso) ? iso : undefined;
}

/** Validation error for a date field value, or undefined when empty or a valid 4-digit year date. */
export function expiryError(date: string): string | undefined {
  if (date === "") return undefined;
  return parseLocalEndOfDay(date) === undefined
    ? "Enter a valid date with a 4-digit year (1000–9999)."
    : undefined;
}

/** End of the day typed in a date field, in the time zone of the browser. Null when empty. */
export function endOfDay(date: string): string | null {
  if (date === "") return null;
  const iso = parseLocalEndOfDay(date);
  if (iso === undefined) {
    throw new RangeError("Expiry date must use a 4-digit year (1000–9999).");
  }
  return iso;
}

export const expiryHint = "Optional. It works until the end of this day, in your time zone.";
