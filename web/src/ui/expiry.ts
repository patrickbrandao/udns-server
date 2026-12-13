/** End of the day typed in a date field, in the time zone of the browser. Null when empty. */
export function endOfDay(date: string): string | null {
  return date === "" ? null : new Date(`${date}T23:59:59`).toISOString();
}

export const expiryHint = "Optional. It works until the end of this day, in your time zone.";
