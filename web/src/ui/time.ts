function pad(value: number): string {
  return String(value).padStart(2, "0");
}

/** "2026-12-13 10:32:05" in the time zone of the browser. */
export function localTime(date: Date): string {
  return (
    `${String(date.getFullYear())}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ` +
    `${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`
  );
}

/** Both together, as they are shown and as the names of the controls say them (specs/011). */
export function fullTime(date: Date): string {
  return `${localTime(date)} (${utcTime(date)})`;
}

/** The same instant in UTC. The date appears only when it differs from the local one. */
export function utcTime(date: Date): string {
  const [day = "", time = ""] = date.toISOString().slice(0, 19).split("T");
  return localTime(date).startsWith(day) ? `${time} UTC` : `${day} ${time} UTC`;
}
