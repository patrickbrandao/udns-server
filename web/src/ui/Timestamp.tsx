import { localTime, utcTime } from "./time";

/** An instant in the time zone of the browser, with UTC beside it (specs/011). */
export function Time({ value }: { value: string }) {
  const date = new Date(value);
  return (
    <time dateTime={value} className="time">
      {localTime(date)} <span className="time-utc">({utcTime(date)})</span>
    </time>
  );
}
