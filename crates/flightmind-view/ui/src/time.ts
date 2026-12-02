/** Two-digit zero-padded number. */
function pad(value: number, width = 2): string {
  return String(value).padStart(width, "0");
}

/**
 * Time of day in seconds as HH:MM:SS. Fractions are dropped. Returns "-" for null or a
 * non-finite value.
 */
export function formatTimeOfDay(seconds: number | null): string {
  if (seconds === null || !Number.isFinite(seconds)) return "-";
  const totalSeconds = Math.floor(seconds);
  const hours = Math.floor(totalSeconds / 3600);
  const minutes = Math.floor((totalSeconds % 3600) / 60);
  const secs = totalSeconds % 60;
  return `${pad(hours)}:${pad(minutes)}:${pad(secs)}`;
}

/**
 * Time of day in seconds as HH:MM:SS.sss. The value is rounded to the nearest millisecond
 * first, so 0.9996 seconds shows as 00:00:01.000. Returns "-" for null or a non-finite value.
 */
export function formatTimeOfDayMillis(seconds: number | null): string {
  if (seconds === null || !Number.isFinite(seconds)) return "-";
  const totalMillis = Math.round(seconds * 1000);
  const hours = Math.floor(totalMillis / 3_600_000);
  const minutes = Math.floor((totalMillis % 3_600_000) / 60_000);
  const secs = Math.floor((totalMillis % 60_000) / 1000);
  const millis = totalMillis % 1000;
  return `${pad(hours)}:${pad(minutes)}:${pad(secs)}.${pad(millis, 3)}`;
}
