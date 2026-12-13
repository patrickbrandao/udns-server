/** Address of a zone, or of one of its sections. Reverse zones may have a slash in the name. */
export function zonePath(zone: string, section = ""): string {
  const base = `/zones/${encodeURIComponent(zone)}`;
  return section === "" ? base : `${base}/${section}`;
}
