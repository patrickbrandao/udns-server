import { addressPart, type AnyText } from "../../untrusted";

/** Address of a zone, or of one of its sections. Reverse zones may have a slash in the name. */
export function zonePath(zone: AnyText, section = ""): string {
  const base = `/zones/${addressPart(zone)}`;
  return section === "" ? base : `${base}/${section}`;
}
