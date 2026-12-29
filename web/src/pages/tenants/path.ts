import { addressPart } from "../../untrusted";

/** Address of a tenant detail page. */
export function tenantPath(slug: string): string {
  return `/tenants/${addressPart(slug)}`;
}
