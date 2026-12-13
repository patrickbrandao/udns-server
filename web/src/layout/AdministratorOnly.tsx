import { Outlet } from "react-router";
import { useAccount } from "../session/context";
import { NotFoundPage } from "../pages/NotFoundPage";

/**
 * Pages whose routes the API refuses to other accounts. Who types the address sees the same
 * as for one that does not exist.
 */
export function AdministratorOnly() {
  return useAccount().administrator ? <Outlet /> : <NotFoundPage />;
}
