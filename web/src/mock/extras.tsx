import type { Extras } from "../layout/extras";
import { AccountHint } from "./AccountHint";
import { PrototypeBar, PrototypeLine, PrototypeNotice } from "./PrototypeBar";

/** What the pages show while the data is simulated. It goes away with it. */
export const simulatedExtras: Extras = {
  bar: <PrototypeBar />,
  notice: <PrototypeNotice />,
  review: <PrototypeLine />,
  signIn: <AccountHint />,
  future: true,
};
