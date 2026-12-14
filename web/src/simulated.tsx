import { setTransport } from "./api/transport";
import { simulatedExtras } from "./mock/extras";
import { simulatedTransport } from "./mock/server";
import { start } from "./start";

// The interface with simulated data, for development and for the tests. vite.config.ts puts this
// entry in the place of main.tsx only in the mode "simulated": the server never delivers it.
setTransport(simulatedTransport);
start(simulatedExtras);
