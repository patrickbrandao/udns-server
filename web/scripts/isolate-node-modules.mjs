// Marks node_modules as a separate Go module, so that `go list ./...`, `go vet ./...` and
// `go test ./...` at the repository root skip Go files shipped inside npm packages
// (such as flatted, a dependency of ESLint).
import { existsSync, writeFileSync } from "node:fs";

if (existsSync("node_modules")) {
  writeFileSync("node_modules/go.mod", "module ignored\n");
}
