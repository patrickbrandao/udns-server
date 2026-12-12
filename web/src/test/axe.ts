import axe from "axe-core";

/**
 * Runs axe-core on a rendered tree and returns the violations of impact "serious" or
 * "critical". Color contrast is not checked: jsdom does not compute styles.
 */
export async function seriousViolations(node: Element): Promise<axe.Result[]> {
  const result = await axe.run(node, {
    rules: { "color-contrast": { enabled: false } },
  });
  return result.violations.filter((v) => v.impact === "serious" || v.impact === "critical");
}
