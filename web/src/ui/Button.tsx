import { Button as AriaButton, type ButtonProps as AriaButtonProps } from "react-aria-components";

interface ButtonProps extends Omit<AriaButtonProps, "className" | "isPending"> {
  /** "primary": the main action of the screen; "danger": deletes or turns something off. */
  look?: "primary" | "plain" | "danger" | "quiet";
  small?: boolean;
  /**
   * The action is in progress. The button keeps its focus, and `useAction` ignores another
   * press. Only its look changes: what is announced is the result, by an alert or a status.
   */
  isPending?: boolean;
}

export function Button({
  look = "plain",
  small = false,
  isPending = false,
  ...props
}: ButtonProps) {
  return (
    <AriaButton
      {...props}
      data-pending={isPending || undefined}
      className={`button button-${look}${small ? " button-small" : ""}`}
    />
  );
}
