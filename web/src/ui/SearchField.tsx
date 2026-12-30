import { useEffect, useEffectEvent, useState, type ComponentProps } from "react";
import { useLocation, useSearchParams } from "react-router";
import { TextField } from "./fields";

type SearchFieldProps = Pick<ComponentProps<typeof TextField>, "label" | "placeholder" | "code"> & {
  /** Its name in the address, which keeps it when the page is loaded again or is shared. */
  param: string;
};

/** How long after the last key the address changes, and with it what the page asks for. */
const pause = 250;

/**
 * Filter of a list. What is typed is only here until it stops changing: the address changes the
 * whole page, whose thousands of rows take longer to draw than the next key takes to come. Such a
 * field, which waits for the page, loses letters.
 */
export function SearchField({ param, ...field }: SearchFieldProps) {
  const [params, setParams] = useSearchParams();
  const value = params.get(param) ?? "";
  const [text, setText] = useState(value);
  // Each change of the address has its key. The value alone does not tell that it changed and came
  // back before the page was drawn.
  const { key } = useLocation();
  const [seen, setSeen] = useState(key);
  /** What this field put in the address, which may take to arrive: more may be typed meanwhile. */
  const [sent, setSent] = useState(value);
  if (key !== seen) {
    setSeen(key);
    // Somebody else changed it, as the back button or a link.
    if (value !== sent) {
      setSent(value);
      setText(value);
    }
  }

  const send = useEffectEvent(() => {
    setSent(text);
    setParams(
      (previous) => {
        const next = new URLSearchParams(previous);
        if (text === "") next.delete(param);
        else next.set(param, text);
        next.delete("page");
        return next;
      },
      { replace: true },
    );
  });
  useEffect(() => {
    if (text === value) return;
    const timer = setTimeout(send, pause);
    return () => {
      clearTimeout(timer);
    };
  }, [text, value]);

  return <TextField type="search" {...field} value={text} onChange={setText} />;
}
