import { useId, useState, type ComponentProps, type ReactNode } from "react";
import { hasHidden, plain } from "../untrusted";
import { Data, phrase, type Phrase } from "./Data";

interface FieldProps {
  label: Phrase;
  hint?: Phrase;
  error?: Phrase;
}

interface FrameProps extends FieldProps {
  /** What is typed, when it can be read on the screen. */
  value?: string | undefined;
  children: (ids: {
    id: string;
    "aria-describedby": string | undefined;
    "aria-invalid": true | undefined;
  }) => ReactNode;
}

/** Label, hint and error of a field, tied to the control for screen readers. */
function Frame({ label, hint, error, value = "", children }: FrameProps) {
  const id = useId();
  // An input draws what it has as it is: this says what cannot be seen in it.
  const hidden = hasHidden(value);
  const described = [
    hint !== undefined && `${id}-hint`,
    error !== undefined && `${id}-error`,
    hidden && `${id}-hidden`,
  ]
    .filter(Boolean)
    .join(" ");
  return (
    <div className="field">
      <label htmlFor={id}>{phrase(label)}</label>
      {children({
        id,
        "aria-describedby": described === "" ? undefined : described,
        "aria-invalid": error === undefined ? undefined : true,
      })}
      {error !== undefined && (
        <p id={`${id}-error`} className="field-error">
          {phrase(error)}
        </p>
      )}
      {hidden && (
        <p id={`${id}-hidden`} className="field-hint">
          It has characters that cannot be seen: <Data value={value} />
        </p>
      )}
      {hint !== undefined && (
        <p id={`${id}-hint`} className="field-hint">
          {phrase(hint)}
        </p>
      )}
    </div>
  );
}

type InputProps = FieldProps &
  Omit<ComponentProps<"input">, "onChange" | "value" | "id"> & {
    value: string;
    onChange: (value: string) => void;
    /** DNS data: fixed width, and no corrections by the browser. */
    code?: boolean;
  };

const noCorrections = { autoCapitalize: "none", autoCorrect: "off", spellCheck: false } as const;

export function TextField({ label, hint, error, value, onChange, code, ...input }: InputProps) {
  return (
    <Frame
      label={label}
      hint={hint}
      error={error}
      value={input.type === "password" ? undefined : value}
    >
      {(ids) => (
        <input
          type="text"
          {...(code ? { ...noCorrections, autoComplete: "off" } : {})}
          {...input}
          {...ids}
          className={code ? "input input-code" : "input"}
          value={value}
          onChange={(e) => {
            onChange(e.target.value);
          }}
        />
      )}
    </Frame>
  );
}

type TextAreaProps = FieldProps &
  Omit<ComponentProps<"textarea">, "onChange" | "value" | "id"> & {
    value: string;
    onChange: (value: string) => void;
  };

export function TextAreaField({
  label,
  hint,
  error,
  value,
  onChange,
  onFocus,
  ...input
}: TextAreaProps) {
  return (
    <Frame label={label} hint={hint} error={error} value={value}>
      {(ids) => (
        <textarea
          rows={3}
          {...noCorrections}
          {...input}
          {...ids}
          className="input input-code"
          value={value}
          onFocus={(e) => {
            if (typeof e.currentTarget.scrollIntoView === "function") {
              e.currentTarget.scrollIntoView({ block: "nearest" });
            }
            onFocus?.(e);
          }}
          onChange={(e) => {
            onChange(e.target.value);
          }}
        />
      )}
    </Frame>
  );
}

interface SelectProps extends FieldProps {
  value: string;
  onChange: (value: string) => void;
  options: readonly { value: string; label: string }[];
  disabled?: boolean;
}

export function SelectField({
  label,
  hint,
  error,
  value,
  onChange,
  options,
  disabled,
}: SelectProps) {
  // A value the interface does not know is kept as it is.
  const all = options.some((o) => o.value === value)
    ? options
    : [...options, { value, label: value }];
  return (
    <Frame label={label} hint={hint} error={error}>
      {(ids) => (
        <select
          {...ids}
          className="input"
          value={value}
          disabled={disabled}
          onChange={(e) => {
            onChange(e.target.value);
          }}
        >
          {all.map((o) => (
            <option key={o.value} value={o.value}>
              {plain(o.label)}
            </option>
          ))}
        </select>
      )}
    </Frame>
  );
}

interface CheckboxProps {
  label: Phrase;
  hint?: Phrase;
  error?: Phrase;
  checked: boolean;
  onChange: (checked: boolean) => void;
  disabled?: boolean;
}

export function Checkbox({ label, hint, error, checked, onChange, disabled }: CheckboxProps) {
  const id = useId();
  const described = [hint !== undefined && `${id}-hint`, error !== undefined && `${id}-error`]
    .filter(Boolean)
    .join(" ");
  return (
    <div className="check">
      <input
        type="checkbox"
        id={id}
        checked={checked}
        disabled={disabled}
        aria-describedby={described === "" ? undefined : described}
        aria-invalid={error === undefined ? undefined : true}
        onChange={(e) => {
          onChange(e.target.checked);
        }}
      />
      <label htmlFor={id}>{phrase(label)}</label>
      {error !== undefined && (
        <p id={`${id}-error`} className="field-error">
          {phrase(error)}
        </p>
      )}
      {hint !== undefined && (
        <p id={`${id}-hint`} className="field-hint">
          {phrase(hint)}
        </p>
      )}
    </div>
  );
}

/**
 * Password that somebody creates for another person, and that has to be passed on: it can be
 * seen on request.
 */
export function TemporaryPasswordField({
  hint,
  error,
  value,
  onChange,
  autoFocus,
}: Pick<InputProps, "hint" | "error" | "value" | "onChange" | "autoFocus">) {
  const [shown, setShown] = useState(false);
  return (
    <div className="stack-tight">
      <TextField
        autoFocus={autoFocus}
        label="Temporary password"
        type={shown ? "text" : "password"}
        autoComplete="new-password"
        autoCapitalize="none"
        spellCheck={false}
        hint={hint}
        error={error}
        value={value}
        onChange={onChange}
      />
      <Checkbox label="Show the password" checked={shown} onChange={setShown} />
    </div>
  );
}

interface RadiosProps {
  legend: string;
  value: string;
  onChange: (value: string) => void;
  options: readonly { value: string; label: string; hint?: string; disabled?: boolean }[];
}

export function Radios({ legend, value, onChange, options }: RadiosProps) {
  const name = useId();
  return (
    <fieldset className="radios">
      <legend>{legend}</legend>
      {options.map((o) => {
        const id = `${name}-${o.value}`;
        return (
          <div className="check" key={o.value}>
            <input
              type="radio"
              id={id}
              name={name}
              checked={o.value === value}
              disabled={o.disabled}
              aria-describedby={o.hint === undefined ? undefined : `${id}-hint`}
              onChange={() => {
                onChange(o.value);
              }}
            />
            <label htmlFor={id}>{o.label}</label>
            {o.hint !== undefined && (
              <p id={`${id}-hint`} className="field-hint">
                {o.hint}
              </p>
            )}
          </div>
        );
      })}
    </fieldset>
  );
}
