import { ReactNode, RefObject, useState } from "react";

interface FieldProps {
  id: string;
  label: string;
  opt?: string;
  value: string;
  onChange: (value: string) => void;
  type?: string;
  reveal?: boolean;
  mono?: boolean;
  otp?: boolean;
  hint?: ReactNode;
  aside?: ReactNode;
  invalid?: boolean;
  autoComplete?: string;
  autoCapitalize?: string;
  autoCorrect?: string;
  spellCheck?: boolean;
  inputMode?: "numeric" | "text" | "email" | "search" | "tel" | "url";
  maxLength?: number;
  placeholder?: string;
  enterKeyHint?: "enter" | "done" | "go" | "next" | "previous" | "search" | "send";
  autoFocus?: boolean;
  inputRef?: RefObject<HTMLInputElement | null>;
  alertId?: string;
  onKeyDown?: (e: React.KeyboardEvent<HTMLInputElement>) => void;
}

export function Field({
  id, label, opt, value, onChange, type = "text", reveal, mono, otp, hint, aside, invalid,
  autoComplete, autoCapitalize, autoCorrect, spellCheck, inputMode, maxLength, placeholder,
  enterKeyHint, autoFocus, inputRef, alertId = "form-alert", onKeyDown,
}: FieldProps) {
  const [show, setShow] = useState(false);
  const hintId = id + "-hint";
  const describedBy: string[] = [];
  if (invalid) describedBy.push(alertId);
  if (hint) describedBy.push(hintId);
  const inputType = reveal && show ? "text" : type;

  const input = (
    <input
      id={id}
      name={id}
      ref={inputRef}
      className={`input${mono ? " mono" : ""}${otp ? " otp" : ""}`}
      type={inputType}
      value={value}
      onChange={e => onChange(e.target.value)}
      autoComplete={autoComplete}
      autoCapitalize={autoCapitalize}
      autoCorrect={autoCorrect}
      spellCheck={spellCheck}
      inputMode={inputMode}
      maxLength={maxLength}
      placeholder={placeholder}
      enterKeyHint={enterKeyHint}
      autoFocus={autoFocus}
      onKeyDown={onKeyDown}
      aria-invalid={invalid ? "true" : undefined}
      aria-describedby={describedBy.length ? describedBy.join(" ") : undefined}
    />
  );

  return (
    <div className="field">
      <div className="field-top">
        <label htmlFor={id}>
          {label}
          {opt && <> <span className="field-opt">{opt}</span></>}
        </label>
        {aside}
      </div>
      {reveal ? (
        <div className="pw-wrap">
          {input}
          <button
            type="button"
            className="reveal"
            aria-controls={id}
            aria-pressed={show ? "true" : "false"}
            aria-label={show ? "Hide password" : "Show password"}
            onClick={() => setShow(s => !s)}
          >
            {show ? "Hide" : "Show"}
          </button>
        </div>
      ) : input}
      {hint && <div className="hint" id={hintId}>{hint}</div>}
    </div>
  );
}
