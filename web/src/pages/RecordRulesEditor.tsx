import type { UpdateRule, UpdateRuleInput } from "../api/types";
import { Button } from "../ui/Button";
import { Data } from "../ui/Data";
import { TextField } from "../ui/fields";
import { exact, type AnyText } from "../untrusted";

export interface RuleDraft {
  pattern: string;
  types: string;
}

export function rulesToDrafts(rules?: UpdateRule[] | null): RuleDraft[] {
  if (!rules || rules.length === 0) return [];
  return rules.map((r) => ({
    pattern: exact(r.pattern),
    types: r.types.join(", "),
  }));
}

export function parseRuleDrafts(drafts: RuleDraft[]): { rules: UpdateRuleInput[]; error?: string } {
  const rules: UpdateRuleInput[] = [];
  for (let i = 0; i < drafts.length; i++) {
    const row = drafts[i];
    if (!row) continue;
    const pattern = row.pattern.trim().toLowerCase();
    const types = row.types
      .split(/[\s,]+/)
      .map((t) => t.trim().toUpperCase())
      .filter((t) => t !== "");
    if (pattern === "" && types.length === 0) continue;
    if (pattern === "") {
      return { rules: [], error: `Rule ${String(i + 1)}: enter a name pattern.` };
    }
    if (types.length === 0) {
      return { rules: [], error: `Rule ${String(i + 1)}: enter at least one record type.` };
    }
    const dedup = [...new Set(types)];
    rules.push({ pattern, types: dedup });
  }
  return { rules };
}

interface RecordRulesEditorProps {
  drafts: RuleDraft[];
  onChange: (next: RuleDraft[]) => void;
  legend?: string;
  hint?: string;
  disabled?: boolean;
  error?: AnyText | undefined;
}

/** Reusable editor for `record_rules` / token `rules` (pattern + record types). */
export function RecordRulesEditor({
  drafts,
  onChange,
  legend = "Record rules",
  hint = "Optional. Restrict changes to matching names (exact or *.sub) and record types.",
  disabled = false,
  error,
}: RecordRulesEditorProps) {
  const updateRow = (index: number, patch: Partial<RuleDraft>) => {
    onChange(drafts.map((row, i) => (i === index ? { ...row, ...patch } : row)));
  };
  const removeRow = (index: number) => {
    onChange(drafts.filter((_, i) => i !== index));
  };
  const addRow = () => {
    onChange([...drafts, { pattern: "", types: "A, AAAA" }]);
  };

  return (
    <fieldset className="rules-editor" disabled={disabled}>
      <legend>{legend}</legend>
      <p className="hint">{hint}</p>
      {drafts.length > 0 && (
        <div className="stack-tight">
          {drafts.map((row, index) => (
            <div key={index} className="rule-row">
              <TextField
                code
                label={`Pattern ${String(index + 1)}`}
                placeholder="app.example.net or *.app.example.net"
                value={row.pattern}
                onChange={(value) => {
                  updateRow(index, { pattern: value });
                }}
              />
              <TextField
                code
                label={`Record types ${String(index + 1)}`}
                placeholder="A, AAAA, TXT"
                value={row.types}
                onChange={(value) => {
                  updateRow(index, { types: value });
                }}
              />
              <Button
                small
                aria-label={`Remove rule ${String(index + 1)}`}
                isDisabled={disabled}
                onPress={() => {
                  removeRow(index);
                }}
              >
                Remove rule
              </Button>
            </div>
          ))}
        </div>
      )}
      {error !== undefined && (
        <p className="field-error" role="alert">
          <Data value={error} />
        </p>
      )}
      <div>
        <Button small isDisabled={disabled} onPress={addRow}>
          Add rule
        </Button>
      </div>
    </fieldset>
  );
}
