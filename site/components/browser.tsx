"use client";

import { useState } from "react";
import checks from "@/data/checks.json";
import { SeverityMark } from "../../frontend/src/marks.tsx";
import { controls, PROVIDERS, typeName } from "../../frontend/src/names.ts";
import { RuleTree } from "../../frontend/src/rule.tsx";
import type { Rule, Severity } from "../../frontend/src/types.ts";

type Check = Omit<(typeof checks)[number], "check" | "when" | "frameworks" | "remediation"> & { check: Rule; when: Rule | null; frameworks: Record<string, string[]>; remediation: { summary: string; cli?: string; terraform?: string } };
const all = (checks as unknown as Check[]).slice().sort((a, b) => ["critical", "high", "medium", "low"].indexOf(a.severity) - ["critical", "high", "medium", "low"].indexOf(b.severity) || a.title.localeCompare(b.title));
const areas = [...new Set(all.map((c) => c.category))].sort();

export function Browser() {
  const [cloud, setCloud] = useState(""), [area, setArea] = useState(""), [text, setText] = useState("");
  const shown = all.filter((c) => (!cloud || c.provider === cloud) && (!area || c.category === area) && `${c.id} ${c.title} ${controls(c.frameworks)} ${typeName(c.resource)}`.toLowerCase().includes(text.trim().toLowerCase()));
  return (
    <>
      <form className="sift" role="search" onSubmit={(e) => e.preventDefault()}>
        <label>Search<input type="search" value={text} onChange={(e) => setText(e.target.value)} placeholder="Bucket, SSH, CIS 1.10" /></label>
        <label>Area<select value={area} onChange={(e) => setArea(e.target.value)}><option value="">All areas</option>{areas.map((a) => <option key={a}>{a}</option>)}</select></label>
        <div role="group" aria-label="Cloud">{[["", "All clouds"], ...Object.entries(PROVIDERS)].map(([k, n]) => <button type="button" key={k} aria-pressed={cloud === k} onClick={() => setCloud(k!)}>{n}</button>)}</div>
      </form>
      <p className="fine" role="status">{shown.length === 1 ? "1 check" : `${shown.length} checks`}</p>
      <div className="checks">{shown.map((c) => (
        <details key={c.id}><summary><SeverityMark level={c.severity as Severity} /><span className="sr-only">{c.severity}: </span><b>{c.title}</b><span>{typeName(c.resource)}</span><code>{c.id}</code></summary>
          <div><div><p>{c.rationale}</p><p><b>Fix:</b> {c.remediation.summary}</p><p className="fine">{c.severity} severity, {c.category}, {controls(c.frameworks) || "not mapped to a CIS control"}</p></div>
            <div><h3>The rule</h3>{c.when && <><p className="fine">Applies only when</p><RuleTree rule={c.when} /></>}<p className="fine">{c.when ? "and then passes when" : "Passes when"}</p><RuleTree rule={c.check} />{c.remediation.terraform && <><h3>In Terraform</h3><pre className="code" tabIndex={0}>{c.remediation.terraform.trim()}</pre></>}{c.remediation.cli && <><h3>On the command line</h3><pre className="code" tabIndex={0}>{c.remediation.cli.trim()}</pre></>}</div></div>
        </details>
      ))}</div>
      {!shown.length && <p className="lede">No check matches. <button type="button" className="text-link" onClick={() => { setCloud(""); setArea(""); setText(""); }}>Show all</button></p>}
      <p className="fine">Severity: a diamond is critical, a triangle high, a square medium, a ring low. CIS numbers are for orientation. CloudShield is not affiliated with the Center for Internet Security and certifies nothing.</p>
    </>
  );
}
