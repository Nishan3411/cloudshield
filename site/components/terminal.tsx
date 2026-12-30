"use client";

import { useState } from "react";
import runs from "@/data/terraform.json";

const names = [["insecure", "The insecure file"], ["fixed", "The fixed file"]] as const;
export function Terminal() {
  const [n, setN] = useState(0), [id] = names[n]!, run = runs[id];
  const key = (e: React.KeyboardEvent) => { if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return; e.preventDefault(); setN(1 - n); (e.currentTarget.children[1 - n] as HTMLElement).focus(); };
  return (
    <div className="terminal">
      <div role="tablist" aria-label="Example" onKeyDown={key}>{names.map(([k, text], i) => <button type="button" role="tab" key={k} id={`tf-${k}`} aria-controls="tf" aria-selected={i === n} tabIndex={i === n ? 0 : -1} onClick={() => setN(i)}>{text}</button>)}</div>
      <pre id="tf" role="tabpanel" aria-labelledby={`tf-${id}`} tabIndex={0}><span>$ cloudshield-iac scan demo/terraform/{id}</span>{"\n"}{run.output.split("\n").map((l, i) => { const m = /^(\S+?:\d+: )(CRITICAL|HIGH|MEDIUM|LOW)( .*)$/.exec(l); return m ? <span key={i} data-row="">{m[1]}<b data-s={m[2]}>{m[2]}</b>{m[3]}{"\n"}</span> : <span key={i}>{l}{"\n"}</span>; })}</pre>
      <p data-ok={run.exit === 0 ? "" : undefined}>Exit code {run.exit}. {run.exit ? "The pull request stops here." : "The pull request may continue."}</p>
    </div>
  );
}
