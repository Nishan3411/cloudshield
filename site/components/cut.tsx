"use client";

import dynamic from "next/dynamic";
import { useEffect, useRef, useState } from "react";
import cuts from "@/data/cuts.json";
import { SeverityMark } from "../../frontend/src/marks.tsx";
import type { Severity } from "../../frontend/src/types.ts";

const View = dynamic(() => import("./model-view"), { ssr: false, loading: () => <div className="cut-wait" /> });
const MOST = 3, results = cuts.results as [number, number, number][], count = (bits: number) => { let n = 0; for (; bits; bits &= bits - 1) n++; return n; }, all = count(results[0]![1]);
const trios = results.map((_, i) => i).filter((i) => count(i) === MOST), pick = (list: number[], value: (i: number) => number) => list.reduce((b, i) => (value(i) > value(b) ? i : b)), closes = (i: number) => all - count(results[i]![1]);
/** The three measures disagree, and the page says so. Best here: the most ways closed, with the worst way (the first) among them. */
const best = pick(trios.filter((i) => !(results[i]![1] & 1)), closes), widest = pick(trios, closes), highest = pick(trios, (i) => results[i]![0]);
const WHERE = ["AWS, S3 bucket", "Azure, storage account", "AWS, Lambda function", "AWS, security group", "AWS, security group", "Azure, network security group", "Google Cloud, firewall rule", "AWS, IAM user"];
/** What a fix does on its own, in the words of what the graph knows. */
const WHY = [
  "It closes the shortest way, and no other single fix raises the score as much.",
  "The container is open to everyone, but it holds data tagged internal, not sensitive. Worth fixing. No way to sensitive data ends here.",
  "Strangers can start this function, but its role reaches no sensitive store.",
  "From this machine an attacker gets its role, from there the emergency administrator, and then six stores.",
  "The port is open, and the database behind it holds nothing sensitive. The way ends there.",
  "It closes the way through the analytics machine to the data lake.",
  "It closes both ways through the notebook machine.",
  "One stolen password, with no second factor behind it, makes an attacker administrator. Six stores follow.",
];

export function Cut() {
  const [chosen, setChosen] = useState<number[]>([]), [last, setLast] = useState<number | null>(null), box = useRef<HTMLDivElement>(null), [near, setNear] = useState(false);
  useEffect(() => { const o = new IntersectionObserver(([e]) => { if (e?.isIntersecting) { setNear(true); o.disconnect(); } }, { rootMargin: "900px" }); o.observe(box.current!); return () => o.disconnect(); }, []);
  const bits = chosen.reduce((b, i) => b | 1 << i, 0), [score, open, findings] = results[bits]!, left = count(open), full = chosen.length === MOST;
  const toggle = (i: number) => { if (chosen.includes(i)) { setChosen(chosen.filter((x) => x !== i)); setLast(null); } else if (!full) { setChosen([...chosen, i]); setLast(i); } };
  const alone = last === null ? 0 : all - count(results[1 << last]![1]);
  return (
    <section className="cut" id="cut" data-theme="dark" aria-labelledby="cut-title">
      <header><h2 id="cut-title">You have time for three fixes. Which three?</h2><p>Eight findings, all critical or high. Severity alone does not tell them apart. Their place in the model does.</p></header>
      <div className="cut-body">
        <div>
          <fieldset><legend>Choose up to three</legend>{cuts.fixes.map((f, i) => { const on = chosen.includes(i); return (
            <label key={f.policy} data-on={on ? "" : undefined} data-off={full && !on ? "" : undefined}><input type="checkbox" checked={on} aria-disabled={full && !on} onChange={() => toggle(i)} /><span><b>{f.title}</b><small><SeverityMark level={f.severity as Severity} />{f.severity}, {f.name}<i>{WHERE[i]}</i></small></span></label>
          ); })}</fieldset>
          <p className="actions"><button type="button" className="button" onClick={() => { setChosen([...Array(8).keys()].filter((i) => best >> i & 1)); setLast(null); }}>Show the best three</button><button type="button" className="text-link" onClick={() => { setChosen([]); setLast(null); }} disabled={!chosen.length}>Start over</button></p>
        </div>
        <div>
          <dl className="cut-numbers"><div><dt>Ways to sensitive data</dt><dd>{left}<small>of {all}</small></dd></div><div><dt>Security score</dt><dd>{score.toFixed(1)}</dd></div><div><dt>Open findings</dt><dd>{findings}</dd></div></dl>
          <div ref={box} className="cut-model">{near ? <View open={open} /> : <div className="cut-wait" />}</div>
          <p className="cut-say" role="status">{bits === best ? <><b>{all - left} ways closed, the worst one among them.</b> The {left} that are left run through the notebook, the analytics machine and the shipment tracking site.</>
            : bits === widest ? <><b>{all - left} ways closed, the most that three fixes can close.</b> But the shortest way, the open bucket, is still there, and it holds the score down.</>
            : bits === highest ? <><b>The highest score that three fixes reach, with {left} ways still open.</b> The score looks at the worst open way only. That is why the ways are counted next to it.</>
            : last !== null ? <><b>{alone ? `Closes ${alone} ${alone === 1 ? "way" : "ways"}.` : "Closes no way."}</b> {WHY[last]}</> : full ? "Three are chosen. Take one out to try another." : "Red lines are open ways. A dashed line is a way you have closed."}</p>
        </div>
      </div>
      <p className="fine">All 256 combinations were worked out by the scan engine for the invented company Halden Freight, and this page only looks them up. The app does the same for any combination of the demo’s findings.</p>
    </section>
  );
}
