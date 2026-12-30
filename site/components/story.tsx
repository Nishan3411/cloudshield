"use client";

import { useEffect, useRef, useState } from "react";
import type { Scene } from "@/scene/scene";
import type { Data } from "@/scene/world";

const BASE = process.env.NEXT_PUBLIC_BASE ?? "", LAST = 7;
const NAMES = ["AWS", "Azure", "Google Cloud", "halden-customer-documents"];
const stages: { title: string; text: string }[] = [
  { title: "Three clouds, three languages.", text: "AWS, Azure and Google Cloud each describe a network, a role or a bucket in their own way. CloudShield reads all three into one form." },
  { title: "Every account has the same storeys.", text: "The internet is the street. Below it lie the network, the machines and the identities. The data is at the bottom." },
  { title: "Everything is connected.", text: "This invented freight company has 60 things in the model and 104 relations between them: what can reach what, what runs as whom, who may read what." },
  { title: "18 ways lead to sensitive data.", text: "Each red line is a complete route from the internet, step by step. A long list of findings does not show you that." },
  { title: "The shortest has one step.", text: "A bucket with signed contracts and identity documents. Anyone who knows the address can open it." },
  { title: "Close it, and know what it changes.", text: "The scan engine works out the result before you touch anything. This way is gone, and the score rises from 58.2 to 67.3." },
  { title: "17 ways are left.", text: "One fix does not make an account safe. The next one matters just as much." },
];

export function Story() {
  const root = useRef<HTMLDivElement>(null), canvas = useRef<HTMLCanvasElement>(null), names = useRef<HTMLDivElement>(null), scene = useRef<Scene>(undefined);
  const [mode, setMode] = useState<"wait" | "live" | "none">("wait");
  const [here, setHere] = useState(0);

  useEffect(() => {
    const box = root.current!, cv = canvas.current!, calm = matchMedia("(prefers-reduced-motion: reduce)").matches;
    let gone = false, visible = true;
    const progress = () => { const r = box.getBoundingClientRect(); return Math.max(0, Math.min(1, -r.top / Math.max(1, r.height - innerHeight))) * LAST; };
    const update = () => { const p = progress(); setHere(Math.round(p)); scene.current?.set(p); };
    const run = () => scene.current?.run(visible && !document.hidden);
    const put = (e: HTMLElement | null | undefined, m: { x: number; y: number; show: number }) => { if (!e) return; e.style.opacity = String(m.show); e.style.visibility = m.show > 0.02 ? "visible" : "hidden"; if (m.show) e.style.transform = `translate(${m.x.toFixed(1)}px, ${m.y.toFixed(1)}px)`; };
    const start = async () => {
      try {
        if (!document.createElement("canvas").getContext("webgl2")) throw new Error("no WebGL");
        const [{ createScene }, { default: data }] = await Promise.all([import("@/scene/scene"), import("@/data/model.json")]);
        if (gone) return;
        const made = await createScene(cv, data as unknown as Data, { still: calm, small: innerWidth < 760, onReady: () => setMode("live"), onFrame: (marks) => { const kids = names.current?.children; marks.forEach((m, i) => put(kids?.[i] as HTMLElement, { ...m, x: Math.max(60, Math.min(innerWidth - 60, m.x)) })); } });
        if (gone) { made.dispose(); return; }
        scene.current = made; made.resize(); made.set(progress(), true); run();
      } catch { if (!gone) setMode("none"); }
    };
    const idle = "requestIdleCallback" in window ? requestIdleCallback(() => void start(), { timeout: 1200 }) : setTimeout(() => void start(), 200);
    const seen = new IntersectionObserver(([e]) => { visible = !!e?.isIntersecting; run(); }, { rootMargin: "80px" }); seen.observe(box);
    const size = new ResizeObserver(() => { scene.current?.resize(); update(); }); size.observe(cv);
    const move = (e: PointerEvent) => { if (e.pointerType === "mouse") scene.current?.pointer((e.clientX / innerWidth) * 2 - 1, 1 - (e.clientY / innerHeight) * 2); };
    const lost = (e: Event) => { e.preventDefault(); setMode("none"); scene.current?.run(false); };
    addEventListener("scroll", update, { passive: true }); addEventListener("pointermove", move, { passive: true }); document.addEventListener("visibilitychange", run); cv.addEventListener("webglcontextlost", lost);
    update();
    return () => {
      gone = true; if ("cancelIdleCallback" in window) cancelIdleCallback(idle as number); else clearTimeout(idle);
      seen.disconnect(); size.disconnect(); removeEventListener("scroll", update); removeEventListener("pointermove", move); document.removeEventListener("visibilitychange", run); cv.removeEventListener("webglcontextlost", lost);
      scene.current?.dispose(); scene.current = undefined;
    };
  }, []);

  return (
    <div className="story" ref={root} data-story data-mode={mode} data-here={here}>
      <div className="stage">
        {mode === "none" && <img className="poster" src={`${BASE}/poster.webp`} alt="A white model of three cloud accounts on terraces, with blue data stores at the bottom and red lines leading to them" />}
        <canvas ref={canvas} aria-hidden="true" />
        <i className="veil" />
        <div className="names-3d" ref={names} aria-hidden="true">{NAMES.map((n) => <span key={n}><b>{n}</b></span>)}</div>
        <div className="dial" data-on={here >= 4 && here <= 6 ? "" : undefined} aria-hidden="true"><span>Security score</span><b>{here >= 6 ? "67.3" : "58.2"}</b><i style={{ "--to": here >= 6 ? 67.3 : 58.2 } as React.CSSProperties} /></div>
      </div>
      <section className="chapter hero">
        <h1>Your entire cloud. One clear security picture.</h1>
        <div>
          <p className="lede">CloudShield reads AWS, Azure and Google Cloud accounts, builds a model of them, and shows the ways from the internet to your data.</p>
          <p className="actions"><a className="button" href="#cut">Find the best cut</a><a className="text-link" href={`${BASE}/docs/`}>Run it yourself</a></p>
        </div>
      </section>
      {stages.map((s, i) => (
        <section className="chapter" key={s.title} style={{ "--i": i + 1 } as React.CSSProperties}>
          <div><h2>{s.title}</h2><p>{s.text}</p>{i === LAST - 1 && <p className="actions"><a className="button" href="#cut">Choose the next fix</a></p>}</div>
        </section>
      ))}
    </div>
  );
}
