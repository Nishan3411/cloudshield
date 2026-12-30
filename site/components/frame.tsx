"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import { Logo } from "./logo";
import { REPO } from "./repo";

const links: [string, string][] = [["/#cut", "Where to cut"], ["/checks/", "The 65 checks"], ["/#terraform", "Terraform"], ["/docs/", "Docs"]];

export function Header() {
  const path = usePathname();
  const [open, setOpen] = useState(false);
  useEffect(() => { setOpen(false); }, [path]);
  useEffect(() => {
    if (!open) return;
    const k = (e: KeyboardEvent) => { if (e.key === "Escape") setOpen(false); };
    addEventListener("keydown", k);
    return () => removeEventListener("keydown", k);
  }, [open]);
  return (
    <header className="head" data-open={open ? "" : undefined}>
      <a className="skip" href="#main">Skip to content</a>
      <Link href="/" className="brand" aria-label="CloudShield, home"><Logo /><span>CloudShield</span></Link>
      <button type="button" className="head-menu" aria-expanded={open} aria-controls="nav" onClick={() => setOpen(!open)}>{open ? "Close" : "Menu"}</button>
      <nav id="nav" aria-label="Main">
        {links.map(([href, label]) => <Link key={href} href={href} onClick={() => setOpen(false)} aria-current={path === href ? "page" : undefined}>{label}</Link>)}
        <a href={REPO}>Source</a>
      </nav>
    </header>
  );
}

export function Footer() {
  return (
    <footer className="foot">
      <p className="foot-mark"><Logo size={44} /></p>
      <p>CloudShield is an open-source portfolio project by Nishant Panchal, built with AI assistance. It has never been run against a real cloud account. The models on this site show Halden Freight, a company that does not exist.</p>
      <ul>
        <li><Link href="/docs/">Documentation</Link></li><li><Link href="/checks/">The 65 checks</Link></li><li><a href={REPO}>Source code</a></li><li><a href={`${REPO}/blob/main/LICENSE`}>MIT licence</a></li>
      </ul>
    </footer>
  );
}
