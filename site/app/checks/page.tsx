import type { Metadata } from "next";
import { Browser } from "@/components/browser";
import checks from "@/data/checks.json";

export const metadata: Metadata = { title: "The 65 checks", description: "Every check CloudShield runs against AWS, Azure and Google Cloud: the rule, the reason and the fix." };
export default function Checks() {
  return <article className="page wide"><header><h1>{checks.length} checks, in the open.</h1><p className="lede">Every rule is a file that you can read, change and review like code. The same file decides about a running account and about Terraform.</p></header><Browser /></article>;
}
