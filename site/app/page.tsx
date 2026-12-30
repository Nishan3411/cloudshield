import Link from "next/link";
import { Cut } from "@/components/cut";
import { REPO } from "@/components/repo";
import { Story } from "@/components/story";
import { Terminal } from "@/components/terminal";
import checks from "@/data/checks.json";

const routes = [
  { name: "legacy-reporting", title: "A database port is open to the internet", steps: [["network", "legacy-reporting", "database with internal reports"]], end: "The way ends here. The store is not sensitive, and nothing leads on from it." },
  { name: "bastion", title: "SSH is open to the internet", steps: [["network", "bastion", "virtual machine"], ["runs as", "bastion", "IAM role"], ["can act as", "break-glass", "emergency administrator"], ["can read", "6 sensitive stores", "contracts, payroll, orders, backups, two secrets"]], end: "" },
];
const answers: [string, string, string][] = [["pass", "Pass", "The setting was read, and it is right."], ["fail", "Fail", "The setting was read, and it is wrong. The finding shows the value and the expected one."], ["unknown", "Unknown", "The setting could not be read, for example because a permission is missing. It never becomes a pass, and it never closes a finding."]];

export default function Home() {
  return (
    <>
      <Story />
      <Cut />
      <section className="twins" aria-labelledby="twins-title">
        <header><h2 id="twins-title">Both are rated high. One is a way in.</h2><p>In a checklist these two findings stand next to each other. In the model they are far apart.</p></header>
        <div>{routes.map((r) => (
          <article key={r.name}><h3>{r.title}</h3><ol className="way"><li><b>Internet</b></li>{r.steps.map(([via, name, what], i) => <li key={i} data-end={i === r.steps.length - 1 ? "" : undefined}><i>{via}</i><b>{name}</b><span>{what}</span></li>)}</ol>{r.end && <p>{r.end}</p>}</article>
        ))}</div>
      </section>
      <section className="shift" id="terraform" aria-labelledby="tf-title">
        <div><h2 id="tf-title">The same checks, before anything exists.</h2><p>A small Go program applies the policy files to Terraform code and plans. It names the file and the line, writes SARIF for code scanning, and stops the pull request.</p><p>Python and Go each read the policies in their own way. Shared test cases keep them in agreement.</p><p><Link href="/checks/" className="text-link">Read all {checks.length} checks</Link></p></div>
        <Terminal />
      </section>
      <section className="answers" aria-labelledby="answers-title">
        <h2 id="answers-title">“I could not see that” is an answer.</h2>
        <dl>{answers.map(([k, name, text]) => <div key={k} data-k={k}><dt><svg viewBox="0 0 40 40" width="40" height="40" fill="none" strokeWidth="4" aria-hidden="true">{k === "pass" ? <path d="M7 21l9 9L33 11" /> : k === "fail" ? <path d="M9 9l22 22M31 9L9 31" /> : <><path d="M13 14a7 7 0 1 1 10 6.500c-2.500 1.300-3 2.500-3 5" /><path d="M20 31.500v1.500" /></>}</svg>{name}</dt><dd>{text}</dd></div>)}</dl>
      </section>
      <section className="limits" aria-labelledby="limits-title">
        <div><h2 id="limits-title">It can look. It cannot touch.</h2></div>
        <div>
          <p className="lede">CloudShield has no code that changes a cloud account. In front of every cloud library sits a guard that refuses each call it does not know as a read, before a byte is sent. Fixes are shown, and you run them.</p>
          <p className="lede"><b>What nobody has done yet: run it against a real account.</b> The AWS part was tested with a simulator, and Azure and Google Cloud with answers written by hand from their documentation. Start with a test account.</p>
          <p className="actions"><Link className="button" href="/docs/">Run it yourself</Link><a className="text-link" href={`${REPO}/blob/main/README.md#limitations`}>All known limits</a></p>
        </div>
      </section>
    </>
  );
}
