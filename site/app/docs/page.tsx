import type { Metadata } from "next";
import { REPO } from "@/components/repo";

export const metadata: Metadata = { title: "Docs", description: "Start CloudShield with the demo company, plan a fix, check Terraform and connect a cloud account." };
const settings: [string, string][] = [
  ["CLOUDSHIELD_PORT", "7500"], ["CLOUDSHIELD_HOST", "127.0.0.1"], ["CLOUDSHIELD_DATA_DIR", "./data. One SQLite file."], ["CLOUDSHIELD_DEMO", "true. Set it to false before the first start of a real installation."], ["CLOUDSHIELD_ENABLE_LIVE", "false. Without it, no cloud credentials are looked for."], ["CLOUDSHIELD_SCAN_INTERVAL_MINUTES", "0, which means only by hand"], ["CLOUDSHIELD_SECURE_COOKIE", "false. Set it to true behind HTTPS."], ["CLOUDSHIELD_POLICY_DIR", "./policies"], ["SENTINELX_URL, SENTINELX_TOKEN", "none. Sends new and resolved findings to SentinelX."],
];
const D = `${REPO}/blob/main/docs`;

export default function Docs() {
  return (
    <article className="page">
      <header><h1>Run it on your machine.</h1><p className="lede">You need Python 3.12, Go 1.27, Node 26 and make. It starts with an invented company, so no cloud account is involved.</p></header>
      <nav className="toc" aria-label="On this page"><a href="#start">Start</a><a href="#first">First fix</a><a href="#score">Score</a><a href="#paths">Attack paths</a><a href="#terraform">Terraform</a><a href="#policies">Your own checks</a><a href="#account">A real account</a><a href="#settings">Settings</a></nav>
      <section id="start"><h2>Start</h2><pre className="code" tabIndex={0}>{`git clone ${REPO}\ncd cloudshield\nmake setup   # virtual environment, Terraform scanner, frontend\nmake run     # http://127.0.0.1:7500`}</pre><p>The first start prints a password for the user <code>admin</code>.</p></section>
      <section id="first"><h2>First fix</h2><ol className="steps"><li><b>Look.</b> The overview offers the open bucket as a first task. The finding shows what the scan saw and why it matters.</li><li><b>Plan.</b> Add it to the plan and open Remediation. The scan engine works out the new score and the paths that close. Nothing has changed yet.</li><li><b>Apply.</b> In the demo you can apply the plan to the invented inventory. In a real account you run the commands from the runbook yourself.</li><li><b>Scan.</b> Only a scan that sees the new setting closes a finding. The score rises from 58.2 to 67.3.</li></ol></section>
      <section id="score"><h2>Score</h2><p>The score is the share of passed checks, weighted by severity, and lowered by up to 30 percent for the worst open attack path. An accepted risk leaves the checks. It does not close a path, because signing it off stops nobody from using it.</p></section>
      <section id="paths"><h2>Attack paths</h2><p>For each way in from the internet and each sensitive store, CloudShield keeps the likeliest chain of steps.</p><pre className="code" tabIndex={0}>path score = 100 x sensitivity of the store x likelihood of every step</pre><p>The likelihoods are judgements from a documented table, not measurements. Sensitivity comes from tags first and from names when there is no tag. Contents are never read. The <a href={`${D}/ARCHITECTURE.md`}>architecture notes</a> list every value.</p></section>
      <section id="terraform"><h2>Terraform</h2><pre className="code" tabIndex={0}>{`bin/cloudshield-iac scan infrastructure/\nbin/cloudshield-iac scan --format sarif --output results.sarif infrastructure/\nterraform show -json plan.bin > plan.json && bin/cloudshield-iac scan plan.json`}</pre><p>Exit code 1 means a finding of medium severity or above, and <code>--fail-on</code> moves that limit. Values that exist only after apply are reported as undecided. Terraform itself is never run.</p></section>
      <section id="policies"><h2>Your own checks</h2><p>A check is a few lines of YAML with a passing and a failing example. The tests run both examples through both engines.</p><pre className="code" tabIndex={0}>{`- id: CS-AWS-S3-005
  title: S3 bucket versioning is off
  severity: medium
  resource: aws.s3.bucket
  check: {path: versioning.status, eq: Enabled}`}</pre></section>
      <section id="account"><h2>A real account</h2><p>Nobody has done this yet, so use a test account. The roles contain read permissions for configuration and nothing else.</p><ol className="steps"><li><b>Create the role</b> from <a href={`${D}/permissions/README.md`}>docs/permissions</a> in your cloud.</li><li><b>Start with a fresh data folder</b>, <code>CLOUDSHIELD_DEMO=false</code> and <code>CLOUDSHIELD_ENABLE_LIVE=true</code>.</li><li><b>Add the account</b> under Cloud accounts. CloudShield stores names of roles and profiles, never keys.</li></ol></section>
      <section id="settings"><h2>Settings</h2><dl className="commands">{settings.map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}</dl><p>Containers, TLS, backup and upgrades are in the <a href={`${D}/DEPLOYMENT.md`}>deployment guide</a>.</p></section>
    </article>
  );
}
