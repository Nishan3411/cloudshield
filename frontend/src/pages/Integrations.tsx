import { useApp } from '../context'
import { plural, useApi } from '../lib'
import { Block, Code, Head, Link, Load } from '../ui'

const CI = `# .github/workflows/terraform.yml
jobs:
  cloudshield:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v7
        with: {repository: Nishan3411/cloudshield, path: cloudshield}
      - uses: actions/setup-go@v7
        with: {go-version-file: cloudshield/scanner/go.mod}
      - run: go build -C cloudshield/scanner -o ../cloudshield-iac ./cmd/cloudshield-iac
      - uses: actions/checkout@v7
        with: {path: code}
      - run: cloudshield/cloudshield-iac scan --policies cloudshield/policies code
`
export function Integrations() {
  const forwarding = useApi<{ enabled: boolean; waiting: number; last_error: string | null }>('/forwarding'), { me } = useApp()
  const curl = `curl -s -c jar -H 'X-CloudShield: 1' -H 'Content-Type: application/json' \\
  -d '{"username":"${me.username}","password":"YOUR PASSWORD"}' ${location.origin}/api/v1/auth/login
curl -s -b jar '${location.origin}/api/v1/findings?status=open&severity=critical'`
  return (
    <>
      <Head title="Integrations" lead="Ways to get findings out of CloudShield and checks into your work." />
      <Block title="SentinelX" note="Sends new and resolved findings to a SentinelX server after each scan.">
        <Load from={forwarding} rows={1}>{(f) => f.enabled ? <p><b className="ok">On.</b> {plural(f.waiting, 'event')} waiting{f.last_error ? `. Last problem: ${f.last_error}` : '.'}</p> : <><p><b>Off.</b> Set both values before the server starts. They are kept in its environment, so this page can show the state but not change it.</p><Code label="Environment" text={'SENTINELX_URL=https://sentinelx.example.com\nSENTINELX_TOKEN=an ingest token'} /></>}</Load>
      </Block>
      <Block title="Terraform in CI" note="The program behind the Terraform page. It ends with an error when something is of medium severity or worse, and it can write SARIF for code scanning.">
        <Code label="GitHub Actions, as a starting point" text={CI} file="terraform.yml" /><p>Try your files first in the <Link to="/terraform">Terraform check</Link>. This workflow has not been run on GitHub yet.</p>
      </Block>
      <Block title="API" note="This application uses the same API. There are no separate API keys: sign in, keep the cookie and send the header."><p><a href="/api/openapi.json" target="_blank" rel="noreferrer">Description in OpenAPI form</a></p><Code label="Critical findings from a shell" text={curl} /></Block>
      <Block title="Cloud accounts"><p>AWS, Azure and Google Cloud are read through their own SDKs, read-only. <Link to="/accounts">See what is connected</Link></p></Block>
    </>
  )
}
