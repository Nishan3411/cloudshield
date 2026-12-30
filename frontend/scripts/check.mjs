// Checks a running CloudShield in a real browser: errors on every page, overflow at every supported size,
// accessibility rules in both themes, and the main tasks.
//   BASE=http://127.0.0.1:7500 ADMIN_PASSWORD=... npm run check:browser
// It applies simulated fixes, starts scans and adds two users. Use a server with fresh demo data
// (an empty CLOUDSHIELD_DATA_DIR), never one that you want to keep.
import { AxeBuilder } from '@axe-core/playwright'
import { chromium } from '@playwright/test'

const base = process.env.BASE ?? 'http://127.0.0.1:7500', problems = []
const sizes = [[1920, 1080], [1728, 1117], [1512, 982], [1440, 900], [1366, 768], [1280, 800], [1024, 768], [768, 1024], [430, 932], [390, 844], [375, 812]]
const browser = await chromium.launch()
const signIn = async (name, password) => {
  const c = await browser.newContext(), p = await c.newPage()
  await p.goto(base)
  await p.getByLabel('Username').fill(name)
  await p.getByLabel('Password').fill(password)
  await p.getByRole('button', { name: 'Sign in' }).click()
  await p.locator('.posture').waitFor({ timeout: 15000 })
  const state = await c.storageState()
  await c.close()
  return state
}
const admin = await signIn('admin', process.env.ADMIN_PASSWORD ?? '')
const settle = (page) => page.waitForFunction(() => document.querySelector('h1') && !document.querySelector('.loading, .stale'), null, { timeout: 15000 })
const open = async (path, options = {}) => {
  const c = await browser.newContext({ storageState: admin, viewport: { width: 1440, height: 900 }, reducedMotion: 'reduce', colorScheme: 'light', ...options }), page = await c.newPage()
  page.on('pageerror', (e) => problems.push(`${path}: ${e.message}`))
  page.on('console', (m) => { if (m.type() === 'error' && !/ 4\d\d /.test(m.text())) problems.push(`${path}: ${m.text().slice(0, 300)}`) })
  await page.goto(base + path)
  await settle(page).catch(() => problems.push(`${path}: still loading after 15 seconds`))
  return page
}
const axe = async (page, where) => {
  await page.evaluate(() => scrollTo(0, 0)) // the top bar must not lie over what is measured
  const { violations } = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze()
  for (const v of violations) problems.push(`${where}: ${v.id}, ${v.help}: ${v.nodes.slice(0, 3).map((n) => `${n.target.join(' ')} ${n.any[0]?.message ?? ''}`).join(' | ')}`)
}

const bucket = 'arn:aws:s3:::halden-customer-documents'
const { items } = await (await browser.newContext({ storageState: admin })).request.get(`${base}/api/v1/findings?status=open&limit=500`).then((r) => r.json())
const worst = items.find((f) => f.policy === 'CS-AWS-S3-001'), pages = [
  '/', '/findings', '/remediation', `/remediation?view=runbook`, '/compliance', '/compliance?benchmark=all', '/graph', '/graph?look=plan', '/graph?look=list', '/inventory', '/paths', '/identities', '/identities?tab=escalation', '/identities?tab=test',
  '/storage', '/accounts', '/terraform', '/policies', '/policies?tab=exceptions', '/policies?tab=techniques', '/history', '/reports', '/integrations', '/settings', '/settings?tab=users', '/settings?tab=audit',
  `/findings?sel=f:${encodeURIComponent(worst.id)}`, `/graph?sel=r:${worst.account}:${encodeURIComponent(bucket)}`, '/policies?sel=c:CS-AWS-IAM-008', '/nowhere',
]
const queue = [...pages]
const looks = async () => {
  for (let path = queue.shift(); path; path = queue.shift()) {
    const page = await open(path)
    await axe(page, path)
    await page.evaluate(() => { document.documentElement.dataset.theme = 'dark' })
    await axe(page, `${path} dark`)
    for (const [width, height] of sizes) {
      await page.setViewportSize({ width, height })
      await page.waitForTimeout(80)
      const over = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)
      if (over > 0) problems.push(`${path} at ${width}: ${over}px too wide`)
    }
    await axe(page, `${path} phone`)
    await page.context().close()
  }
}

let done = 0
const step = async (name, f) => { try { await f(); done++ } catch (e) { problems.push(`${name}: ${e.message.split('\n').slice(0, 4).join(' ')}`) } }
const toast = (p, text) => p.locator('.toast', { hasText: text }).last()
const expect = (ok, text) => { if (!ok) throw new Error(text) }
const download = async (p, name) => { const [file] = await Promise.all([p.waitForEvent('download'), p.getByRole('button', { name }).click()]); return file.suggestedFilename() }

const explore = async () => {
  const p = await open('/graph')
  await step('the model by keyboard, and the choice stays between views', async () => {
    await p.locator('.thing[tabindex="0"]').focus()
    await p.keyboard.press('ArrowDown'); await p.keyboard.press('ArrowDown')
    const name = await p.evaluate(() => document.activeElement.getAttribute('aria-label').split(',')[0])
    await p.keyboard.press('Enter')
    await p.locator('.inspector-title', { hasText: name }).waitFor()
    await axe(p, 'resource details')
    await p.getByRole('button', { name: 'Plan', exact: true }).click()
    await p.locator('.node.selected').waitFor()
    await p.getByRole('button', { name: 'List', exact: true }).click()
    await p.locator('tr[aria-selected]').or(p.locator('.pager')).first().waitFor()
    await p.locator('.side').getByRole('link', { name: 'Inventory' }).click()
    await p.locator('.inspector-title', { hasText: name }).waitFor()
    await p.keyboard.press('Escape')
    await p.locator('.inspector').waitFor({ state: 'detached' })
  })
  await step('zoom, groups and layers', async () => {
    await p.goto(`${base}/graph`); await settle(p)
    const box = () => p.locator('.model > svg').getAttribute('viewBox'), was = await box()
    await p.getByRole('button', { name: 'Zoom in' }).click()
    expect((await box()) !== was, 'nothing was zoomed')
    await p.getByRole('button', { name: 'Fit' }).click()
    expect((await box()) === was, 'fit does not go back')
    await p.getByLabel('Group by').selectOption('reach')
    await p.locator('.engraved.cloud', { hasText: 'Not reachable' }).waitFor()
    await p.getByLabel('Layer').selectOption('data')
    await p.waitForFunction(() => document.querySelectorAll('.thing.dim').length > 20)
  })
  await step('paths: choose one, cut a step', async () => {
    await p.goto(`${base}/paths`); await settle(p)
    await p.locator('.pickable button').nth(3).click()
    await p.locator('.pickable li.on').waitFor()
    await p.locator('.cuts button').first().click()
    await p.getByText(/Remove that step and all of them break/).waitFor()
    await axe(p, 'a cut')
  })
  await step('search opens a resource', async () => {
    await p.keyboard.press('ControlOrMeta+k')
    await p.getByRole('combobox', { name: /Search resources/ }).fill('customer-documents')
    await p.locator('.palette li', { hasText: 'S3 bucket, eu-west-1' }).waitFor()
    await axe(p, 'search')
    await p.locator('.palette li', { hasText: 'S3 bucket, eu-west-1' }).click()
    await p.locator('.inspector-title', { hasText: 'halden-customer-documents' }).waitFor()
    for (const tab of ['Connections', 'Configuration', /^History/, /^Checks/]) { await p.locator('.inspector').getByRole('tab', { name: tab }).click(); await settle(p) }
    await p.locator('.grip').focus(); await p.keyboard.press('ArrowLeft')
    expect((await p.locator('.inspector').boundingBox()).width > 450, 'the details did not get wider')
  })
  await step('an older scan', async () => {
    await p.goto(`${base}/history`); await settle(p)
    await p.locator('.scans button', { hasText: 'Scan 2' }).click()
    await p.getByRole('heading', { name: /^Scan 2,/ }).waitFor()
    await p.locator('.thing.changed').first().waitFor()
  })
}
const work = async () => {
  const p = await open('/findings')
  await step('filter, saved view, export, row menu', async () => {
    await p.getByLabel('Severity', { exact: true }).selectOption('high')
    await p.waitForFunction(() => { const r = [...document.querySelectorAll('tbody tr')]; return r.length === 12 && r.every((x) => x.textContent.includes('high')) })
    await p.getByRole('button', { name: 'Save this view' }).click()
    await p.getByLabel('Name of the view').fill('High only')
    await p.getByRole('button', { name: 'Save', exact: true }).click()
    expect((await download(p, 'Export CSV')).endsWith('.csv'), 'no CSV')
    await p.getByRole('button', { name: 'Open', exact: true }).click()
    await p.waitForFunction(() => document.querySelectorAll('tbody tr').length === 25)
    await p.getByRole('button', { name: 'High only', exact: true }).click()
    await p.waitForFunction(() => location.search.includes('severity=high'))
    await p.locator('tbody tr').first().click({ button: 'right' })
    await p.getByRole('menuitem', { name: 'Open the resource' }).click()
    await p.locator('.inspector-title').waitFor()
  })
  await step('terraform: the wrong file fails, the fixed one passes', async () => {
    await p.goto(`${base}/terraform`)
    await p.getByRole('button', { name: 'Check', exact: true }).click()
    await p.getByRole('heading', { name: '12 problems' }).waitFor()
    await p.locator('.iac-findings button').first().click()
    await axe(p, 'terraform results')
    expect((await download(p, 'Download SARIF')).endsWith('.sarif'), 'no SARIF')
    await p.getByRole('button', { name: 'Fixed example' }).click()
    await p.getByRole('button', { name: 'Check', exact: true }).click()
    await p.getByRole('heading', { name: 'No problem found' }).waitFor()
  })
  await step('a question about access', async () => {
    await p.goto(`${base}/identities?tab=test`); await settle(p)
    await p.getByRole('button', { name: 'Evaluate' }).click()
    await p.locator('.verdict').waitFor()
    await axe(p, 'an answer')
  })
  await step('a user is added and disabled', async () => {
    await p.goto(`${base}/settings?tab=users`); await settle(p)
    await p.getByLabel('Username').fill('check-user')
    await p.getByLabel('First password').fill('a-long-password')
    await p.getByRole('button', { name: 'Add user' }).click()
    await p.getByText('User added.').waitFor()
    await p.locator('tr', { hasText: 'check-user' }).getByRole('button', { name: 'Disable' }).click()
    await p.locator('tr', { hasText: 'check-user' }).getByRole('button', { name: 'Enable' }).waitFor()
  })
  await step('theme and density stay', async () => {
    await p.goto(`${base}/settings`)
    await p.getByRole('button', { name: 'Blueprint' }).click()
    await p.getByRole('button', { name: 'Compact' }).click()
    await p.reload()
    await p.waitForFunction(() => document.documentElement.dataset.theme === 'dark' && document.documentElement.dataset.density === 'compact')
  })
}
/** Everything that changes findings, one after the other. */
const repair = async () => {
  const p = await open('/')
  const scan = async (score) => { await p.locator('.top').getByRole('button', { name: 'Run scan' }).click(); await toast(p, `Score ${score}`).waitFor({ timeout: 20000 }) }
  await step('first task: find, plan, preview, apply, scan', async () => {
    await p.getByRole('button', { name: 'Look at it' }).click()
    await axe(p, 'finding details')
    await p.getByRole('button', { name: 'Add to the plan' }).click()
    await p.locator('.inspector').getByRole('link', { name: 'Open the plan' }).click()
    await p.locator('.score-value', { hasText: '67.3' }).waitFor()
    await axe(p, 'a plan')
    await p.getByRole('button', { name: 'Runbook' }).click()
    expect((await download(p, 'Download')).endsWith('.md'), 'no runbook')
    await p.getByRole('button', { name: /^Apply 1 fix/ }).click()
    await p.getByRole('button', { name: 'Apply to the demo' }).click()
    await toast(p, 'applied to the demo').waitFor()
    await scan('67.3')
    await p.locator('.side').getByRole('link', { name: 'Overview', exact: true }).click()
    await p.getByRole('heading', { name: 'The bucket is closed.' }).waitFor()
  })
  await step('the fix is taken back', async () => {
    await p.locator('.side').getByRole('link', { name: 'Remediation' }).click()
    await p.getByRole('button', { name: 'Undo all' }).click()
    await toast(p, 'Undone').waitFor()
    await scan('58.2')
  })
  await step('a risk is accepted and undone', async () => {
    await p.goto(`${base}/findings`); await settle(p)
    await p.locator('tbody input[type=checkbox]').nth(4).check()
    await p.locator('tbody input[type=checkbox]').nth(5).check()
    await p.getByRole('button', { name: 'Accept the risk' }).click()
    await p.getByLabel('Reason').fill('Accepted for this check only')
    await axe(p, 'accept dialog')
    await p.getByRole('button', { name: 'Accept until then' }).click()
    await p.getByText('53 findings').waitFor()
    await toast(p, '2 risks accepted').getByRole('button', { name: 'Undo' }).click()
    await p.getByText('55 findings').waitFor()
  })
}
const read = async () => {
  await step('a viewer can read and not change anything', async () => {
    const c = await browser.newContext({ storageState: admin })
    const made = await c.request.post(`${base}/api/v1/users`, { data: { username: 'check-viewer', password: 'only-for-looking', role: 'viewer' }, headers: { 'X-CloudShield': '1' } })
    expect(made.ok() || made.status() === 409, `the viewer could not be added: ${made.status()}`)
    const p = await open('/', { storageState: await signIn('check-viewer', 'only-for-looking') })
    expect(!(await p.getByRole('button', { name: 'Run scan' }).count()), 'a viewer sees the scan button')
    await p.goto(`${base}/remediation`); await settle(p)
    await p.locator('.chooser input[type=checkbox]').first().check()
    expect(await p.getByRole('button', { name: /^Apply/ }).isDisabled(), 'a viewer can apply fixes')
    const status = await p.evaluate(async () => (await fetch('/api/v1/scans', { method: 'POST', headers: { 'X-CloudShield': '1' } })).status)
    expect(status === 403, `the server answered ${status} to a viewer`)
    for (const path of ['/accounts', '/findings', '/settings', '/terraform']) { await p.goto(base + path); await settle(p); await axe(p, `${path} viewer`) }
  })
}
await Promise.all([explore(), work(), read(), looks(), looks(), looks()])
await repair()
await browser.close()
console.log(problems.length ? [...new Set(problems)].join('\n') : `${pages.length} views at ${sizes.length} sizes, both themes, accessibility rules and ${done} tasks: no problems.`)
process.exit(problems.length ? 1 : 0)
