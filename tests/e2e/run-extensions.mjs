import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { chromium } from 'playwright'

const BASE = process.env.BASE
const EMAIL = process.env.EMAIL
const ADDY_USER = process.env.ADDY_USER || 'admin'
const PASSWORD = process.env.PASSWORD
const DOMAIN = process.env.DOMAIN
const APIKEY = process.env.APIKEY
const SL_EXT = process.env.SL_EXT
const ADDY_EXT = process.env.ADDY_EXT

if (!BASE || !EMAIL || !PASSWORD || !DOMAIN || !APIKEY || !SL_EXT || !ADDY_EXT) {
  console.error('Missing BASE/EMAIL/PASSWORD/DOMAIN/APIKEY/SL_EXT/ADDY_EXT env')
  process.exit(2)
}

const aliasRe = new RegExp(`[A-Za-z0-9][A-Za-z0-9._+-]*@${DOMAIN.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`)

function ok(label) {
  console.log(`  ok  ${label}`)
}

async function launchExtension(extPath) {
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cf-alias-e2e-'))
  const context = await chromium.launchPersistentContext(userDataDir, {
    headless: true,
    channel: 'chromium',
    args: [`--disable-extensions-except=${extPath}`, `--load-extension=${extPath}`],
  })
  let workers = context.serviceWorkers()
  if (!workers.length) workers = [await context.waitForEvent('serviceworker', { timeout: 15000 })]
  const extensionId = workers[0].url().split('/')[2]
  const page = await context.newPage()
  page.on('dialog', (d) => d.accept())
  return { context, page, extensionId, userDataDir }
}

async function api(pathname, headers) {
  const resp = await fetch(`${BASE}${pathname}`, { headers })
  const text = await resp.text()
  let body = null
  try {
    body = JSON.parse(text)
  } catch {
    body = text
  }
  return { status: resp.status, body }
}

async function simpleLoginScenario() {
  const { context, page, extensionId, userDataDir } = await launchExtension(SL_EXT)
  try {
    await page.goto(`chrome-extension://${extensionId}/popup/popup.html`)
    await page.waitForSelector('input[type=email]', { timeout: 20000 })
    await page.waitForTimeout(800)
    ok('SimpleLogin popup renders login form')

    await page.getByText('Settings', { exact: true }).first().click()
    await page.getByText(/If you self-host SimpleLogin/i).waitFor({ timeout: 10000 })
    const urlInput = page.locator('input').first()
    await urlInput.waitFor({ state: 'visible', timeout: 10000 })
    await urlInput.fill(BASE)
    await page.getByRole('button', { name: /Set API URL/i }).click()
    await page.getByText('API URL saved successfully').waitFor({ timeout: 10000 })
    ok('SimpleLogin extension accepts custom API URL')

    await page.goto(`chrome-extension://${extensionId}/popup/popup.html`)
    await page.waitForSelector('input[type=email]', { timeout: 20000 })
    await page.locator('input[type=email]').fill(EMAIL)
    await page.locator('input[type=password]').fill(PASSWORD)
    await page.getByRole('button', { name: /^Login$/ }).click()
    await page.getByRole('button', { name: /^Create$/ }).waitFor({ timeout: 20000 })
    ok('SimpleLogin extension logs in against self-hosted Worker')

    await page.getByRole('button', { name: /^Create$/ }).click()
    await page.getByText('Alias is created').waitFor({ timeout: 20000 })
    const customBody = await page.locator('body').innerText()
    const customMatch = customBody.match(aliasRe)
    assert(customMatch, 'SimpleLogin created alias not shown in popup')
    const customAlias = customMatch[0]
    assert.equal(customAlias, `app@${DOMAIN}`)
    ok(`SimpleLogin extension creates custom alias ${customAlias}`)

    const sl = await api('/api/v2/aliases?page_id=0', { Authentication: APIKEY })
    assert.equal(sl.status, 200)
    assert(
      (sl.body.aliases || []).some((a) => a.email === customAlias),
      'custom alias created by SimpleLogin extension exists on the server',
    )
    ok('SimpleLogin extension-created custom alias verified server-side')

    // Reload the popup (validates persisted login) and create a random alias.
    await page.goto(`chrome-extension://${extensionId}/popup/popup.html`)
    await page.getByRole('button', { name: /totally random alias/i }).waitFor({ timeout: 20000 })
    await page.getByRole('button', { name: /totally random alias/i }).click()
    await page.waitForTimeout(2500)
    const randomBody = await page.locator('body').innerText()
    const randomMatch = randomBody.match(aliasRe)
    assert(randomMatch, 'SimpleLogin random alias not shown in popup')
    const randomAlias = randomMatch[0]
    assert.notEqual(randomAlias, customAlias)
    ok(`SimpleLogin extension creates random alias ${randomAlias}`)

    const sl2 = await api('/api/v2/aliases?page_id=0', { Authentication: APIKEY })
    assert.equal(sl2.status, 200)
    assert(
      (sl2.body.aliases || []).some((a) => a.email === randomAlias),
      'random alias created by SimpleLogin extension exists on the server',
    )
    ok('SimpleLogin extension-created random alias verified server-side')
  } finally {
    await context.close()
    fs.rmSync(userDataDir, { recursive: true, force: true })
  }
}

async function addyScenario() {
  const { context, page, extensionId, userDataDir } = await launchExtension(ADDY_EXT)
  try {
    await page.goto(`chrome-extension://${extensionId}/app.html`)
    await page.waitForSelector('input[placeholder="Your addy.io username"]', { timeout: 20000 })
    ok('addy.io popup renders login form')

    await page.getByText(/Change Instance/i).first().click()
    await page.waitForTimeout(300)
    const instanceInput = page.locator('input').first()
    assert.equal(await instanceInput.inputValue(), 'https://app.addy.io')
    await instanceInput.fill(BASE)
    await instanceInput.press('Enter')
    await instanceInput.blur()
    await page.waitForTimeout(500)
    ok('addy.io extension accepts custom instance URL')

    await page.locator('input[placeholder="Your addy.io username"]').fill(ADDY_USER)
    await page.locator('input[type=password]').fill(PASSWORD)
    await page.getByRole('button', { name: /Sign In/i }).click()
    await page.getByText('Logged in successfully').waitFor({ timeout: 20000 })
    ok('addy.io extension logs in against self-hosted Worker')

    await page.locator('button[title="Create Alias"]').click()
    await page.getByText('CREATE A NEW ALIAS').waitFor({ timeout: 15000 })
    await page.locator('#alias_description').fill('Playwright E2E')
    await page.getByRole('button', { name: /^Create Alias$/i }).last().click()
    await page.getByText(/This is Your New Alias/i).waitFor({ timeout: 20000 })
    const body = await page.locator('body').innerText()
    const match = body.match(aliasRe)
    assert(match, 'addy.io created alias not shown in popup')
    const alias = match[0]
    ok(`addy.io extension creates alias ${alias}`)

    const found = await api(`/api/v1/aliases?filter[search]=${encodeURIComponent(alias)}&page[size]=25`, {
      Authorization: `Bearer ${APIKEY}`,
    })
    assert.equal(found.status, 200)
    assert(
      (found.body.data || []).some((a) => a.email === alias),
      'alias created by addy.io extension exists on the server',
    )
    ok('addy.io extension-created alias verified server-side')
  } finally {
    await context.close()
    fs.rmSync(userDataDir, { recursive: true, force: true })
  }
}

await simpleLoginScenario()
await addyScenario()
console.log('\nPASS: real browser extensions completed SimpleLogin + addy.io flows')
