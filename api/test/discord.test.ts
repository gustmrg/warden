import assert from 'node:assert/strict'
import { test } from 'node:test'
import { toPayload } from '../src/services/alerts/discord.js'
import type { AlertFinding } from '../src/services/alerts/types.js'

const finding: AlertFinding = {
  findingId: '1', canonicalId: 'CVE-1', packageName: 'pkg', version: '1', fixedVersion: '2',
  severity: 'critical', inKev: true, isDev: false, url: null,
}
function render(findings: AlertFinding[]) {
  return toPayload({ kind: 'new_findings', project: { name: 'api', url: null }, findings }).embeds![0]!
}

const lineLength = render([finding]).description.length
for (const overflow of [0, 1]) {
  test(`render a batch crossing the description limit by ${overflow} characters`, () => {
    const first = { ...finding, packageName: 'pkg' + 'x'.repeat(4096 - 2 * lineLength - 1 + overflow) }
    const embed = render([first, finding])
    assert.ok(embed.description.startsWith('**[KEV]** CVE-1'))
    assert.equal(embed.description.length, overflow ? 4096 - lineLength : 4096)
    assert.equal(embed.footer?.text, overflow ? '+1 outros no painel' : undefined)
  })
}

test('preserve the first identifier when its full line exceeds the limit', () => {
  const embed = render([{ ...finding, url: 'x'.repeat(5000) }, finding])
  assert.equal(embed.description.split('\n')[0], '**[KEV]** CVE-1')
  assert.equal(embed.footer, undefined)
})

test('show at most fifteen findings', () => {
  const embed = render(Array(16).fill(finding))
  assert.equal(embed.description.split('\n').length, 15)
  assert.equal(embed.footer?.text, '+1 outros no painel')
})
