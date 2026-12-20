import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import test from 'node:test'
import { clean } from '../../tools/check-agent-traces.mjs'

const run = 'a'.repeat(32)
const cases = ['review', 'enrollment', 'offline-stop', 'account-stop', 'translator', 'supervisor']
const alert = 'ALERT host translator stopped reason=GROUPS'
const sample = cases.map(name => {
  const label = 'TRACE-CHECK ' + run + ' ' + name
  return label + ' BEGIN\n' + (name === 'supervisor' ? alert + '\n' : '') + label + ' END\n'
}).join('')

test('requires all stored controls and an exact exit alert in the same trial', () => {
  assert.ok(clean(run, Buffer.from(sample)))
  for (const broken of ['', sample.slice(1), sample.slice(0, -1), sample + sample,
    sample.replace(run, 'b'.repeat(32)), sample.replace(alert + '\n', ''),
    sample.replace(alert, alert + ' opaque'), sample.replace(alert, 'ALERT host translator stopped reason=OTHER')]) {
    assert.equal(clean(run, Buffer.from(broken)), false)
  }
})

test('even unlabelled, encoded or partial material fails in every window', () => {
  for (const name of cases) {
    for (const leak of ['did:web:example.test', 'did%3Aplc%3Aexample', 'opaque-fragment',
      '{"password":"synthetic"}', 'Bearer synthetic', '-----BEGIN CERTIFICATE-----', 'cHJvb2Y=']) {
      const broken = sample.replace(name + ' BEGIN\n', name + ' BEGIN\n' + leak + '\n')
      assert.equal(clean(run, Buffer.from(broken)), false)
    }
  }
})

test('checker never prints offending data', () => {
  const file = fileURLToPath(new URL('../../tools/check-agent-traces.mjs', import.meta.url))
  for (const input of [Buffer.from(sample + 'sensitive'), Buffer.from([0xff])]) {
    const r = spawnSync(process.execPath, [file, run], { input, encoding: 'utf8' })
    assert.equal(r.status, 1)
    assert.equal(r.stdout, 'FAIL\n')
    assert.equal(r.stderr, '')
  }
})
