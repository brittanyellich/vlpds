import { test } from 'node:test'
import assert from 'node:assert/strict'
import { observeVault, gap } from '../src/lib/console/vaultAlarm.ts'

const raw = {vaultBoot:'a'.repeat(22),vaultAlertsDroppedTotal:0}
const node = {node:'only',reachable:true,self:true,raw}
const m = {status:'ok',nodes:[node],unreachable:[],at:100000,time:200000}
const first = observeVault(m,m.at)

test('only a fresh singleton zero can start or continue monitoring',()=>{
  assert.ok(!('stop' in first))
  assert.ok(!('stop' in observeVault({...m,at:m.at+2000,time:m.time+2000},m.at+2000,first)))
  for (const sample of [
    {...m,status:'error'}, {...m,error:true}, {...m,unreachable:['other']},
    {...m,nodes:[]},{...m,nodes:[node,node]}, {...m,nodes:[{...node,self:false}]},
    {...m,nodes:[{...node,reachable:false}]},{...m,nodes:[{...node,raw:{}}]},
    {...m,nodes:[{...node,raw:{...raw,vaultAlertsDroppedTotal:1}}]},
  ]) assert.ok('stop' in observeVault(sample,m.at))
})

test('nonzero counter, restart, replacement and missing coverage latch STOP',()=>{
  for (const n of [
    {...node,node:'replacement'}, {...node,raw:{...raw,vaultBoot:'b'.repeat(22)}},
    {...node,raw:{...raw,vaultAlertsDroppedTotal:2}}, {...node,reachable:false},
  ]) {
    const stopped = observeVault({...m,nodes:[n]},m.at,first)
    assert.ok('stop' in stopped)
    assert.equal(observeVault(m,m.at,stopped),stopped)
  }
})

test('paused poll, stale cached report, missed interval and clock rollback stop',()=>{
  assert.ok('stop' in observeVault(m,m.at+gap,first))
  const cached = observeVault({...m,at:m.at+5000},m.at+5000,first)
  assert.ok('stop' in observeVault({...m,at:m.at+gap},m.at+gap,cached))
  assert.ok('stop' in observeVault({...m,at:m.at+gap,time:m.time+gap},m.at+gap,first))
  assert.ok('stop' in observeVault({...m,time:m.time-1},m.at,first))
})
