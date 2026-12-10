import assert from 'node:assert/strict'
import {macPair} from './mac-pair.mjs'
globalThis.window = {isSecureContext:true}
globalThis.location = {origin:'https://demo.openbudget.uz'}
const id = 'A'.repeat(22), tx = 'B'.repeat(43), code = 'ABCDE2345678'
let rpId = 'demo.openbudget.uz', calls = 0
globalThis.fetch = async (path,opts) => {
  assert.equal(opts.redirect,'error')
  assert.equal(opts.headers['X-CSRF-Token'],'csrf')
  const route = path.split('/').pop()
  const result = {start:{id,tx,code}, options:{id,tx,publicKey:{rpId,userVerification:'required',
    challenge:'C'.repeat(43),allowCredentials:[{id:'AQ'}]}},verify:{id,state:'verified'}}[route]
  assert.ok(result)
  return {status:200,json:async()=>result}
}
Object.defineProperty(globalThis,'navigator',{value:{credentials:{get:async({publicKey:p})=>{
  calls++
  assert.equal(p.challenge.length,32)
  const d = new Uint8Array([1])
  return {rawId:d,response:{clientDataJSON:d,authenticatorData:d,signature:d}}
}}},configurable:true})
const a = macPair('csrf')
const {check} = await a.start('act')
await assert.rejects(a.confirm('wrong'))
assert.equal((await a.confirm(check)).state,'verified')
await assert.rejects(a.confirm(check))
const b = macPair('csrf')
await b.start('act')
rpId = 'evil.test'
await assert.rejects(b.confirm(check))
assert.equal(calls,1)
location.origin = 'https://evil.test'
assert.throws(()=>macPair('csrf'))
console.log('Web mock OK')
