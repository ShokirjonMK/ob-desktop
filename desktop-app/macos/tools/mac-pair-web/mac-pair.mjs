// Import from the authenticated demo page. Never place the pairing code in a URL.
const origin = 'https://demo.openbudget.uz'
export function macPair(csrf) {
  if (location.origin !== origin || window.top !== window.self || !csrf || !window.isSecureContext)
    throw Error('untrusted_context')
  async function post(path, data) {
    const r = await fetch('/api/desktop/v1/mac-pair/' + path, {
      method: 'POST', mode: 'same-origin', credentials: 'same-origin', redirect: 'error',
      cache: 'no-store', headers: {'Content-Type':'application/json','X-CSRF-Token':csrf},
      body: JSON.stringify(data)
    })
    if (r.status !== 200) throw Error('pair_failed')
    return r.json()
  }
  let id, tx, used = false
  return {
    async start(actionId) {
      if (used || !actionId) throw Error('invalid_action')
      used = true
      const r = await post('start',{action_id:actionId})
      if (!/^[A-Z2-9]{12}$/.test(r.code) || /[IO]/.test(r.code) ||
          !/^[\w-]{22}$/.test(r.id) || !/^[\w-]{43}$/.test(r.tx)) throw Error('invalid_pair')
      id = r.id
      tx = r.tx
      return {code:r.code, check:tx.slice(0,8)}
    },
    // Invoke only on the user's explicit confirmation, after showing the full transaction.
    async confirm(check) {
      if (!id || check !== tx.slice(0,8)) throw Error('mismatch')
      const ref = id
      id = undefined
      const r = await post('options',{id:ref})
      const p = r.publicKey
      if (r.id !== ref || r.tx !== tx || p.rpId !== 'demo.openbudget.uz' ||
          p.userVerification !== 'required' || !/^[\w-]{43}$/.test(p.challenge) ||
          !p.allowCredentials?.length) throw Error('invalid_options')
      const decode = v => Uint8Array.from(atob(v.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0))
      const encode = v => btoa(String.fromCharCode(...new Uint8Array(v))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'')
      const c = await navigator.credentials.get({publicKey:{
        rpId:p.rpId, challenge:decode(p.challenge), userVerification:'required',timeout:60000,
        allowCredentials:p.allowCredentials.map(x=>({type:'public-key',id:decode(x.id)}))
      }})
      const a = c.response
      const done = await post('verify',{id:ref,credential:{id:encode(c.rawId),type:'public-key',
        response:{clientDataJSON:encode(a.clientDataJSON),authenticatorData:encode(a.authenticatorData),
          signature:encode(a.signature),userHandle:a.userHandle ? encode(a.userHandle) : null}}})
      if (done.id !== ref || done.state !== 'verified') throw Error('unverified')
      return {state:'verified'}
    }
  }
}
