<script lang="ts">
  import {onMount} from 'svelte'
  type Summary = {prior?:string, closure?:boolean, attestation?:boolean, control:string, hash:string, status:string, lane:string, target:string, action:string,
    fields:[string,string][], expires:number, details:unknown}
  let item = $state<Summary>()
  let busy = $state(false)
  let confirm = $state('')
  let message = $state('Loading request…')
  async function post(path:string, data:unknown) {
    const res=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json','X-Latchward':'review'},body:JSON.stringify(data)})
    if(!res.ok) throw Error()
    return res.json()
  }
  onMount(()=>{post('/review',{}).then(data=>{item=data;message=''}).catch(()=>message='Private session unavailable.')})
  async function decide(action:string){
    if(!item || busy)return
    busy=true
    try {
      const request={action,hash:item.hash,prior:item.prior,confirm}
      const options=await post('/start',request)
      const publicKey=PublicKeyCredential.parseRequestOptionsFromJSON(options.publicKey)
      const credential=await navigator.credentials.get({publicKey}) as PublicKeyCredential
      const result=await post('/finish',{...request,credential:credential.toJSON()})
      if(action==='approve'){
        message=item.closure && result.status==='Approved' ? 'Reservation closed. Executor control is unchanged.' : result.status
        item.status=result.status
      } else {
        item=await post('/review',{})
        message=result.status==='Stopped'?'Resume blocked until STOP is confirmed.':''
      }
    } catch {message='No confirmation received. Reload to check status.'}
    finally {busy=false}
  }
</script>
<main>
  <header><strong>Latchward</strong><span>Private review</span></header>
  {#if item}
    <aside>{item.lane} · {item.status} · {item.control}</aside>
    <h1>{item.action}</h1>
    <h2>{item.target}</h2>
    <dl>
      {#each item.fields as pair}
        <div><dt>{pair[0]}</dt><dd>{pair[1]}</dd></div>
      {/each}
      <div><dt>Expires</dt><dd>{new Date(item.expires*1000).toISOString()}</dd></div>
    </dl>
    <details><summary>Exact intent and hash</summary><code>{item.hash}</code><pre>{JSON.stringify(item.details,null,2)}</pre></details>
    {#if item.lane==='Red'}
      <label>Type the target to confirm<input bind:value={confirm} autocomplete="off"/></label>
    {/if}
    <button disabled={busy||item.status!=='Pending'||(item.lane==='Red'&&confirm!==item.target)} onclick={()=>decide('approve')}>{item.closure ? 'Attest and close with passkey' : item.attestation ? 'Attest revocation with passkey' : 'Approve with passkey'}</button>
    <footer>
      <button disabled={busy} onclick={()=>decide('stop')}>STOP</button>
      <button disabled={busy || !['Broker paused','STOP effective'].includes(item.control)} onclick={()=>decide('resume')}>Resume</button>
    </footer>
  {/if}
  <p role="status">{message}</p>
</main>
<style>
  :global(body){margin:0;background:#f6f8f6;color:#172f30;font:16px/1.4 system-ui}
  main{max-width:32rem;margin:auto;padding:0 1rem 1rem;overflow-wrap:anywhere}
  header,footer{display:flex;justify-content:space-between;gap:.8rem}
  header{padding:1rem 0;border-bottom:1px solid #cad8d2}
  header span,dt,aside{color:#45635e}
  aside{font-size:.82rem;font-weight:650;letter-spacing:.04em;margin-top:1rem;text-transform:uppercase}
  h1{margin:.2rem 0;font-size:1.5rem}h2{font-size:1rem;margin:0}
  dl{background:white;padding:0 .8rem;border:1px solid #dae4dd;border-radius:12px}
  dl div{display:grid;grid-template-columns:6rem 1fr;gap:.5rem;padding:.52rem 0;border-bottom:1px solid #edf2ef;font-size:.875rem}
  dl div:last-child{border:none}dd{margin:0;font-family:ui-monospace,monospace;font-size:.8rem}
  details,summary{margin:.6rem 0}summary{cursor:pointer}pre{white-space:pre-wrap;overflow-wrap:anywhere}
  input,button{width:100%;box-sizing:border-box;padding:.8rem;border-radius:9px;font:inherit;margin:.5rem 0}
  button{border:none;background:#115c50;color:white;font-weight:650;cursor:pointer}
  button:disabled{opacity:.6;cursor:default}footer button{color:#204943;background:#e3ece8}footer button:first-child{color:#9b1d2e;background:#f9e6ea}
</style>
