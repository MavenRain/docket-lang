import {test} from "node:test"
import assert from "node:assert/strict"
import {spawnSync} from "node:child_process"
import {createHash,randomBytes} from "node:crypto"
import {mkdtempSync,readFileSync,rmSync,writeFileSync} from "node:fs"
import {tmpdir} from "node:os"
import {join} from "node:path"
import {pathToFileURL} from "node:url"

// Embed the exact build bytes. A data URL allows a real ES module import
// from a local page without an HTTP listener or relaxed file permissions.
function page(nonce,hashes) {
  function encode(path) {
    const data=readFileSync(path)
    hashes[path]=createHash("sha256").update(data).digest("hex")
    return data.toString("base64")
  }
  const module=path=>"data:text/javascript;base64,"+encode(path)
  return `<!DOCTYPE html><html><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy"
 content="default-src 'none'; script-src 'nonce-${nonce}' data: 'wasm-unsafe-eval'; connect-src 'none'; base-uri 'none'">
</head><body><script type="module" nonce="${nonce}">
import * as api from "${module("build/docket.mjs")}"
import {checkClient,checkSnapshot,checkWords,checkSpans,checkAddresses,checkPlans}
  from "${module("test/client-corpus.mjs")}"
document.body.replaceChildren()
function bytes(s) {
  return Uint8Array.from(atob(s),c=>c.charCodeAt(0))
}
function report(value) {
  document.body.dataset.result=encodeURIComponent(JSON.stringify(value))
}
try {
  const input=bytes("${encode("build/client.cases")}")
  const plans=bytes("${encode("build/deploy.vectors")}")
  const client=bytes("${encode("build/docket.wasm")}")
  const deploy=bytes("${encode("build/docket-deploy.wasm")}")
  if (typeof process!=="undefined" || typeof Buffer!=="undefined" ||
      location.protocol!=="file:") throw new Error("unexpected host")
  const allowed=["docket_local_v1.memory.memory","docket_local_v1.snapshot.function",
    ...["fd_read","fd_write","proc_exit"].map(n=>"wasi_snapshot_preview1."+n+".function")]
  for (const [wasm,load,other] of [[client,api.loadCommand,deploy],[deploy,api.loadDeploy,client]]) {
    const imports=WebAssembly.Module.imports(new WebAssembly.Module(wasm))
      .map(i=>[i.module,i.name,i.kind].join(".")).sort()
    if (JSON.stringify(imports)!==JSON.stringify(allowed)) throw new Error("unexpected imports")
    const changed=wasm.slice()
    changed[changed.length-1]^=1
    if (load(changed).code!==134 || load(other).code!==134) throw new Error("command identity")
  }
  const command=api.loadCommand(client)
  const {counts,first,full}=checkClient(api,command,input)
  checkSnapshot(api,command,first)
  checkWords(api,command,first,full)
  checkSpans(api,first)
  checkAddresses(api)
  const deployment=checkPlans(api.loadDeploy(deploy),plans)
  report({userAgent:navigator.userAgent,counts,deployment})
} catch (e) {
  report({failure:String(e).slice(0,300)})
}
</script></body></html>`
}

test("offline browser matches the client and deployment oracles",()=>{
  const chrome=process.env.DOCKET_BROWSER || (process.platform==="darwin" ?
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" : "chromium")
  const dir=mkdtempSync(join(tmpdir(),"docket-browser-"))
  try {
    const path=join(dir,"index.html"), hashes={}
    writeFileSync(path,page(randomBytes(18).toString("base64"),hashes),{mode:0o600})
    const flags=["--headless","--user-data-dir="+join(dir,"profile"),
      "--no-first-run","--no-default-browser-check","--disable-background-networking",
      "--disable-component-update","--disable-sync","--disable-extensions",
      "--disable-default-apps","--no-pings","--host-resolver-rules=MAP * ~NOTFOUND"]
    const run=args=>spawnSync(chrome,[...flags,...args],{
      encoding:"utf8",timeout:300000,maxBuffer:32*1024*1024
    })
    const version=run(["--version"])
    if (version.error) throw version.error
    assert.equal(version.status,0,"check DOCKET_BROWSER")
    const output=run(["--dump-dom",pathToFileURL(path).href])
    if (output.error) throw output.error
    const result=output.stdout.match(/<body data-result="([^"]+)"/)
    assert.ok(output.status===0 && result,"no complete browser result "+output.stderr.slice(-600))
    const report=JSON.parse(decodeURIComponent(result[1]))
    assert.ok(!report.failure,report.failure)
    assert.match(report.userAgent,/Chrome\//)
    assert.equal(report.counts.rows,6730)
    assert.equal(report.deployment.plans,250)
    console.log(JSON.stringify({browser:version.stdout.trim(),hashes,...report}))
  } finally {
    rmSync(dir,{recursive:true,force:true,maxRetries:3})
  }
})
