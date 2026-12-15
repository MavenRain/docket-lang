import {test} from "node:test"
import {strict as assert} from "node:assert"
import {readFileSync,writeFileSync} from "node:fs"
import {spawnSync} from "node:child_process"
import * as client from "../build/docket.mjs"
import {checkClient,checkSnapshot,checkWords,checkSpans,checkAddresses,match} from "./client-corpus.mjs"

const {dryRun,loadCommand,snapshotService}=client

const wasm=readFileSync("build/docket.wasm")
const binary=new WebAssembly.Module(wasm)
const command=loadCommand(wasm)
const cases=readFileSync("build/client.cases")
let first, full

test("T1, evaluator, Wasm and ES module, complete observations", () => {
  const checked=checkClient(client,command,cases)
  first=checked.first
  full=checked.full
  checkSnapshot(client,command,first)
  console.log(checked.counts)
})

test("an altered JS or Wasm reply fails at the first different byte",()=>{
  function altered(run) {
    return (a,b)=>{
      const r=run(a,b)
      r.bytes[0]^=1
      return r
    }
  }
  assert.throws(()=>checkClient({...client,dryRun:altered(dryRun)},command,cases),
                /JS row 0 byte 0/)
  assert.throws(()=>checkClient(client,{code:0,run:altered(command.run)},cases),
                /Wasm row 0 byte 0/)
})

test("words and boundary refusals", () => checkWords(client,command,first,full))
test("snapshot spans and untouched failure outputs", () => checkSpans(client,first))
test("snapshot addresses must fit before conversion", () => checkAddresses(client))

test("WASI errno, nonsense counts, unknown status, no retry after output failure", () => {
  for (const [fault,want] of [["ok",68],["read",137],["count",137],["status",134],["bad",135],
      ["dirty",134],["missing",136],["large",134],["write",138],["partial",138]]) {
    const memory=new WebAssembly.Memory({initial:8,maximum:8})
    const [cmd,snap,expected]=first
    const v=new DataView(memory.buffer), bytes=new Uint8Array(memory.buffer)
    let at=0, writes=0, code=0
    const inst=new WebAssembly.Instance(binary,{
      docket_local_v1:{memory,snapshot(a,n,b,m,w) {
        if (fault==="status") return 3
        if (fault==="bad") return 1
        if (fault==="missing") return 2
        if (fault==="dirty") { bytes[b]=0; return 2 }
        if (fault==="large") { v.setUint32(w,m+1,true); return 0 }
        return snapshotService(memory,snap)(a,n,b,m,w)
      }},
      wasi_snapshot_preview1:{
        fd_read(fd,i,k,w) {
          if (fault==="read") return 1
          if (fault==="count") return 0
          const len=Math.min(7,cmd.length-at)
          bytes.set(cmd.subarray(at,at+len),v.getUint32(i,true))
          at+=len
          v.setUint32(w,len,true)
          return 0
        },
        fd_write(fd,i,k,w) {
          writes++
          const n=v.getUint32(i+4,true), p=v.getUint32(i,true)
          if (fault==="write") return 1
          code=bytes[p]
          if (fault==="ok") match(bytes.slice(p,p+n),expected,"short reads")
          v.setUint32(w,n-flagPartial(),true)
          return 0
        },
        proc_exit(n) { code=n }
      }
    })
    function flagPartial() { return fault==="partial"?1:0 }
    inst.exports._start()
    assert.equal(code,want,fault)
    assert.equal(writes,1)
  }
})

test("check imports before linking and reject changed code", () => {
  assert.deepEqual(WebAssembly.Module.imports(binary).map(x => x.module+"."+x.name).sort(),
    ["docket_local_v1.memory","docket_local_v1.snapshot","wasi_snapshot_preview1.fd_read",
     "wasi_snapshot_preview1.fd_write","wasi_snapshot_preview1.proc_exit"])
  const scan=spawnSync("build/notraptool",["--stark","build/docket.wasm"],{encoding:"utf8"})
  assert.equal(scan.status,0)
  const site=Number(scan.stdout.match(/first constant (\d+)/)[1])
  // Match the length byte too. The WASI module name contains "snapshot".
  const fields=["fd_read","fd_write","proc_exit","snapshot","memory",
                "docket_local_v1","wasi_snapshot_preview1"]
  const imports=fields.map(s => wasm.indexOf(String.fromCharCode(s.length)+s)+1)
  for (const index of [...imports,site]) {
    const bad=Buffer.from(wasm)
    assert.ok(index>0)
    if (index===site) bad[index]=0
    else {
      bad[index]=88
      assert.ok(WebAssembly.validate(bad))
    }
    writeFileSync("build/negative.wasm",bad)
    assert.equal(spawnSync("build/notraptool",["--stark","build/negative.wasm"]).status,1)
    assert.equal(loadCommand(bad).code,134)
  }
})
