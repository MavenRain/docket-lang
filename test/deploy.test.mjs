import test from "node:test"
import assert from "node:assert/strict"
import {readFileSync} from "node:fs"
import {spawnSync} from "node:child_process"
import {checkPlans} from "./client-corpus.mjs"
import {loadCommand,loadDeploy,planDigest,dryRun,request,view,snapshotService} from "../build/docket.mjs"

const binary=readFileSync("build/docket-deploy.wasm")
const planner=loadDeploy(binary)
const corpus=readFileSync("build/deploy.vectors")
let at=0
function block() {
  const end=corpus.indexOf(10,at)
  assert.ok(end>at && end-at<=5)
  const n=Number(corpus.toString("ascii",at,end))
  at=end+1+n
  assert.ok(n>0 && at<=corpus.length)
  return corpus.subarray(end+1,at)
}
const vectors=[]
while (at<corpus.length) vectors.push([block(),block(),block()])
const bytes=s=>Buffer.from(s.slice(2),"hex")
const hash=data=>"0x"+Buffer.from(planDigest(data)).toString("hex")
const run=(cmd,fix)=>planner.run(cmd,fix)
const reports=(cmd,fix)=>{
  const res=run(cmd,fix)
  const report=JSON.parse(Buffer.from(res.bytes))
  assert.equal(res.code,report.code<=1?0:report.code)
  return report
}
const [plan,ok,expectedPlan]=vectors.find(([,,v])=>v.includes('"code":0,') && !v.includes('"setup"'))
const [replay,good]=vectors.find(([,,v])=>v.includes('"code":1,'))
function replies(b) { return b.toString().trimEnd().split("\n").map(s=>JSON.parse(s).result) }
function fixture(rows) {
  return Buffer.from(rows.map((result,id)=>JSON.stringify({jsonrpc:"2.0",id,result})+"\n").join(""))
}
test("portable plan and replay comparisons",()=>{
  console.log(checkPlans(planner,corpus))
  assert.throws(()=>checkPlans(planner,corpus.subarray(0,1)),/plan block length/)
  const wrong={code:0,run:(a,b)=>{
    const r=planner.run(a,b)
    r.bytes[0]^=1
    return r
  }}
  assert.throws(()=>checkPlans(wrong,corpus),/plan 0 byte 0/)
})

test("only the scanned local command links",()=>{
  assert.equal(planner.code,0)
  const names=WebAssembly.Module.imports(new WebAssembly.Module(binary))
    .map(x=>[x.module,x.name,x.kind].join(".")).sort()
  assert.deepEqual(names,["docket_local_v1.memory.memory","docket_local_v1.snapshot.function",
    ...["fd_read","fd_write","proc_exit"].map(x=>"wasi_snapshot_preview1."+x+".function")])
  assert.equal(loadCommand(binary).code,134)
  assert.equal(loadDeploy(readFileSync("build/docket.wasm")).code,134)
  const bad=Buffer.from(binary)
  bad[bad.indexOf("snapshot")]^=1
  assert.equal(loadDeploy(bad).code,134)
  assert.equal(loadDeploy(null).code,134)
  assert.equal(planDigest(new Uint8Array(24577)),null)
  assert.equal(run(plan,new Uint8Array(179)).code,134)
  assert.equal(run(plan,new Uint8Array(16821)).code,136)
  assert.equal(run(plan,new Uint8Array(16820)).code,2)
  assert.equal(run(new Uint8Array(24577),ok).code,128)
  assert.equal(run(new Uint8Array(123),ok).code,128)
  assert.equal(run(new Uint8Array(124),ok).code,128)
  assert.ok(planDigest(new Uint8Array(24576)))
  assert.equal(run(new Uint8Array(24578),ok).code,128)
})
test("match every complete C vector and check payer arithmetic with BigInt",()=>{
  const sorts=new Set(), codes=new Set()
  for (const [cmd,fix,want] of vectors) {
    const got=run(cmd,fix)
    assert.deepEqual(Buffer.from(got.bytes),want)
    if (want.length===1) {
      assert.equal(got.code,want[0])
      continue
    }
    const r=JSON.parse(want)
    assert.equal(got.code,r.code<=1?0:r.code)
    assert.equal("record" in r,r.code===1)
    for (const p of r.payers) {
      for (const field of ["balance","pending","spendable","deficit"]) {
        assert.equal(field in p,r.quoteComplete)
        assert.equal(field+"Wei" in p,r.quoteComplete)
      }
      assert.equal("pendingNonce" in p,r.quoteComplete)
    }
    for (const t of r.obligations) assert.equal("estimate" in t,r.quoteComplete)
    codes.add(r.code)
    assert.equal(r.offline,true)
    assert.equal(r.asset,r.chainId===2017?"TEL":"ETH")
    assert.equal(r.network,r.chainId===2017?"adiri":"sepolia")
    assert.equal(r.signatures+r.broadcasts,0)
    assert.ok(r.polls<=3 && r.waits<=12)
    if (!r.quoteComplete) continue
    assert.equal(r.obligations[0].valueWei,"0")
    assert.equal(replies(fix)[0],hash(cmd))
    const raw=cmd.subarray(cmd.indexOf("\n\n")+2)
    assert.equal(r.build,hash(raw))
    const t=JSON.parse(raw)
    assert.equal(r.build.length,66)
    for (const [i,p] of r.payers.entries()) {
      const reserved=r.obligations.filter(x=>x.payer===i).reduce((n,x)=>
        n+BigInt(x.gasLimit)*BigInt(x.feeCapWei)+BigInt(x.valueWei),0n)
      assert.equal(p.requiredWei,String(reserved))
      const avail=BigInt(p.balanceWei)-BigInt(p.pendingWei)
      const diff=reserved-(avail<0n?0n:avail)
      assert.equal(p.deficitWei,String(diff<0n?0n:diff))
      assert.equal(BigInt(p.deficit.replace(".","")),BigInt(p.deficitWei))
    }
    if (r.code!==1) continue
    sorts.add(t.sorts+":"+r.network)
    assert.equal(r.record.fixture,true)
    assert.equal(r.record.transactionHash,r.transactionHash)
    assert.equal(r.action,"replay")
    assert.equal(r.record.planDigest,hash(cmd))
    assert.equal(r.transactionHash,hash(Buffer.concat([Buffer.of(68,75,70,1),
      bytes(hash(cmd)),bytes(r.expectedAddress)])))
    assert.equal(r.record.writes,0)
    assert.equal(r.record.verifier,null)
    assert.equal(r.record.build,r.build)
    assert.equal(r.record.initialRoot,"0x"+t.initialRoot)
    const b=bytes(r.record.client)
    assert.equal(b.length,124)
    assert.equal(b.subarray(0,4).toString("hex"),"444b4301")
    assert.equal(BigInt("0x"+b.subarray(4,36).toString("hex")),BigInt(r.chainId))
    assert.deepEqual(b.subarray(36,56),bytes(r.expectedAddress))
    assert.equal(b.subarray(56).toString("hex"),t.instance+t.runtimeKeccak256)
    const root=bytes(r.record.initialRoot)
    const image=Buffer.concat([b,root,Buffer.alloc(8)])
    const call=request(b,root,6)
    assert.equal(dryRun(call.bytes,image).code,0)
    assert.equal(view(request(b,root,4).bytes,image).code,130)
  }
  assert.equal(sorts.size,16)
  for (let i=0;i<=19;i++) assert.ok(codes.has(i))
})
test("reject a changed profile, manifest, code, policy, ABI or plan",()=>{
  for (const name of ["version","instance","initialRoot","writers","proofBytes","writes","abi","selectors",
    "gasBound","treeBytes","runtimeKeccak256","creationKeccak256","creation","runtime"]) {
    const bad=Buffer.from(plan)
    const i=bad.indexOf('"'+name+'":')
    assert.ok(i>0)
    bad[i+name.length+3]^=1
    assert.equal(run(bad,ok).code,133)
  }
  assert.equal(run(plan.subarray(0,-1),ok).code,133)
  assert.equal(run(Buffer.concat([plan,Buffer.of(0)]),ok).code,133)
  assert.equal(run(Buffer.from(plan.toString().replace("adiri","other")),ok).code,128)
  assert.equal(run(Buffer.from(plan.toString().replace(" 0x3 "," 0x03 ")),ok).code,128)
  const bad=Buffer.from(plan)
  bad[bad.indexOf(" 0x1 ")+3]=48
  assert.equal(reports(bad,ok).code,2)
  assert.equal(reports(plan,Buffer.concat([ok,Buffer.of(1)])).code,2)
  assert.equal(reports(plan,Buffer.from(ok.toString().replace('"id":2','"id":1'))).code,2)
})
test("one observation and at most three receipt polls, without a retry",()=>{
  const rows=replies(good)
  const index=rows.findIndex(r=>r?.transactionHash)
  rows[index-1]="lost"
  rows.splice(index,0,null,null)
  const a=reports(replay,fixture(rows))
  assert.equal(a.polls,3)
  assert.equal(a.code,1)
  rows.splice(index,0,null)
  const b=reports(replay,fixture(rows))
  assert.equal(b.code,11)
  assert.equal(b.record,undefined)
  assert.equal(b.transactionHash,a.transactionHash)
  assert.equal(b.broadcasts,0)
  assert.equal(reports(replay,fixture(rows.slice(0,index))).code,11)
  const original=replies(good)
  original[index+2]+="00".repeat(33)
  assert.equal(reports(replay,fixture(original)).code,16)
})

test("a valid receipt requires both absent families, zero head and zero count",()=>{
  const original=replies(good)
  const i=original.findIndex(r=>r?.transactionHash)+2
  for (let j=48;j<56;j++) {
    const rows=original.slice(), image=bytes(rows[i])
    image[j]=1
    rows[i]="0x"+image.toString("hex")
    const r=reports(replay,fixture(rows))
    assert.equal(r.code,16)
    assert.equal(r.record,undefined)
  }
  const another=vectors.find(([c,,v])=>v.includes('"code":1,') && c.includes("sepolia"))
  const rows=replies(another[1]), j=rows.findIndex(r=>r?.transactionHash)
  rows[j-2]=rows[j].transactionHash=original[i-2].transactionHash
  const r=reports(another[0],fixture(rows))
  assert.equal(r.code,12)
  assert.equal(r.record,undefined)
  assert.equal(r.polls,0)
})

test("skip a funded payer and finish at the last permitted poll",()=>{
  const [c,f]=vectors.find(([,,v])=>v.includes('"waits":12'))
  const rows=replies(f)
  rows[4]="0x112a887"
  rows.splice(rows.indexOf("claimed"),5)
  const i=rows.findIndex(r=>r?.transactionHash)
  rows.splice(i,0,null,null)
  const r=reports(c,fixture(rows))
  assert.equal(r.payers.length,4)
  assert.deepEqual([r.fundingChecks,r.waits,r.polls,r.code],[3,9,3,1])
  rows[4]="0x0"
  rows.splice(rows.indexOf("claimed"),0,"claimed",null,null,"0x112a887","0x7")
  const longest=fixture(rows)
  assert.equal(rows.length,67)
  assert.ok(longest.length<=16820)
  const all=reports(c,longest)
  assert.deepEqual([all.fundingChecks,all.waits,all.polls,all.code],[4,12,3,1])
  assert.equal(all.transactionHash,r.transactionHash)
})

test("independent RLP for CREATE and the unsigned type 2 payload",()=>{
  function rlp(x) {
    const list=Array.isArray(x)
    const b=list ? Buffer.concat(x.map(rlp)) : Buffer.isBuffer(x) ? x :
      x===0n ? Buffer.alloc(0) : Buffer.from(x.toString(16).padStart(Math.ceil(x.toString(16).length/2)*2,"0"),"hex")
    const base=list?192:128
    if (!list && b.length===1 && b[0]<128) return b
    if (b.length<56) return Buffer.concat([Buffer.of(base+b.length),b])
    return Buffer.concat([Buffer.of(base+57,b.length>>8,b.length&255),b])
  }
  for (const nonce of [0n,1n,127n,128n,255n,256n,2n**64n-2n]) {
    const rows=replies(ok)
    rows[6]=rows[rows.length-2]="0x"+nonce.toString(16)
    const r=reports(plan,fixture(rows))
    const t=JSON.parse(plan.subarray(plan.indexOf("\n\n")+2))
    const address=hash(rlp([bytes(r.payers[0].address),nonce])).slice(-40)
    assert.equal(r.expectedAddress,"0x"+address)
    const body=rlp([BigInt(r.chainId),nonce,1n,3n,6000000n,0n,0n,Buffer.from(t.creation,"hex"),[]])
    assert.equal(r.unsignedDigest,hash(Buffer.concat([Buffer.of(2),body])))
  }
})
test("WASI writes the full plan once and exits 1 on an error or short write",()=>{
  const module=new WebAssembly.Module(binary)
  assert.equal(JSON.parse(expectedPlan).result,"Plan")
  for (const mode of ["complete","error","short"]) {
    const memory=new WebAssembly.Memory({initial:8,maximum:8})
    const data=new DataView(memory.buffer)
    let offset=0, writes=0, status=0
    const instance=new WebAssembly.Instance(module,{
      docket_local_v1:{memory,snapshot:snapshotService(memory,ok)},
      wasi_snapshot_preview1:{
        fd_read(fd,i,count,w) {
          assert.deepEqual([fd,count],[0,1])
          const n=Math.min(data.getUint32(i+4,true),plan.length-offset)
          new Uint8Array(memory.buffer,data.getUint32(i,true),n).set(plan.subarray(offset,offset+n))
          offset+=n
          data.setUint32(w,n,true)
          return 0
        },
        fd_write(fd,i,count,w) {
          assert.equal(++writes,1,"unexpected write retry")
          assert.deepEqual([fd,count],[1,1])
          const n=data.getUint32(i+4,true)
          assert.deepEqual(Buffer.from(memory.buffer,data.getUint32(i,true),n),expectedPlan)
          // A full count on error checks errno independently of the short count.
          data.setUint32(w,mode==="short"?n-1:n,true)
          return mode==="error"?1:0
        },
        proc_exit(code) { status=code }
      }
    })
    instance.exports._start()
    assert.equal(writes,1,mode)
    assert.equal(status,mode==="complete"?0:1,mode+" write exit")
  }
})
test("Wasmtime exits with the refusal and keeps the output",()=>{
  for (const network of ["adiri","sepolia"]) {
    const file=suffix=>readFileSync("build/"+network+"."+suffix)
    const rows=file("jsonl")
    assert.deepEqual(fixture(replies(rows)),rows)
    assert.deepEqual(Buffer.from(run(file("plan"),rows).bytes),file("actual"))
  }
  const invoke=input=>spawnSync("wasmtime",["run","--preload",
    "docket_local_v1=build/adiri.wat","build/docket-deploy.wasm"],{input})
  const empty=invoke(Buffer.alloc(0))
  assert.equal(empty.status,1)
  assert.doesNotMatch(empty.stderr.toString(),/invalid exit status|wasm backtrace/i)
  assert.deepEqual(empty.stdout,Buffer.of(128))
  const other=invoke(readFileSync("build/sepolia.plan"))
  assert.equal(other.status,2)
  const report=JSON.parse(other.stdout)
  assert.equal(report.result,"RpcError")
  assert.equal(report.quoteComplete,false)
  assert.equal(report.record,undefined)
})
