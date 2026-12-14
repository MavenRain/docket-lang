import {test} from "node:test"
import {strict as assert} from "node:assert"
import {readFileSync,writeFileSync} from "node:fs"
import {spawnSync} from "node:child_process"
import {dryRun,view,request,program,encodeWord,decodeWord,loadCommand,snapshotService} from "../build/docket.mjs"

const wasm=readFileSync("build/docket.wasm")
const binary=new WebAssembly.Module(wasm)
const command=loadCommand(wasm)
const cases=readFileSync("build/client.cases")
const same=(a,b) => Buffer.compare(a,b)===0
let first, full
function match(a,b,what) {
  if (same(a,b)) return
  const i=Array.prototype.findIndex.call(b,(x,j) => x!==a[j])
  assert.fail(what+" byte "+i+" got "+a[i]+" expected "+b[i]+" lengths "+a.length+" "+b.length)
}

// Read the C oracle with Node's byte operations. Check the typed JS
// results independently of the module's own encoder and decoder.
function decoded(input,want,js,visible,label) {
  const q=js.proposal, t=want[36], pub=want.subarray(38,38+want[37])
  let at=38+pub.length
  const reply=want.subarray(at+1,at+1+want[at])
  at+=reply.length+1
  const start=at, ranks=want.readUInt16BE(at+48), count=want.readUInt16BE(at+52)
  assert.equal(js.localOnly,!input[59])
  match(js.programId,want.subarray(4,36),"identity "+label)
  match(js.publicBytes,pub,"public "+label)
  match(visible.bytes,pub,"view "+label)
  assert.equal(visible.code,pub[0])
  assert.equal(visible.localOnly,js.localOnly)
  assert.deepEqual(Object.keys(visible).sort(),["bytes","code","localOnly"])
  assert.equal(q.type,t)
  assert.equal(q.tag,reply[0])
  match(q.reply,reply,"reply "+label)
  function scalar(x,word,opaque) {
    assert.equal(word.length,32)
    if (opaque) match(x,word,"opaque "+label)
    else assert.equal(x,BigInt("0x"+word.toString("hex")),label)
  }
  if (q.tag || !t || (t>=3 && !reply[1])) assert.equal(q.value,null)
  else scalar(q.value,reply.subarray(t>=3?2:1),t===2 || t===4)
  match(q.root,want.subarray(at,at+48),"root "+label)
  assert.equal(q.head,want.readUInt16BE(at+50))
  at+=54+64*ranks
  at+=2+33*want.readUInt16BE(at)
  match(q.image,want.subarray(start,at),"image "+label)
  assert.equal(q.map.length,ranks)
  assert.equal(want.readUInt16BE(at),ranks)
  at+=2
  for (const [key,value] of q.map) {
    scalar(key,want.subarray(at,at+32),input[56])
    scalar(value,want.subarray(at+32,at+64),input[57])
    at+=64
  }
  assert.equal(q.queue.length,count)
  assert.equal(want.readUInt16BE(at),count)
  at+=2
  for (const value of q.queue) {
    scalar(value,want.subarray(at,at+32),input[58])
    at+=32
  }
  assert.equal(at,want.length)
}

test("T1, evaluator, Wasm and ES module, complete observations", () => {
  let at=0, rows=0, rejected=0, rings=0, linear=0, writers=0, stops=0, direct=0
  const modes=new Set(), sizes=new Set()
  function take() {
    const n=cases.readUInt16BE(at)
    at+=2
    assert.ok(n && at+n<=cases.length)
    const b=cases.subarray(at,at+n)
    at+=n
    return b
  }
  assert.equal(command.code,0)
  while (at<cases.length) {
    const a=take(), b=take(), want=take(), label="row "+rows++
    const old=Buffer.concat([a,b]), js=dryRun(a,b)
    const wasi=command.run(a,b), visible=view(a,b)
    match(wasi.bytes,want,"Wasm "+label)
    assert.equal(wasi.code,want.length===1?want[0]:0)
    assert.equal(js.code,wasi.code)
    match(js.bytes,want,"JS "+label)
    match(Buffer.concat([a,b]),old,"inputs "+label)
    if (want.length===1) {
      rejected++
      assert.equal(visible.code,want[0])
      match(visible.bytes,want,"refused "+label)
      assert.ok(!visible.proposal)
      assert.ok(!js.proposal)
      if (a.length===1714) sizes.add("excess")
      continue
    }
    decoded(a,want,js,visible,label)
    if (b.length===16820 && want.length===29095) sizes.add("maximum")
    if (a.length===1713) sizes.add("limit")
    if (!first) first=[a,b,want]
    if (js.proposal.tag===2) full=[a,b]
    if (js.proposal.tag) {
      stops++
      match(js.proposal.image,b.subarray(124),"rollback "+label)
    }
    if (want[38]===130) writers++
    if (a[59]) rings++
    else linear++
    modes.add(a.subarray(56,60).toString("hex"))
    const identity=a.subarray(0,124), root=b.subarray(124,172)
    if (a[127]) {
      const op=a[127]-1, args=[]
      for (let j=176;j<a.length;j+=32)
        args.push(decodeWord(a[op===3?58:j===176?56:57],a.subarray(j,j+32)))
      match(request(identity,root,op,...args).bytes,a,"wrapper "+label)
      direct++
    } else match(program(identity,root,a[176],a.subarray(177)).bytes,a,"tree "+label)
  }
  assert.ok(rings>=3171 && linear>=3188 && writers>=5963 && stops>=1447 &&
            rejected>=371 && direct>=56 && modes.size===16 && sizes.size===3)
  console.log({rows,rings,linear,writers,stops,rejected,direct})
})

test("words and boundary refusals", () => {
  const max=(1n<<256n)-1n
  for (const n of [0n,1n,1n<<255n,max])
    assert.equal(decodeWord(0,encodeWord(0,n)),n)
  const opaque=new Uint8Array(32).fill(255)
  match(encodeWord(0,max),opaque,"maximum")
  match(decodeWord(1,opaque),opaque,"opaque")
  for (const x of [null,0,-1n,max+1n,"1",{},opaque]) assert.equal(encodeWord(0,x),null)
  for (const x of [null,0n,[],new Uint8Array(33),new Uint8Array(31),new Int8Array(32)]) {
    assert.equal(decodeWord(1,x),null)
    assert.equal(encodeWord(1,x),null)
  }
  const [a,b]=first
  assert.equal(view(...full).code,130)
  assert.ok(!view(...full).proposal)
  for (const x of [null,0n,"x",{},new Uint8Array(1714)]) {
    assert.equal(dryRun(x,b).code,128)
    assert.equal(command.run(x,b).code,128)
  }
  for (const i of [3,35,55,58,59,60,91,123]) {
    const t=Buffer.from(b)
    t[i]^=1
    assert.equal(view(a,t).code,133)
    assert.equal(command.run(a,t).code,133)
  }
  const stale=Buffer.from(a)
  stale[175]^=1
  assert.equal(view(stale,b).code,131)
  assert.equal(command.run(stale,b).code,131)
  assert.equal(command.run(a,null).code,136)
  assert.equal(command.run(a,b.subarray(0,179)).code,134)
  assert.equal(request(a.subarray(0,124),b.subarray(124,172),2).code,128)
  assert.equal(program(a.subarray(0,124),b.subarray(124,172),0,Uint8Array.of(9,0,0,0,0)).code,128)
})

test("snapshot spans and untouched failure outputs", () => {
  const m=new WebAssembly.Memory({initial:8,maximum:8}), bytes=new Uint8Array(m.buffer)
  const service=snapshotService(m,first[1])
  bytes.fill(17)
  const old=bytes.slice()
  for (const x of [[-1,124,256,16820,200],[0,125,256,16820,200],[0,124,256,16821,200],
      [0,124,256,179,200],[0,124,524287,180,200],[0,124,256,180,524285],
      [0,124,123,180,200],[0,124,256,180,123],[0,124,256,180,253]]) {
    assert.equal(service(...x),1)
    match(bytes,old,"span")
  }
  assert.equal(snapshotService(m,null)(0,124,256,16820,200),2)
  match(bytes,old,"unavailable")
  assert.equal(service(0,124,256,16820,524284),0)
  assert.equal(new DataView(m.buffer).getUint32(524284,true),first[1].length)
  match(bytes.slice(256,256+first[1].length),first[1],"copy")
})

test("snapshot addresses must fit before conversion", () => {
  const m=new WebAssembly.Memory({initial:8,maximum:8}), bytes=new Uint8Array(m.buffer)
  const fixture=new Uint8Array(180).fill(7), service=snapshotService(m,fixture)
  bytes.fill(17)
  const old=bytes.slice()
  const args=[0,124,256,16820,200]
  for (let i=0;i<args.length;i++) {
    const n=args[i]
    for (const value of [n+2**32,n-2**32,n+0.5,String(n),{valueOf:()=>n}]) {
      const bad=args.slice()
      bad[i]=value
      assert.equal(service(...bad),1,"argument "+i)
      match(bytes,old,"unchanged on failure")
    }
  }
  for (const x of [[524165,124,0,16820,16820],[0,124,507469,16820,124]]) {
    assert.equal(service(...x),1)
    match(bytes,old,"one past memory")
  }
  assert.equal(service(524164,124,0,16820,16820),0)
  match(bytes.slice(0,180),fixture,"last request")
  assert.equal(service(0,124,507468,16820,124),0)
  match(bytes.slice(507468,507648),fixture,"last reply")
})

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
