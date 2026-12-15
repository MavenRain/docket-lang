// This module runs unchanged in Node and in a browser. Decode the C
// oracle without the client codecs, Node globals or a network service.
const assert={
  ok(value,label) {
    if (!value) throw new Error(label || "invalid corpus")
  },
  equal(a,b,label) {
    if (!Object.is(a,b)) throw new Error((label || "value")+" got "+a+" expected "+b)
  }
}

export function match(a,b,what) {
  assert.ok(a instanceof Uint8Array && b instanceof Uint8Array,what+" byte arrays")
  assert.equal(a.length,b.length,what+" length")
  for (let i=0;i<b.length;i++)
    if (a[i]!==b[i]) assert.equal(a[i],b[i],what+" byte "+i)
}

function u16(bytes,at) {
  return new DataView(bytes.buffer,bytes.byteOffset,bytes.length).getUint16(at)
}
function hex(bytes) {
  return Array.from(bytes,b=>b.toString(16).padStart(2,"0")).join("")
}

function decoded(input,want,js,visible,label) {
  const q=js.proposal, t=want[36], pub=want.subarray(38,38+want[37])
  let at=38+pub.length
  const reply=want.subarray(at+1,at+1+want[at])
  at+=reply.length+1
  const start=at, ranks=u16(want,at+48), count=u16(want,at+52)
  assert.equal(js.localOnly,!input[59])
  match(js.programId,want.subarray(4,36),"identity "+label)
  match(js.publicBytes,pub,"public "+label)
  match(visible.bytes,pub,"view "+label)
  assert.equal(visible.code,pub[0])
  assert.equal(visible.localOnly,js.localOnly)
  assert.equal(Object.keys(visible).sort().join(","),"bytes,code,localOnly",label)
  assert.ok(!("proposal" in visible),label+" public proposal")
  assert.equal(q.type,t)
  assert.equal(q.tag,reply[0])
  match(q.reply,reply,"reply "+label)
  function scalar(x,word,opaque) {
    assert.equal(word.length,32)
    if (opaque) match(x,word,"opaque "+label)
    else assert.equal(x,BigInt("0x"+hex(word)),label)
  }
  if (q.tag || !t || (t>=3 && !reply[1])) assert.equal(q.value,null)
  else scalar(q.value,reply.subarray(t>=3?2:1),t===2 || t===4)
  match(q.root,want.subarray(at,at+48),"root "+label)
  assert.equal(q.head,u16(want,at+50))
  at+=54+64*ranks
  at+=2+33*u16(want,at)
  match(q.image,want.subarray(start,at),"image "+label)
  assert.equal(q.map.length,ranks)
  assert.equal(u16(want,at),ranks)
  at+=2
  for (const [key,value] of q.map) {
    scalar(key,want.subarray(at,at+32),input[56])
    scalar(value,want.subarray(at+32,at+64),input[57])
    at+=64
  }
  assert.equal(q.queue.length,count)
  assert.equal(u16(want,at),count)
  at+=2
  for (const value of q.queue) {
    scalar(value,want.subarray(at,at+32),input[58])
    at+=32
  }
  assert.equal(at,want.length)
}

export function checkClient(api,command,cases) {
  const {dryRun,view,decodeWord,program,request}=api
  let at=0, rows=0, rejected=0, rings=0, linear=0, writers=0, stops=0, direct=0
  let first, full, occupied=0, capacity=0
  const modes=new Set(), sizes=new Set(), wrappers=new Set()
  function take() {
    const n=u16(cases,at)
    at+=2
    assert.ok(n && at+n<=cases.length)
    const b=cases.subarray(at,at+n)
    at+=n
    return b
  }
  assert.equal(command.code,0)
  while (at<cases.length) {
    const a=take(), b=take(), want=take(), label="row "+rows++
    const oldInput=new Uint8Array(a), oldFixture=new Uint8Array(b)
    const js=dryRun(a,b)
    const wasi=command.run(a,b), visible=view(a,b)
    match(wasi.bytes,want,"Wasm "+label)
    assert.equal(wasi.code,want.length===1?want[0]:0)
    assert.equal(js.code,wasi.code)
    match(js.bytes,want,"JS "+label)
    match(a,oldInput,"input "+label)
    match(b,oldFixture,"fixture "+label)
    if (want.length===1) {
      rejected++
      assert.equal(visible.code,want[0])
      match(visible.bytes,want,"refused "+label)
      assert.ok(!("proposal" in visible) && !("proposal" in js),label+" refused proposal")
      if (a.length===1714) sizes.add("excess")
      continue
    }
    decoded(a,want,js,visible,label)
    if (b.length===16820 && want.length===29095) sizes.add("maximum")
    if (a.length===1713) sizes.add("limit")
    if (!first) first=[a,b,want]
    if (js.proposal.tag===1) occupied++
    if (js.proposal.tag===2) {
      full=[a,b]
      capacity++
    }
    if (js.proposal.tag) {
      stops++
      match(js.proposal.image,b.subarray(124),"rollback "+label)
    }
    if (want[38]===130) writers++
    if (a[59]) rings++
    else linear++
    modes.add(hex(a.subarray(56,60)))
    const identity=a.subarray(0,124), root=b.subarray(124,172)
    if (a[127]) {
      const op=a[127]-1, args=[]
      for (let j=176;j<a.length;j+=32)
        args.push(decodeWord(a[op===3?58:j===176?56:57],a.subarray(j,j+32)))
      match(request(identity,root,op,...args).bytes,a,"wrapper "+label)
      wrappers.add(op)
      direct++
    } else match(program(identity,root,a[176],a.subarray(177)).bytes,a,"tree "+label)
  }
  const counts={rows,rings,linear,views:rings+linear-writers,writers,stops,occupied,
                full:capacity,rejected,direct,modes:modes.size,sizes:sizes.size}
  const expected={rows:6730,rings:3171,linear:3188,views:396,writers:5963,stops:1447,
                  occupied:1124,full:323,rejected:371,direct:68,modes:16,sizes:3}
  for (const [name,n] of Object.entries(expected)) assert.equal(counts[name],n,name)
  for (let op=0;op<7;op++) assert.ok(wrappers.has(op),"missing wrapper "+op)
  return {counts,first,full}
}

export function checkWords(api,command,first,full) {
  const {dryRun,view,request,program,encodeWord,decodeWord}=api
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
    const t=new Uint8Array(b)
    t[i]^=1
    assert.equal(view(a,t).code,133)
    assert.equal(command.run(a,t).code,133)
  }
  const stale=new Uint8Array(a)
  stale[175]^=1
  assert.equal(view(stale,b).code,131)
  assert.equal(command.run(stale,b).code,131)
  assert.equal(command.run(a,null).code,136)
  assert.equal(command.run(a,b.subarray(0,179)).code,134)
  assert.equal(request(a.subarray(0,124),b.subarray(124,172),2).code,128)
  assert.equal(program(a.subarray(0,124),b.subarray(124,172),0,Uint8Array.of(9,0,0,0,0)).code,128)
}

export function checkSpans({snapshotService},first) {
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
}

export function checkAddresses({snapshotService}) {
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
}

// Check the actual loader and the local snapshot boundary on both hosts.
// The command must still work after a failed transfer.
export function checkSnapshot(api,command,[input,fixture,want]) {
  const stale=new Uint8Array(input)
  stale[128]^=1
  const wrong=new Uint8Array(fixture)
  wrong[35]^=1
  for (const [a,b,code] of [[input,null,136],[input,fixture.subarray(0,179),134],
                            [input,wrong,133],[stale,fixture,131]]) {
    for (const result of [api.dryRun(a,b),api.view(a,b),command.run(a,b)]) {
      assert.equal(result.code,code,"snapshot verdict")
      match(result.bytes,Uint8Array.of(code),"snapshot refusal")
      assert.ok(!("proposal" in result),"snapshot exposed proposal")
    }
  }
  match(command.run(input,fixture).bytes,want,"snapshot recovery")
}

// The S7 oracle uses decimal lengths followed by LF and a binary block.
export function checkPlans(planner,corpus) {
  const text=new TextDecoder("utf-8",{fatal:true})
  const networks=new Set(), codes=new Set()
  let at=0, plans=0, replays=0
  function block() {
    const end=corpus.indexOf(10,at)
    assert.ok(end>at && end-at<=5,"plan block length")
    const length=text.decode(corpus.subarray(at,end))
    assert.ok(/^[1-9][0-9]*$/.test(length),"decimal length")
    at=end+1+Number(length)
    assert.ok(at<=corpus.length,"truncated plan block")
    return corpus.subarray(end+1,at)
  }
  assert.equal(planner.code,0,"deployment loader")
  while (at<corpus.length) {
    const input=block(), fixture=block(), want=block()
    const before=new Uint8Array(input), snap=new Uint8Array(fixture)
    const result=planner.run(input,fixture), label="plan "+plans++
    match(result.bytes,want,label)
    match(input,before,label+" input")
    match(fixture,snap,label+" fixture")
    if (want.length===1) {
      assert.equal(result.code,want[0],label)
      continue
    }
    const r=JSON.parse(text.decode(result.bytes))
    assert.equal(result.code,r.code<=1?0:r.code,label)
    assert.equal(r.offline,true,label)
    assert.equal(r.signatures,0,label)
    assert.equal(r.broadcasts,0,label)
    assert.equal("record" in r,r.code===1,label)
    codes.add(r.code)
    if (r.code===1) {
      const network=r.chainId===2017?"adiri":r.chainId===11155111?"sepolia":null
      assert.ok(network && r.network===network,label+" chain")
      assert.ok(r.action==="replay" && r.record.fixture===true &&
                r.record.writes===0 && r.record.verifier===null,label+" fixture only")
      networks.add(network)
      replays++
    }
  }
  assert.equal(plans,250,"plan corpus")
  assert.equal(replays,20,"fixture replays")
  assert.equal(networks.size,2,"fixture networks")
  for (let code=0;code<=19;code++) assert.ok(codes.has(code),"missing plan code "+code)
  return {plans,replays,networks:[...networks].sort()}
}
