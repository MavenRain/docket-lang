// Docket S6, offline only. The build supplies runtimeId and commandId.
// PDF pages 1, 4 to 8. All public entry points return a refusal on bad input.
const B = Uint8Array
const eq = (a,b) => a.length === b.length && a.every((x,i) => x === b[i])
const zero = a => a.every(x => !x)
const flag = x => x ? 1 : 0
const fail = code => ({ code, bytes: B.of(code) })
const size = (a,i) => 256*a[i]+a[i+1]
const short = x => B.of(x>>8,x)
const wide = (a,i) => size(a,i)*65536+size(a,i+2)
const join = (...xs) => {
  const b = new B(xs.reduce((n,x) => n+x.length,0))
  let i=0
  for (const x of xs) { b.set(x,i); i+=x.length }
  return b
}

// Copy at the host boundary. No caller methods, shared views or coercion.
const proto = Object.getPrototypeOf(B.prototype)
const lengthOf = Object.getOwnPropertyDescriptor(proto,"length").get
const kindOf = Object.getOwnPropertyDescriptor(proto,Symbol.toStringTag).get
const backing = Object.getOwnPropertyDescriptor(proto,"buffer").get
function copy(a,max) {
  if (!ArrayBuffer.isView(a) || kindOf.call(a)!=="Uint8Array" ||
      lengthOf.call(a)>max || !(backing.call(a) instanceof ArrayBuffer)) return null
  return new B(a)
}

const small = []
for (let i=0n;i<256n;i++) small.push(i)
const low = x => { try { return Number(x & 255n) } catch { return 0 } }
function word(x) {
  const b=new B(32)
  for (let i=31;i>=0;i--,x>>=8n) b[i]=low(x)
  return b
}
function read(a,opaque) {
  if (opaque) return a.slice()
  let x=0n
  for (const b of a) x=(x<<8n)|small[b]
  return x
}
export function encodeWord(sort,x) {
  try {
    if (sort===0 && typeof x==="bigint" && x>=0n && x<(1n<<256n)) return word(x)
    const b=sort===1 && copy(x,32)
    return b && b.length===32 ? b : null
  } catch { return null }
}
export function decodeWord(sort,x) {
  try {
    const b=copy(x,32)
    return b && b.length===32 && (sort===0 || sort===1) ? read(b,sort) : null
  } catch { return null }
}

// Keccak-f[1600]. Pure Keccak suffix 01, little-endian lanes.
const rc=[
  1n,0x8082n,0x800000000000808an,0x8000000080008000n,0x808bn,0x80000001n,
  0x8000000080008081n,0x8000000000008009n,0x8an,0x88n,0x80008009n,0x8000000an,
  0x8000808bn,0x800000000000008bn,0x8000000000008089n,0x8000000000008003n,
  0x8000000000008002n,0x8000000000000080n,0x800an,0x800000008000000an,
  0x8000000080008081n,0x8000000000008080n,0x80000001n,0x8000000080008008n
]
const rot=[0n,1n,62n,28n,27n,36n,44n,6n,55n,20n,3n,10n,43n,25n,39n,
           41n,45n,15n,21n,8n,18n,2n,61n,56n,14n]
const rol=(v,n) => ((v<<n)|(v>>(64n-n))) & 0xffffffffffffffffn
function hash(msg,width=48) {
  const rate=200-2*width, data=new B(msg.length+rate-msg.length%rate)
  data.set(msg)
  data[msg.length]=1
  data[data.length-1]|=128
  const a=Array(25).fill(0n), t=[], c=[]
  for (let j=0;j<data.length;j+=rate) {
    for (let i=0;i<rate;i++) a[i>>3]^=small[data[j+i]]<<(8n*small[i&7])
    for (const k of rc) {
      for (let x=0;x<5;x++) c[x]=a[x]^a[x+5]^a[x+10]^a[x+15]^a[x+20]
      for (let x=0;x<5;x++) {
        const d=c[(x+4)%5]^rol(c[(x+1)%5],1n)
        for (let y=0;y<5;y++) {
          const i=x+5*y
          t[y+5*((2*x+3*y)%5)]=rol(a[i]^d,rot[i])
        }
      }
      for (let y=0;y<25;y+=5) for (let x=0;x<5;x++)
        a[y+x]=t[y+x]^((~t[y+(x+1)%5])&t[y+(x+2)%5])
      a[0]^=k
    }
  }
  const out=new B(width)
  for (let i=0;i<width;i++) out[i]=low(a[i>>3]>>(8n*small[i&7]))
  return out
}
const branch=(level,pos,l,r) => hash(join(B.of(68,78,level),short(pos),l,r))
const vacant=[hash(B.of(68,69))]
for (let i=1;i<=9;i++) vacant.push(branch(i,65535,vacant[i-1],vacant[i-1]))
function root(p,s) {
  let nodes=new Map()
  s.map.forEach(([k,v],i) => nodes.set(i,hash(join(B.of(68,76,0,i,1),k,v))))
  s.cells.forEach((v,i) => nodes.set(i+256,hash(join(B.of(68,76,1,i,1),v))))
  for (let h=1;h<=9;h++) {
    const parents=new Map(), empty=vacant[h-1]
    for (const i of nodes.keys()) {
      const n=i>>1
      if (!parents.has(n)) parents.set(n,branch(h,n,nodes.get(2*n)||empty,nodes.get(2*n+1)||empty))
    }
    nodes=parents
  }
  const num=n => word(n===256?256n:small[n])
  return hash(join(B.of(68,83,1),p.instance,num(s.map.length),num(s.head),num(s.count),
                   nodes.get(0)||vacant[9]))
}
function profile(a) {
  if (a.length!==124 || !eq(a.slice(0,4),B.of(68,75,67,1)) ||
      zero(a.slice(4,36)) || zero(a.slice(36,56))) return null
  const b=a.slice(56,92), [k,v,i,ring]=b, cap=b[35], id=a.slice(92)
  if (Math.max(k,v,i,ring)>1 || !zero(b.slice(4,35))) return null
  const j=32*((4*k+2*v+i)*128+cap-1)
  if (ring ? !cap || cap>128 || !eq(id,runtimeId.slice(j,j+32)) : cap || !zero(id)) return null
  return {instance:b, k:k+1,v:v+1,i:i+1,cap}
}
function cmp(a,b) {
  for (let i=0;i<32;i++) if (a[i]!==b[i]) return a[i]-b[i]
  return 0
}
const slot=(p,s,n) => p.cap ? (s.head+n)%p.cap : s.head+n
function unpack(p,b) {
  if (b.length<56) return null
  const used=size(b,48), head=size(b,50), count=size(b,52), map=[], cells=[]
  const s={map,head,count,cells}, at=54+64*used
  if (used>128 || count>128 || at+2>b.length ||
      (p.cap ? head>=p.cap || count>p.cap : head+count>256)) return null
  for (let i=54;i<at;i+=64) {
    const k=b.slice(i,i+32)
    if (map.length && cmp(map[map.length-1][0],k)>=0) return null
    map.push([k,b.slice(i+32,i+64)])
  }
  if (b.length!==at+2+33*size(b,at)) return null
  let last=-1
  for (let i=at+2;i<b.length;i+=33) {
    if (b[i]<=last || (p.cap && b[i]>=p.cap)) return null
    last=b[i]
    cells[last]=b.slice(i+1,i+33)
  }
  for (let i=0;i<count;i++) if (!cells[slot(p,s,i)]) return null
  return eq(root(p,s),b.slice(0,48)) ? s : null
}
const answer=(p,op) => [p.v+2,0,0,0,p.i+2,p.i+2,1][op]
const sorts=(p,op) => [[p.k],[p.k,p.v],[p.k],[p.i],[],[],[]][op]
function direct(p,op,args) {
  if (op<0 || op>6 || args.length!==32*sorts(p,op).length) return null
  const operands=sorts(p,op).map((t,j) => join(B.of(t+1),args.slice(32*j,32*j+32)))
  return join(B.of(answer(p,op),1,0,0,0,11+operands.length*33,op===3&&p.cap?131:op),
              ...operands,B.of(0,0,0,0,5,0,0,0,0,0))
}
export function request(record,rootBytes,op,...values) {
  try {
    const a=copy(record,124), p=a && profile(a), h=copy(rootBytes,48)
    if (!p || !h || h.length!==48 || !Number.isInteger(op) || op<0 || op>6) return fail(128)
    const ts=sorts(p,op)
    if (ts.length!==values.length) return fail(128)
    const args=values.map((x,i) => encodeWord(ts[i]-1,x))
    if (args.some(x => !x)) return fail(128)
    return {code:0,bytes:join(a,B.of(68,75,1,op+1),h,...args)}
  } catch { return fail(128) }
}

function parse(p,f) {
  if (f.length<52 || f.length>1589 || !eq(f.slice(0,3),B.of(68,75,1)) || f[3]>7) return null
  const b=f[3]?direct(p,f[3]-1,f.slice(52)):f.slice(52)
  if (!b || b.length<7 || b[0]>4) return null
  const result=b[0]
  let count=0, writer=false
  function node(i,end,types) {
    if (++count>128 || i+5>end || wide(b,i+1)!==end-i-5) return null
    const kind=b[i]
    i+=5
    function expression() {
      if (i>=end) return null
      const type=b[i++]-1
      if (type===-1) {
        if (i+4>end) return null
        const j=types.length-1-wide(b,i)
        i+=4
        return j<0?null:{type:types[j],j}
      }
      if (type===0) return {type,value:null}
      if (type>2 || i+32>end) return null
      const value=b.slice(i,i+32)
      i+=32
      return {type,value}
    }
    if (kind===0) {
      const x=expression()
      return x && x.type===result && i===end?{kind,x}:null
    }
    if (kind===2) {
      const x=expression()
      if (!x || x.type<3 || types.length===64 || i+10>end) return null
      const mid=i+5+wide(b,i+1)
      if (mid>end-5) return null
      const left=node(i,mid,types)
      const right=left && node(mid,end,types.concat(x.type-2))
      return right?{kind,x,left,right}:null
    }
    if (kind!==1 || i===end || types.length===64) return null
    const op=b[i]&127, guard=b[i++]>=128, args=[]
    if (op>6 || (guard && op!==1 && op!==3) || (op===3 && p.cap && !guard)) return null
    if (op>=1 && op<=4) writer=true
    for (const t of sorts(p,op)) {
      const x=expression()
      if (!x || x.type!==t) return null
      args.push(x)
    }
    const next=node(i,end,types.concat(answer(p,op)))
    return next?{kind,op,guard,args,next}:null
  }
  const tree=node(1,b.length,[])
  return tree?{tree,result,writer,id:hash(join(B.of(68,75,80),f.slice(0,4),b),32)}:null
}
export function program(record,rootBytes,result,tree) {
  try {
    const a=copy(record,124), p=a && profile(a), h=copy(rootBytes,48), b=copy(tree,1536)
    if (!p || !h || h.length!==48 || !b || !Number.isInteger(result) || result<0 || result>4)
      return fail(128)
    const f=join(B.of(68,75,1,0),h,B.of(result),b)
    return parse(p,f)?{code:0,bytes:join(a,f)}:fail(128)
  } catch { return fail(128) }
}

function evaluate(p,s,node) {
  const env=[], val=e => e.j===undefined?e.value:env[e.j]
  while (node.kind!==0) {
    if (node.kind===2) {
      const v=val(node.x)
      if (v!==null) env.push(v)
      node=v===null?node.left:node.right
      continue
    }
    const {op,guard,args,next}=node
    let y=null
    if (op<3) {
      const k=val(args[0])
      let j=0
      while (j<s.map.length && cmp(s.map[j][0],k)<0) j++
      const hit=j<s.map.length && eq(s.map[j][0],k)
      if (op===0) y=hit?s.map[j][1]:null
      if (op===1) {
        if (guard && hit) return {tag:1}
        if (!hit && s.map.length===128) return {tag:132}
        s.map.splice(j,flag(hit),[k,val(args[1])])
      }
      if (op===2 && hit) s.map.splice(j,1)
    } else if (op===3) {
      if (p.cap && s.count===p.cap) return {tag:2}
      if (s.count===128 || (!p.cap && s.head+s.count===256)) return {tag:132}
      s.cells[slot(p,s,s.count++)]=val(args[0])
    } else if (op===6) y=word(small[s.count])
    else if (s.count) {
      y=s.cells[s.head]
      if (op===4) {
        delete s.cells[s.head]
        s.head=slot(p,s,1)
        s.count--
      }
    }
    env.push(y)
    node=next
  }
  return {tag:0,value:val(node.x)}
}

function dry(a,b) {
  if (!a || a.length<124) return fail(128)
  if (!b) return fail(136)
  if (b.length<180) return fail(134)
  const p=profile(a.slice(0,124))
  if (!p || !eq(b.slice(0,124),a.slice(0,124))) return fail(133)
  const f=a.slice(124), pr=parse(p,f)
  if (!pr) return fail(128)
  const initial=unpack(p,b.slice(124))
  if (!initial) return fail(129)
  if (!eq(f.slice(4,52),b.slice(124,172))) return fail(131)
  const draft={...initial,map:initial.map.slice(),cells:initial.cells.slice()}
  const {tag,value}=evaluate(p,draft,pr.tree)
  if (tag>=128) return fail(tag)
  const s=tag?initial:draft, t=pr.result
  const rawReply=tag?B.of(tag):join(t>=3?B.of(0,flag(value!==null)):B.of(0),value||new B())
  const external=pr.writer?B.of(130):rawReply.slice()
  const end=tag?b.slice(124,172):root(p,s)
  const map=join(short(s.map.length),...s.map.map(([k,v]) => join(k,v)))
  const cells=[], queue=[]
  s.cells.forEach((v,i) => cells.push(join(B.of(i),v)))
  for (let i=0;i<s.count;i++) queue.push(s.cells[slot(p,s,i)])
  const image=join(end,short(s.map.length),short(s.head),short(s.count),map.slice(2),
                   short(cells.length),...cells)
  const bytes=join(B.of(68,75,79,1),pr.id,B.of(t,external.length),external,
                   B.of(rawReply.length),rawReply,image,map,short(s.count),...queue)
  const item=value?read(value,t===2 || t===4):null
  const proposal={tag,type:t,value:item,root:end,image,reply:rawReply,
    map:s.map.map(([k,v]) => [read(k,p.k===2),read(v,p.v===2)]),
    queue:queue.map(v => read(v,p.i===2)),head:s.head}
  return {code:0,bytes,localOnly:!p.cap,programId:pr.id,publicBytes:external,proposal}
}
export function dryRun(input,fixture) {
  try { return dry(copy(input,1713),copy(fixture,16820)) }
  catch { return fail(128) }
}
// This entry exposes only the proof-free verdict, never a draft.
export function view(input,fixture) {
  const r=dryRun(input,fixture)
  if (r.code) return r
  return {code:r.publicBytes[0],bytes:r.publicBytes,localOnly:r.localOnly}
}

// WASI Preview 1 adapter, no Node dependencies. Pointers are unsigned.
export function snapshotService(memory,fixture) {
  let data
  try { data=copy(fixture,16820) } catch { data=null }
  return (a,n,b,m,w) => {
    try {
      // Check the supplied numbers before any conversion to a Wasm word.
      if (![a,n,b,m,w].every(Number.isInteger) || a<0 || b<0 || w<0) return 1
      const buf=memory.buffer
      if (!(buf instanceof ArrayBuffer) || buf.byteLength!==524288 ||
          n!==124 || m<180 || m>16820 || a>524288-n || b>524288-m || w>524284 ||
          (a<b+m && b<a+n) || (a<w+4 && w<a+n) || (b<w+4 && w<b+m)) return 1
      if (!data || data.length>m) return 2
      new B(buf,b,m).set(data)
      new DataView(buf).setUint32(w,data.length,true)
      return 0
    } catch { return 1 }
  }
}

export function loadCommand(binary) {
  return loadLocal(binary,commandId,1714)
}

export function loadDeploy(binary) {
  return loadLocal(binary,deployId,24577)
}

export function planDigest(input) {
  try {
    const bytes=copy(input,24576)
    return bytes ? hash(bytes,32) : null
  } catch { return null }
}

function loadLocal(binary,id,maxInput) {
  try {
    const data=copy(binary,262144)
    if (!data || !eq(hash(data,32),id)) return fail(134)
    const module=new WebAssembly.Module(data)
    const memory=new WebAssembly.Memory({initial:8,maximum:8})
    const dv=new DataView(memory.buffer)
    let source, service, answer, error, at
    function transfer(fd,v,count,w,write) {
      if (fd!==flag(write) || count!==1 || (v>>>0)>524280 || (w>>>0)>524284) return 1
      const i=dv.getUint32(v,true), n=dv.getUint32(v+4,true)
      if (i>524288-n || (i<w+4 && w<i+n) || (v<w+4 && w<v+8) || (i<v+8 && v<i+n)) return 1
      if (write) {
        if (answer || !n || n>29100) return 1
        answer=new B(memory.buffer,i,n).slice()
        dv.setUint32(w,n,true)
      } else {
        const len=Math.min(n,source.length-at)
        new B(memory.buffer,i,len).set(source.subarray(at,at+len))
        at+=len
        dv.setUint32(w,len,true)
      }
      return 0
    }
    const instance=new WebAssembly.Instance(module,{
      docket_local_v1:{memory,snapshot:(...x) => service(...x)},
      wasi_snapshot_preview1:{
        fd_read:(...x) => transfer(...x,false),
        fd_write:(...x) => transfer(...x,true),
        proc_exit:x => { error=x||138 }
      }
    })
    function run(input,fixture) {
      try {
        source=copy(input,maxInput)
        if (!source) return fail(128)
        service=snapshotService(memory,fixture)
        answer=null
        at=error=0
        instance.exports._start()
        if (!answer || (error && (id!==deployId || (error===1 && answer.length!==1)))) return fail(138)
        return {code:answer.length===1?answer[0]:error,bytes:answer}
      } catch { return fail(134) }
      finally { source=service=answer=null }
    }
    return {code:0,run}
  } catch { return fail(134) }
}
