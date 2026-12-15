// Only synthetic inputs. Compare every proof byte with the TinyCC stream.
import {closeSync, fstatSync, openSync, readFileSync, readSync, writeFileSync} from "node:fs"
import {createHash} from "node:crypto"
import test from "node:test"
import assert from "node:assert/strict"
const module = new WebAssembly.Module(readFileSync("build/docket.wasm"))
const mode=process.argv[2]
assert.ok(mode===undefined || mode==="--profile" || mode==="--profile-write")
const suite=mode ? mode.slice(2) : "stark"
const file = openSync("build/"+suite+".cases","r")
const size = fstatSync(file).size
let pos = 0
function fill(out,offset,n) {
  let i=0
  while (i<n) {
    const got=readSync(file,out,i,n-i,offset+i)
    assert.ok(got>0)
    i+=got
  }
  return n
}
function take(n,stream=false) {
  assert.ok(n >= 0 && n <= size-pos)
  const off=pos
  pos += n
  // Keep the small negative fixtures in memory. Stream large proofs.
  if (stream && n>65536) return {
    length:n,
    copy(out,at,i) {
      assert.equal(at,0)
      return fill(out,off+i,Math.min(out.length,n-i))
    },
    subarray(i,j) {
      assert.ok(i<=j && j<=n)
      const b=Buffer.allocUnsafe(j-i)
      fill(b,off+i,b.length)
      return b
    }
  }
  const b=Buffer.allocUnsafe(n)
  fill(b,off,n)
  return b
}
function chunk() { return take(take(2).readUInt16BE()) }
function frame(data) {
  const b = Buffer.alloc(2)
  b.writeUInt16BE(data.length)
  return Buffer.concat([b,data])
}
function run(mode, c, options={}) {
  const memory = new WebAssembly.Memory({initial:8,maximum:8})
  const heap = Buffer.from(memory.buffer)
  const input = mode===-1 ? c.cmd : Buffer.from([68,75,84,1,mode])
  const extra = Buffer.concat([frame(c.cmd),frame(c.statement),c.shape])
  const suffix = mode ? c.seed : c.proof
  let request=0, read=0, written=0, snapshots=0, verdict=-1
  function span(iov,count,w) {
    assert.equal(count,1)
    const a=heap.readUInt32LE(iov), n=heap.readUInt32LE(iov+4)
    assert.ok(n<=heap.length-a && w<=heap.length-4)
    return heap.subarray(a,a+n)
  }
  const instance = new WebAssembly.Instance(module,{
    docket_local_v1:{memory,snapshot(a,n,b,m,w) {
      assert.ok(mode===1 || mode===-1)
      assert.equal(n,124)
      assert.equal(++snapshots,1)
      assert.ok(heap.subarray(a,a+n).equals(c.cmd.subarray(0,124)))
      assert.ok(c.fixture.length<=m && b+m<=heap.length)
      c.fixture.copy(heap,b)
      heap.writeUInt32LE(options.badLength ? m+1 : c.fixture.length,w)
      return 0
    }},
    wasi_snapshot_preview1:{
      fd_read(fd,v,n,w) {
        const out=span(v,n,w)
        let copied
        if (!fd) {
          copied=input.copy(out,0,request)
          request+=copied
        } else {
          assert.equal(fd,3)
          if (options.failRead) return 1
          if (options.badRead) {
            heap.writeUInt32LE(out.length+1,w)
            return 0
          }
          copied=read<extra.length ? extra.copy(out,0,read) : suffix.copy(out,0,read-extra.length)
          read+=copied
        }
        heap.writeUInt32LE(copied,w)
        return 0
      },
      fd_write(fd,v,n,w) {
        const data=span(v,n,w)
        if (fd===4) {
          assert.equal(mode,1)
          if (options.failWrite) return 1
          assert.ok(data.equals(c.proof.subarray(written,written+data.length)), "proof bytes")
          options.hash?.update(data)
          written+=data.length
        } else {
          assert.equal(fd,1)
          assert.equal(verdict,-1)
          if (mode===-1) {
            assert.ok(data.equals(c.expected), "complete version 1 output")
            verdict=0
          } else {
            assert.equal(data.length,1)
            verdict=data[0]
          }
        }
        heap.writeUInt32LE(data.length-(fd===4 && options.shortWrite ? 1 : 0),w)
        return 0
      },
      proc_exit() { assert.fail("unexpected exit") }
    }
  })
  instance.exports._start()
  if (!verdict && mode===1) assert.equal(written,c.proof.length)
  if (!verdict && mode!==0) assert.equal(snapshots,1)
  if (!mode) assert.equal(snapshots,0)
  assert.notEqual(verdict,-1)
  return verdict
}
test("T4 uses the fixed client imports and memory",()=>{
  assert.deepEqual(WebAssembly.Module.imports(module).map(i=>i.name).sort(),
    ["fd_read","fd_write","memory","proc_exit","snapshot"])
  const memory = new WebAssembly.Memory({initial:8,maximum:8})
  assert.throws(()=>memory.grow(1),RangeError)
  for (const pages of [7,9]) {
    const m=new WebAssembly.Memory({initial:pages,maximum:pages})
    const f=()=>0
    assert.throws(()=>new WebAssembly.Instance(module,{docket_local_v1:{memory:m,snapshot:f},
      wasi_snapshot_preview1:{fd_read:f,fd_write:f,proc_exit:f}}),WebAssembly.LinkError)
  }
})
test("T4 native and guest proofs match without a verifier snapshot",()=>{
  let count=0, firstGet, writers=0, replays=0
  const vectors=[]
  const identities=new Set()
  let record, initial, previous
  while (pos<size) {
    const cmd=chunk(),fixture=chunk(),statement=chunk(),expected=chunk()
    const shape=take(3),seed=take(48),proof=take(take(4).readUInt32BE(),true)
    const c={cmd,fixture,statement,shape,seed,proof,expected}
    assert.ok(expected.length>40)
    assert.equal(run(-1,c),0)
    if (expected[38]===130) {
      assert.equal(expected[37],1)
      writers++
    }
    const hash=createHash("sha256")
    const t=performance.now()
    assert.equal(run(1,c,{hash}),0)
    const v=performance.now()
    assert.equal(run(0,c),0)
    console.log("T4",++count,"bytes",proof.length,"ms",Math.round(v-t),Math.round(performance.now()-v))
    const hex=b=>b.toString("hex")
    vectors.push(JSON.stringify({row:count,command:hex(cmd),fixture:hex(fixture),
      statement:hex(statement),output:hex(expected),shape:hex(shape),seed:hex(seed),
      bytes:proof.length,sha256:hash.digest("hex")}))
    if (mode) {
      // A different checked tree, with the same instance, capacity and
      // bounds. The prior accepted root is the next authenticated input.
      if (!record) {
        record=cmd.subarray(0,124)
        initial=previous=cmd.subarray(128,176)
      }
      assert.deepEqual(cmd.subarray(0,124),record)
      assert.equal(cmd[127],0)
      assert.deepEqual(shape,Buffer.alloc(3))
      assert.deepEqual(cmd.subarray(128,176),previous)
      assert.deepEqual(fixture.subarray(124,172),previous)
      const root=statement.subarray(-48)
      assert.equal(root.equals(previous),count<=6)
      previous=root
      identities.add(hex(expected.subarray(4,36)))
      assert.equal(identities.size,count)
      if (count===1) firstGet=c
      if (count===2) {
        assert.deepEqual(expected.subarray(36),firstGet.expected.subarray(36))
        assert.deepEqual(fixture,firstGet.fixture)
        assert.equal(proof.length,firstGet.proof.length)
        assert.equal(run(0,{...c,proof:firstGet.proof}),139)
        assert.equal(run(0,{...firstGet,proof}),139)
        replays+=2
      }
    }
    if (count===21) firstGet=c
    if (count>=22 && count<=26) {
      assert.ok(!firstGet.cmd.equals(cmd) && !firstGet.statement.equals(statement))
      assert.equal(run(0,{...c,proof:firstGet.proof}),139)
      assert.equal(run(0,{...firstGet,proof}),139)
      replays+=2
    }
    if (count===1) {
      assert.equal(run(2,c),140)
      assert.equal(run(3,c),139)
      assert.equal(run(1,{...c,seed:Buffer.alloc(0)}),140)
      assert.equal(run(1,{...c,seed:Buffer.alloc(49)}),140)
      assert.equal(run(0,c,{failRead:true}),139)
      assert.equal(run(0,c,{badRead:true}),139)
      assert.equal(run(1,c,{failWrite:true}),141)
      assert.equal(run(1,c,{shortWrite:true}),141)
      assert.notEqual(run(1,c,{badLength:true}),0)
      for (const b of [[129,0,0],[0,1,1]]) assert.equal(run(0,{...c,shape:Buffer.from(b)}),142)
      for (const b of [proof.subarray(0,0),proof.subarray(0,-1),Buffer.concat([proof,Buffer.alloc(1)])])
        assert.equal(run(0,{...c,proof:b}),139)
      for (const off of [0,1,2,3,4,5,6,7,8,56,88,120,376,408,456,504,552,600,proof.length-1]) {
        const bad=Buffer.from(proof)
        bad[off]^=1
        assert.equal(run(0,{...c,proof:bad}),139)
      }
      const prime=Buffer.from(((1n<<251n)+(17n<<192n)+1n).toString(16).padStart(64,"0"),"hex")
      for (const off of [56,88,120,376,600]) {
        const bad=Buffer.from(proof)
        prime.copy(bad,off)
        assert.equal(run(0,{...c,proof:bad}),139)
      }
      for (const off of [127,128,176]) {
        const bad=Buffer.from(cmd)
        bad[off]^=1
        assert.equal(run(0,{...c,cmd:bad}),139)
      }
      let at=0
      for (let i=0;i<13;i++) {
        const n=statement.readUInt32BE(at)
        at+=4+n
        const wrong=Buffer.from(statement)
        wrong[at-1]^=1
        assert.equal(run(0,{...c,statement:wrong}),139)
      }
      assert.equal(at,statement.length)
      for (const b of [statement.subarray(0,-1),Buffer.concat([statement,Buffer.alloc(1)])])
        assert.equal(run(0,{...c,statement:b}),139)
    }
    if (count===27) {
      const bad=Buffer.from(cmd)
      bad[bad.length-45]=3
      assert.equal(run(0,{...c,cmd:bad}),139)
    }
    if (count===29 || count===30) {
      const bad=Buffer.from(fixture)
      bad[bad.length-1]^=1
      assert.notEqual(run(1,{...c,fixture:bad}),0)
    }
  }
  closeSync(file)
  if (mode) {
    const n=mode==="--profile-write"?8:6
    assert.deepEqual([count,writers,replays],[n,n,2])
    assert.deepEqual(previous,initial)
  } else assert.deepEqual([count,writers,replays],[32,15,10])
  writeFileSync("build/"+suite+".vectors.jsonl",vectors.join("\n")+"\n")
  console.log("S9 Node peak RSS KiB",process.resourceUsage().maxRSS,"writers closed",writers,"replays",replays)
})
