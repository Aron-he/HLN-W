import {mkdtemp,writeFile,rm} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import index from '../electron/update-index.cjs'

export function verifyMembers(zip,release) {
  const d=index.descriptor(release)
  const tail=zip.subarray(-d.bytes)
  const {objects}=index.parseIndex(tail,release)
  const parts=new Map()
  for(const file of objects.values()){
    const data=zip.subarray(file.offset,file.offset+file.bytes)
    index.unpack(data,file)
    parts.set(file.digest,data)
  }
  return {parts,tail}
}

// Objects live outside stable/HLN-W-*, which is subject to the ZIP retention policy.
export async function publishObjects({zip,release,channel,config,send,retry,known,verifyLarge}) {
  if(release.track!=='stable'||channel.url.pathname!=='/stable/latest.json')throw Error('Stable files only')
  const {parts,tail}=verifyMembers(zip,release)
  const root=await mkdtemp(join(tmpdir(),'hln-objects-'))
  const prefix='stable/objects/v1'
  const stats={created:0,reused:0}
  async function present(name,data){
    if(verifyLarge && data.length>4*1024**2){
      await verifyLarge(name,data.length)
      return true
    }
    const res=await fetch(new URL('objects/v1/'+name,channel.url),{redirect:'error',cache:'no-store',
      headers:{'Accept-Encoding':'identity'},signal:AbortSignal.timeout(120000)})
    if(res.status===404){await res.body?.cancel();return false}
    if(res.status!==200||res.headers.get('content-length')!==String(data.length)){
      await res.body?.cancel()
      throw Object.assign(Error('Object length or status mismatch'),{status:res.status})
    }
    let cursor=0
    for await(const chunk of res.body){
      if(!data.subarray(cursor,cursor+chunk.length).equals(chunk))throw Error('Immutable object conflict')
      cursor+=chunk.length
    }
    if(cursor!==data.length)throw Error('Object truncated')
    return true
  }
  async function publish(name,data){
    if(known?.has(name)){
      await retry('Verify existing '+name,async()=>{
        if(!await present(name,data))throw Object.assign(Error('Object not visible yet'),{staleFeed:true})
      })
      stats.reused++
      return
    }
    if(!known && await retry('Check object',()=>present(name,data))){stats.reused++;return}
    const file=join(root,name)
    await writeFile(file,data,{flag:'wx'})
    await retry('Upload immutable object',()=>send(config,prefix,file,name,'application/octet-stream',true))
    await retry('Verify immutable '+name,async()=>{
      if(!await present(name,data))throw Object.assign(Error('Object not visible yet'),{staleFeed:true})
    })
    stats.created++
  }
  try{
    const queue=parts.entries()
    let failed
    await Promise.all(Array.from({length:6},async()=>{
      for(const [name,data] of queue){
        if(failed)return
        try{await publish(name,data)}catch(e){failed??=e}
      }
    }))
    if(failed)throw failed
    await publish(release.delta.sha256,tail)
    return stats
  }finally{await rm(root,{recursive:true,force:true})}
}
