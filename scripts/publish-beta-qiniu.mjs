import {createHash} from 'node:crypto'
import {mkdir,readFile,writeFile} from 'node:fs/promises'
import {join} from 'node:path'
import {upload,uploadOrigins,verifyPublicArchive,retryMirror,readPublicManifest} from './publish-manager-qiniu.mjs'
import {verifyPlayerInstaller} from './player-update-signature.mjs'
import updateFeed from '../electron/app-update-feed.cjs'

const [product,tag,output]=process.argv.slice(2)
const promoteOnly=process.argv[5]==='--promote-only'
const match=/^v((?:0|[1-9]\d{0,7})(?:\.(?:0|[1-9]\d{0,7})){2})-beta$/.exec(tag??'')
if(!['hln-w','hln-c'].includes(product)||!match||!output)throw new Error('Expected product, exact beta tag, output')
const version=match[1],repo=product==='hln-w'?'HLN-W':'HLN-C'
const filename=product==='hln-w'?'HLN-W-'+version+'-win-x64.zip':'HLN-C_'+version+'_x64-setup.exe'
const prefix='test/beta/'+product+'/'+tag
const mirror={url:new URL('https://updates.wuyouxiang.top/'+prefix+'/latest.json')}
const {QINIU_BUCKET:bucket,QINIU_REGION:region,QINIU_ACCESS_KEY:accessKey,QINIU_SECRET_KEY:secretKey,GITHUB_TOKEN:githubToken}=process.env
if(!/^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/.test(bucket??'')||!Object.hasOwn(uploadOrigins,region)||!accessKey||!secretKey)throw new Error('Missing Qiniu configuration')
const config={bucket,accessKey,secretKey,upload:uploadOrigins[region]}
const sha256=b=>createHash('sha256').update(b).digest('hex')
async function get(url,max,headers){
 const r=await fetch(url,{headers,signal:AbortSignal.timeout(180000)})
 if(!r.ok||!r.body)throw Object.assign(new Error('HTTP '+r.status),{status:r.status})
 const chunks=[];let size=0
 for await(const b of r.body){size+=b.length;if(size>max)throw new Error('Asset too large');chunks.push(b)}
 return Buffer.concat(chunks)
}
const headers={Accept:'application/vnd.github+json'}
if(githubToken)headers.Authorization='Bearer '+githubToken
const api='https://api.github.com/repos/Aron-he/'+repo+'/releases/tags/'+tag
const r=JSON.parse(await get(api,128*1024,headers))
if(r.tag_name!==tag||r.draft||!r.prerelease)throw new Error('Not a public beta release')
const readAsset=async(name,max)=>{
 const a=r.assets.find(x=>x.name===name&&x.state==='uploaded')
 if(!a||!/^sha256:[a-f0-9]{64}$/.test(a.digest)||a.size<1||a.size>max)throw new Error('Invalid asset metadata '+name)
 const bytes=await retryMirror('Fetch '+name,()=>get('https://github.com/Aron-he/'+repo+'/releases/download/'+tag+'/'+name,a.size))
 if(bytes.length!==a.size||'sha256:'+sha256(bytes)!==a.digest)throw new Error('GitHub digest mismatch '+name)
 return bytes
}
const manifest=await readAsset('latest.json',65536)
const m=JSON.parse(manifest)
function manifestVersion(raw){
 const data=JSON.parse(raw)
 const p=product==='hln-w'?JSON.parse(Buffer.from(data.payload,'base64').toString('utf8')):data
 if(p.track!=='beta'||!/^\d+\.\d+\.\d+$/.test(p.version))throw new Error('Invalid beta channel pointer')
 return p.version
}
async function promote(){
 if(manifestVersion(manifest)!==version)throw new Error('Version mismatch')
 const pointer={url:new URL('https://updates.wuyouxiang.top/test/beta/'+product+'/latest.json')}
 const prior=await readPublicManifest(pointer)
 if(prior){
  const order=updateFeed.compareVersions(manifestVersion(prior),version)
  if(order>0){console.log('Newer beta pointer already present');return}
  if(order===0&&!prior.equals(manifest))throw new Error('Conflicting same-version pointer')
  if(prior.equals(manifest)){console.log('Beta pointer already current');return}
 }
 await mkdir(output,{recursive:true})
 await writeFile(join(output,'latest.json'),manifest)
 await retryMirror('Promote beta pointer',()=>upload(config,'test/beta/'+product,join(output,'latest.json'),'latest.json','application/json',false))
 await retryMirror('Verify beta pointer',async()=>{const b=await readPublicManifest(pointer);if(!b?.equals(manifest))throw Object.assign(new Error('Awaiting CDN pointer'),{staleFeed:true});return b})
 console.log('Verified latest beta pointer: '+pointer.url.href)
}
if(promoteOnly){
 // Immutable version manifest exists only after the full publisher completed its signature
 // and archive integrity checks; require that exact GitHub manifest and the exact asset size.
 const prior=await readPublicManifest(mirror)
 const a=r.assets.find(x=>x.name===filename&&x.state==='uploaded')
 if(!prior?.equals(manifest)||!a||!/^sha256:[a-f0-9]{64}$/.test(a.digest))throw new Error('Beta has not completed immutable mirror verification')
 const response=await fetch(new URL(filename,mirror.url),{method:'HEAD',redirect:'error',signal:AbortSignal.timeout(30000)})
 if(!response.ok||Number(response.headers.get('content-length'))!==a.size)throw new Error('Verified beta archive size mismatch')
 if(product==='hln-w'){
  const key=await readFile('hln-w-beta-public.pem','utf8')
  const release=updateFeed.readRelease(m,updateFeed.releaseChannel({feed:mirror.url.href,publicKey:key}))
  if(release.track!=='beta'||release.version!==version||release.file!==filename||release.size!==a.size||'sha256:'+release.sha256!==a.digest)throw new Error('Invalid signed beta manifest')
 }else{
  const platform=m.platforms?.['windows-x86_64']
  const sig=await readAsset(filename+'.sig',4096)
  if(m.track!=='beta'||m.version!==version||platform?.url!=='https://hln.wuyouxiang.top/v1/updates/beta/hln-c/'+filename||platform.signature!==sig.toString().trim())throw new Error('Invalid beta metadata')
 }
 await promote()
 process.exit(0)
}
const archive=await readAsset(filename,512*1024*1024)
if(product==='hln-w'){
 const key=await readFile('hln-w-beta-public.pem','utf8')
 const release=updateFeed.readRelease(m,updateFeed.releaseChannel({feed:mirror.url.href,publicKey:key}))
 if(release.track!=='beta'||release.version!==version||release.file!==filename||release.size!==archive.length||release.sha256!==sha256(archive))throw new Error('W beta signature/metadata mismatch')
 if(release.delta)(await import('./manager-objects.mjs')).verifyMembers(archive,release)
}else{
 const key=await readFile('hln-c-beta-public.txt','utf8')
 const a=m.platforms?.['windows-x86_64']
 const sig=await readAsset(filename+'.sig',4096)
 if(m.track!=='beta'||m.version!==version||a.url!=='https://hln.wuyouxiang.top/v1/updates/beta/hln-c/'+filename||sig.toString().trim()!==a.signature)throw new Error('C beta metadata mismatch')
 verifyPlayerInstaller(archive,sig,key,version)
}
await mkdir(output,{recursive:true})
await writeFile(join(output,filename),archive)
await writeFile(join(output,'latest.json'),manifest)
const prior=await readPublicManifest(mirror)
if(prior&&!prior.equals(manifest))throw new Error('Conflicting immutable beta manifest')
await retryMirror('Upload beta archive',()=>upload(config,prefix,join(output,filename),filename,'application/octet-stream',true))
await verifyPublicArchive(mirror,{version,file:filename,size:archive.length,sha256:sha256(archive)})
if(!prior)await retryMirror('Upload beta manifest',()=>upload(config,prefix,join(output,'latest.json'),'latest.json','application/json',true))
if(!(await retryMirror('Read beta manifest',async()=>{const b=await readPublicManifest(mirror);if(!b)throw Object.assign(new Error('Awaiting CDN'),{staleFeed:true});return b})).equals(manifest))throw new Error('CDN manifest mismatch')
console.log('Verified immutable beta CDN: '+mirror.url.href)

await promote()
