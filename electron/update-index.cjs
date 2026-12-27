// Digest-pinned ZIP comment, separately fetchable by range. Never contains a URL.
const { createHash } = require('node:crypto')
const { brotliDecompressSync, inflateRawSync } = require('node:zlib')
const { compareVersions, product, platform } = require('./app-update-feed.cjs')
const maxIndex = 2 * 1024 ** 2
const maxFile = 512 * 1024 ** 2
const fixed = new Set([
  'chrome_100_percent.pak','chrome_200_percent.pak','d3dcompiler_47.dll','dxcompiler.dll',
  'HLN-W_wer.dll','ffmpeg.dll','icudtl.dat','LICENSE','LICENSES.chromium.html','resources.pak',
  'snapshot_blob.bin','v8_context_snapshot.bin','version','vk_swiftshader_icd.json','vk_swiftshader.dll',
  'vulkan-1.dll','server-plugins/NeverwhereAnnouncements.zip','server-plugins/顶部公告测试说明.md','HLN-W.exe',
])
const required = ['HLN-W.exe','resources/app/package.json','resources/app/dist/index.html',
  'resources/app/electron/main.cjs','resources/app/electron/app-update-channel.json',
  'resources/app/hln-managed.json']
const validHash = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value)
const hash = data => createHash('sha256').update(data).digest('hex')
const size = (n,min,max) => Number.isSafeInteger(n) && n>=min && n<=max
function check(ok, code = 'index') {
  if (!ok) throw Error(code)
}
function safePath(path) {
  check(typeof path==='string' && path.length<=230 && path.normalize('NFC')===path &&
    (fixed.has(path) || path.startsWith('resources/app/') || path.startsWith('locales/')), 'path')
  for (const part of path.split('/')) {
    check(part && !/[\x00-\x1f<>:"\\|?*~]|[. ]$|^(CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[0-9¹²³]|LPT[0-9¹²³]) *(\.|$)/i.test(part),'path')
  }
}
function descriptor(release, current) {
  const d = release.delta
  check(d?.protocol===1 && d.source==='zip-tail' && d.encoding==='br' &&
    d.minimum==='0.13.0' && (!current || compareVersions(current,d.minimum)>=0),'unsupported')
  check(size(d.bytes,1,65535) && size(d.length,1,maxIndex) && release.size>d.bytes+22 &&
    validHash(d.sha256) && validHash(d.jsonSha256),'descriptor')
  return d
}
function parseIndex(bytes, release) {
  const d = descriptor(release)
  check(bytes.length===d.bytes && hash(bytes)===d.sha256, 'index-digest')
  const json = brotliDecompressSync(bytes,{maxOutputLength:d.length})
  check(json.length===d.length && hash(json)===d.jsonSha256,'index-digest')
  const index = JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(json))
  check(index.product===product && index.platform===platform && index.version===release.version &&
    ['stable','beta'].includes(index.track) && index.track===release.track &&
    index.protocol===1 && index.codec==='deflate-raw' && Array.isArray(index.files) &&
    size(index.files.length,required.length,10000))
  const names = new Set(), directories = new Map(), objects = new Map()
  let total = 0, end = 0
  for (const file of index.files) {
    const {path,length,sha256,offset,bytes,digest} = file
    safePath(path)
    const key = path.toUpperCase()
    check(!names.has(key) && !directories.has(key), 'duplicate')
    for (let i=path.indexOf('/');i>=0;i=path.indexOf('/',i+1)) {
      const dir=path.slice(0,i), parent=dir.toUpperCase()
      check(!names.has(parent) && (!directories.has(parent)||directories.get(parent)===dir),'duplicate')
      directories.set(parent,dir)
    }
    names.add(key)
    check(validHash(sha256) && validHash(digest) && size(length,0,maxFile) &&
      size(bytes,1,maxFile) && size(offset,end,release.size-d.bytes-22-bytes))
    end=offset+bytes
    total+=length
    check(total<=2*1024**3 && names.size+directories.size<=10000, 'limits')
    const old=objects.get(sha256)
    check(!old || old.length===length && old.digest===digest && old.bytes===bytes)
    objects.set(sha256,file)
  }
  for(const path of required) check(index.files.some(f=>f.path===path),'layout')
  return {files:index.files,total,objects,json}
}
function unpack(bytes,file) {
  check(bytes.length===file.bytes && hash(bytes)===file.digest,'object-digest')
  const raw=inflateRawSync(bytes,{maxOutputLength:Math.max(1,file.length)})
  check(raw.length===file.length && hash(raw)===file.sha256,'file-digest')
  return raw
}
module.exports={hash,check,safePath,descriptor,parseIndex,unpack,maxFile}
