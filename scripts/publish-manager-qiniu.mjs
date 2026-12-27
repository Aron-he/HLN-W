import { spawn } from 'node:child_process'
import { createHash, createHmac } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { dirname, join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import updateFeed from '../electron/app-update-feed.cjs'

const { compareVersions, fileDigest, maxFeedBytes, readRelease, releaseAssetUrl, releaseChannel } = updateFeed
const uploadOrigins = {
  z0: 'https://upload.qiniup.com',
  z1: 'https://upload-z1.qiniup.com',
  z2: 'https://upload-z2.qiniup.com',
  'cn-east-2': 'https://up-cn-east-2.qiniup.com',
}
const s3Regions = { z0: 'cn-east-1', z1: 'cn-north-1', z2: 'cn-south-1', 'cn-east-2': 'cn-east-2' }

const safeBase64 = value => value.toString('base64').replaceAll('+', '-').replaceAll('/', '_')

const retryDelays = [10_000, 30_000, 60_000]
const transientNetwork = new Set([
  'ECONNRESET', 'ETIMEDOUT', 'ECONNREFUSED', 'EAI_AGAIN', 'ENOTFOUND', 'ENETUNREACH', 'EHOSTUNREACH',
  'UND_ERR_CONNECT_TIMEOUT', 'UND_ERR_HEADERS_TIMEOUT', 'UND_ERR_BODY_TIMEOUT', 'UND_ERR_SOCKET',
])

function retryReason(error) {
  if ([408, 429, 500, 502, 503, 504].includes(error.status)) return `HTTP ${error.status}`
  if ([5, 6, 7, 16, 18, 28, 52, 55, 56, 92].includes(error.curlExit)) return `curl ${error.curlExit}`
  const code = error.cause?.code ?? error.code
  if (transientNetwork.has(code)) return code
  if (error.name === 'TimeoutError') return 'timeout'
  if (error instanceof TypeError && error.message === 'fetch failed' && !error.cause) return 'fetch failed'
  if (error.staleFeed) return error.message
}

async function retryMirror(step, operation, wait = delay) {
  for (let attempt = 0; ; attempt++) {
    try {
      return await operation(attempt)
    } catch (error) {
      const reason = retryReason(error)
      const ms = retryDelays[attempt]
      if (!reason || !ms) throw new Error(`${step}: ${reason ?? error.message}`, { cause: error })
      console.warn(`${step}: ${reason} — retrying in ${ms / 1000}s (${attempt + 1}/${retryDelays.length}).`)
      await wait(ms)
    }
  }
}

function uploadToken(config, key, insertOnly) {
  const policy = safeBase64(Buffer.from(JSON.stringify({
    scope: `${config.bucket}:${key}`,
    deadline: Math.floor(Date.now() / 1000) + 3600,
    insertOnly: Number(insertOnly),
  })))
  const signature = safeBase64(createHmac('sha1', config.secretKey).update(policy).digest())
  return `${config.accessKey}:${signature}:${policy}`
}

async function upload(config, prefix, source, file, mimeType, insertOnly, maxSeconds = 1200) {
  const key = `${prefix}/${file}`
  const status = await new Promise((resolve, reject) => {
    const curl = spawn(process.platform === 'win32' ? 'curl.exe' : 'curl', [
      '-q', '--silent', '--show-error', '--connect-timeout', '25', '--max-time', String(maxSeconds),
      '--speed-time', '90', '--speed-limit', '131072',
      '--output', process.platform === 'win32' ? 'NUL' : '/dev/null', '--write-out', '%{http_code}',
      '--form-string', `key=${key}`, '--form', 'token=<-',
      '--form', `file=@./${file};type=${mimeType}`, config.upload,
    ], { cwd: dirname(source), stdio: ['pipe', 'pipe', 'inherit'] })
    let code = ''
    curl.stdout.setEncoding('ascii').on('data', value => { code += value })
    curl.stdin.on('error', () => {})
    curl.on('error', reject)
    curl.on('close', exit => {
      if (exit === 0) resolve(Number(code))
      else reject(Object.assign(new Error(`Qiniu upload of ${file} ended with curl exit ${exit}.`), { curlExit: exit }))
    })
    curl.stdin.end(uploadToken(config, key, insertOnly))
  })
  if (status !== 200 && !(insertOnly && status === 614)) {
    throw Object.assign(new Error(`Qiniu upload returned HTTP ${status}.`), { status })
  }
}

async function readPublicManifest(channel) {
  const response = await fetch(channel.url, {
    redirect: 'error', cache: 'no-store', signal: AbortSignal.timeout(30_000),
  })
  if (!response.ok || !response.body) {
    await response.body?.cancel()
    if (response.status === 404) return null
    throw Object.assign(new Error(`Mirror manifest returned HTTP ${response.status}.`), { status: response.status })
  }
  const chunks = []
  let length = 0
  for await (const chunk of response.body) {
    length += chunk.length
    if (length > maxFeedBytes) throw new Error('Mirror manifest exceeded its size limit.')
    chunks.push(chunk)
  }
  return Buffer.concat(chunks)
}

async function verifyPublicArchive(channel, release, concurrentRanges = 4) {
  const url = releaseAssetUrl(release.file, release.version, channel.url)
  const rangeSize = 1024 * 1024
  const hash = createHash('sha256')

  async function readRange(start) {
    const end = Math.min(start + rangeSize, release.size) - 1
    const length = end - start + 1
    for (let attempt = 1; attempt <= 5; attempt++) {
      try {
        const response = await fetch(url, {
          redirect: 'error', signal: AbortSignal.timeout(25_000), headers: { Range: `bytes=${start}-${end}` },
        })
        if (response.status !== 206 || response.headers.get('content-range') !== `bytes ${start}-${end}/${release.size}`
          || response.headers.get('content-length') !== String(length)) {
          await response.body?.cancel()
          throw new Error(`Unexpected HTTP ${response.status} or range metadata.`)
        }
        const bytes = new Uint8Array(await response.arrayBuffer())
        if (bytes.byteLength !== length) throw new Error('Incomplete range.')
        return bytes
      } catch (error) {
        if (attempt === 5) throw new Error(`Mirror archive bytes ${start}-${end}: ${error.message}`, { cause: error })
        await delay(attempt * 1000)
      }
    }
  }

  for (let offset = 0; offset < release.size; offset += rangeSize * concurrentRanges) {
    const ranges = []
    for (let start = offset; start < Math.min(offset + rangeSize * concurrentRanges, release.size); start += rangeSize) {
      ranges.push(readRange(start))
    }
    for (const bytes of await Promise.all(ranges)) hash.update(bytes)
  }
  if (hash.digest('hex') !== release.sha256) throw new Error('Mirror archive failed SHA-256 verification.')
}

async function manageObject(config, method, url) {
  const { accessKey, secretKey } = config.retention ?? config
  const date = new Date().toISOString().replace(/[-:]|\.\d{3}/g, '')
  const type = 'application/x-www-form-urlencoded'
  const content = `${method} ${url.pathname}${url.search}\nHost: ${url.host}\nContent-Type: ${type}\nX-Qiniu-Date: ${date}\n\n`
  const signature = safeBase64(createHmac('sha1', secretKey).update(content).digest())
  return fetch(url, { method, headers: { Authorization: `Qiniu ${accessKey}:${signature}`, 'Content-Type': type, 'X-Qiniu-Date': date },
    redirect: 'error', signal: AbortSignal.timeout(30_000) })
}

async function* listMirrorKeys(config, prefix) {
  const url = new URL('https://rsf.qiniuapi.com/list')
  url.search = new URLSearchParams({ bucket: config.bucket, prefix, limit: '1000' })
  const markers = new Set()
  while (true) {
    const result = await retryMirror('List '+prefix, async () => {
      const response = await manageObject(config, 'GET', url)
      if (!response.ok) {
        await response.body?.cancel()
        throw Object.assign(new Error(`Qiniu listing failed (HTTP ${response.status}). Retention needs ListObjects on the mirror bucket.`),
          { status: response.status })
      }
      return response.json()
    })
    const items = result.items ?? []
    if (!Array.isArray(items) || (result.marker != null && typeof result.marker !== 'string')) {
      throw new Error('Qiniu returned an invalid object listing.')
    }
    yield* items
    if (!result.marker) break
    if (markers.has(result.marker)) throw new Error('Qiniu repeated a listing marker.')
    markers.add(result.marker)
    url.searchParams.set('marker', result.marker)
  }
}

async function listStableArchives(config) {
  const archives = []
  for await (const { key, fsize } of listMirrorKeys(config,'stable/HLN-W-')) {
    const version = /^stable\/(HLN-W-((?:0|[1-9]\d{0,7})(?:\.(?:0|[1-9]\d{0,7})){2})-win-x64\.zip)$/.exec(key)
    if (version) archives.push({ key, file: version[1], version: version[2], size: fsize })
  }
  return archives
}

function deleteStableArchive(config, key) {
  const { accessKey, secretKey } = config.retention ?? config
  if (![accessKey, secretKey].every(value => /^[a-z0-9_-]+$/i.test(value))) {
    throw new Error('Invalid Qiniu retention credential format.')
  }
  const region = s3Regions[config.region]
  const url = `https://${config.bucket}.s3.${region}.qiniucs.com/${key}`
  return new Promise((resolve, reject) => {
    const curl = spawn(process.platform === 'win32' ? 'curl.exe' : 'curl', [
      '-q', '--silent', '--show-error', '--connect-timeout', '12', '--max-time', '30', '--proto', '=https',
      '--aws-sigv4', `aws:amz:${region}:s3`, '--request', 'DELETE', '--config', '-', '--url', url,
      '--output', process.platform === 'win32' ? 'NUL' : '/dev/null', '--write-out', '%{http_code}',
    ], { stdio: ['pipe', 'pipe', 'inherit'] })
    let code = ''
    curl.stdout.setEncoding('ascii').on('data', value => { code += value })
    curl.stdin.on('error', () => {})
    curl.on('error', reject)
    curl.on('close', exit => {
      if (exit === 0 && ['200', '204'].includes(code)) resolve()
      else reject(new Error(`Qiniu could not delete ${key} (HTTP ${code || '000'}). Check the S3 Bucket Policy for stable archives.`))
    })
    curl.stdin.end(`user = "${accessKey}:${secretKey}"\n`)
  })
}

async function retainLatestArchive(config, channel, manifest, release) {
  const active = `stable/${release.file}`
  const archives = await listStableArchives(config)
  if (!archives.some(archive => archive.key === active && archive.size === release.size)
    || archives.some(archive => compareVersions(archive.version, release.version) > 0)) {
    throw new Error('Qiniu inventory does not match its verified stable release. No archive was deleted.')
  }
  const older = archives.filter(archive => compareVersions(archive.version, release.version) < 0)
  const headers = { 'User-Agent': 'HLN-W-release-retention', Accept: 'application/vnd.github+json' }
  if (process.env.GITHUB_TOKEN) headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`
  for (const archive of older) {
    const response = await fetch(`https://api.github.com/repos/Aron-he/HLN-W/releases/tags/v${archive.version}`,
      { headers, redirect: 'error', signal: AbortSignal.timeout(15_000) })
    const historical = response.ok ? await response.json() : null
    if (!historical) await response.body?.cancel()
    if (!historical || historical.draft || historical.prerelease || !historical.assets?.some(asset =>
      asset.name === archive.file && asset.state === 'uploaded' && asset.size === archive.size)) {
      throw new Error(`Could not verify the GitHub copy of ${archive.file}. No archive was deleted.`)
    }
  }
  if (!(await retryMirror('Check manifest before retention', () => readPublicManifest(channel)))?.equals(manifest)) {
    throw new Error('The public mirror manifest changed during retention. No archive was deleted.')
  }
  for (const { key } of older) {
    await deleteStableArchive(config, key)
  }
  const remaining = await listStableArchives(config)
  if (remaining.length !== 1 || remaining[0].key !== active || remaining[0].size !== release.size) {
    throw new Error('Qiniu stable retention has not converged to the verified release.')
  }
  console.log(`Qiniu stable archives retained: ${release.version}. Removed ${older.length} older releases.`)
}

async function publish(stagedRoot, publicKeyPath, config, { send = upload, wait = delay } = {}) {
  const channel = releaseChannel({ feed: config.feed, publicKey: await readFile(publicKeyPath, 'utf8') })
  const feedPath = join(stagedRoot, 'stable', 'latest.json')
  const manifest = await readFile(feedPath)
  const release = readRelease(JSON.parse(manifest), channel)
  if(release.track==='beta')throw new Error('Private beta packages may not be uploaded to the public mirror.')
  const prefix = channel.url.pathname === '/stable/latest.json' ? 'stable' : `test/v${release.version}-test`
  if (channel.url.pathname !== `/${prefix}/latest.json`) {
    throw new Error('The mirror path does not match the signed release channel and version.')
  }
  async function currentFeed() {
    const current = await readPublicManifest(channel)
    if (!current) return null
    const lastRelease = readRelease(JSON.parse(current), channel)
    const order = compareVersions(release.version, lastRelease.version)
    if (order < 0 || (order === 0 && release.sha256 !== lastRelease.sha256)) {
      throw new Error('The mirror already serves a newer or conflicting release.')
    }
    return current
  }
  const prior = await retryMirror('Read mirror manifest', currentFeed, wait)
  const alreadyCurrent = prior?.equals(manifest) === true
  if (alreadyCurrent && !config.verifyWrite) {
    console.log(`Qiniu mirror already current: ${release.version}`)
    if (prefix === 'stable') await retainLatestArchive(config, channel, manifest, release)
    return
  }
  const archive = join(stagedRoot, 'stable', release.file)
  if (await fileDigest(archive) !== release.sha256) throw new Error('Staged archive failed SHA-256 verification.')
  if (release.delta && prefix==='stable' && !alreadyCurrent) {
    const {publishObjects}=await import('./manager-objects.mjs')
    // Check existence at Kodo. A CDN GET before a first upload can cache a 404.
    const known=new Set()
    for await(const {key} of listMirrorKeys(config,'stable/objects/v1/')){
      if(/^stable\/objects\/v1\/[a-f0-9]{64}$/.test(key))known.add(key.split('/').pop())
    }
    console.log('Existing immutable objects:',known.size)
    const stats=await publishObjects({zip:await readFile(archive),release,channel,config,send,
      known,verifyLarge:(name,size)=>verifyPublicArchive(channel,{
        file:'objects/v1/'+name,version:release.version,sha256:name,size},2),
      retry:(label,work)=>retryMirror(label,work,wait)})
    console.log('Verified immutable W objects',stats)
  }
  if (!alreadyCurrent) {
    console.log(`Uploading Qiniu archive: ${release.version}`)
    // Leave time in the 45-minute job for range verification and publication.
    const deadline = Date.now() + 30 * 60_000
    await retryMirror('Upload ZIP', () => {
      const remaining = Math.floor((deadline - Date.now()) / 1000)
      if (remaining <= 0) throw new Error('ZIP upload time budget exhausted.')
      return send(config, prefix, archive, release.file, 'application/zip', true, Math.min(1200, remaining))
    }, wait)
  }
  console.log(`Verifying public Qiniu archive: ${release.version}`)
  await verifyPublicArchive(channel, release)
  console.log(`Writing signed Qiniu manifest: ${release.version}`)
  await retryMirror('Write signed manifest', async attempt => {
    // A timeout may mean the write succeeded but the response was lost.
    // Revalidate the public version before every overwrite, including retries.
    const current = await currentFeed()
    if (current?.equals(manifest) && (!config.verifyWrite || attempt > 0)) return
    if (prior && !current) throw Object.assign(new Error('Previously verified mirror manifest is missing.'), { staleFeed: true })
    await send(config, prefix, feedPath, 'latest.json', 'application/json', false, 60)
  }, wait)
  await retryMirror('Verify signed manifest', async () => {
    const current = await currentFeed()
    if (!current?.equals(manifest)) {
      throw Object.assign(new Error('Mirror manifest is not current.'), { staleFeed: !current || prior?.equals(current) })
    }
  }, wait)
  if (alreadyCurrent) console.log(`Qiniu mirror write verified: ${release.version}`)
  else console.log(`Qiniu mirror published: ${release.version}`)
  if (prefix === 'stable') await retainLatestArchive(config, channel, manifest, release)
}

async function main() {
  const [,, root, keyFile] = process.argv
  const { QINIU_BUCKET: bucket, QINIU_REGION: region, QINIU_MIRROR_FEED: feed,
    QINIU_ACCESS_KEY: accessKey, QINIU_SECRET_KEY: secretKey, QINIU_VERIFY_WRITE: verifyWrite,
    QINIU_RETENTION_ACCESS_KEY: retentionAccessKey, QINIU_RETENTION_SECRET_KEY: retentionSecretKey } = process.env
  const origin = Object.hasOwn(uploadOrigins, region) ? uploadOrigins[region] : undefined
  if (!root || !keyFile || !/^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/.test(bucket ?? '') || !origin || !feed || !accessKey || !secretKey) {
    console.error('Set the Qiniu region, bucket, HTTPS mirror feed, upload credentials and staged release paths.')
    process.exitCode = 1
  } else {
    const retention = retentionAccessKey && retentionSecretKey ? { accessKey: retentionAccessKey, secretKey: retentionSecretKey } : undefined
    await publish(root, keyFile, { bucket, region, feed, accessKey, secretKey, upload: origin, retention, verifyWrite: verifyWrite === '1' }).catch(error => {
      console.error(error.message)
      process.exitCode = 1
    })
  }
}

if (import.meta.main) await main()

export { uploadOrigins, upload, readPublicManifest, verifyPublicArchive, publish, retryMirror }
