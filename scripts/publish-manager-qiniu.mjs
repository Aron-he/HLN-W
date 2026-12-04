import { spawn } from 'node:child_process'
import { createHash, createHmac } from 'node:crypto'
import { open, readFile } from 'node:fs/promises'
import { dirname, join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import updateFeed from '../electron/app-update-feed.cjs'

const { compareVersions, fileDigest, maxFeedBytes, readRelease, releaseAssetUrl, releaseChannel } = updateFeed
const uploadOrigins = {
  z0: 'https://upload.qiniup.com',
  z1: 'https://upload-z1.qiniup.com',
  z2: 'https://up-z2.qiniup.com',
  'cn-east-2': 'https://up-cn-east-2.qiniup.com',
}

const safeBase64 = value => value.toString('base64').replaceAll('+', '-').replaceAll('/', '_')

function uploadToken(config, key, insertOnly) {
  const policy = safeBase64(Buffer.from(JSON.stringify({
    scope: `${config.bucket}:${key}`,
    deadline: Math.floor(Date.now() / 1000) + 3600,
    insertOnly: Number(insertOnly),
  })))
  const signature = safeBase64(createHmac('sha1', config.secretKey).update(policy).digest())
  return `${config.accessKey}:${signature}:${policy}`
}

async function upload(config, prefix, source, file, mimeType, insertOnly) {
  const key = `${prefix}/${file}`
  const status = await new Promise((resolve, reject) => {
    const curl = spawn(process.platform === 'win32' ? 'curl.exe' : 'curl', [
      '-q', '--silent', '--show-error', '--connect-timeout', '25', '--max-time', '1200',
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
      else reject(new Error(`Qiniu upload of ${file} ended with curl exit ${exit}.`))
    })
    curl.stdin.end(uploadToken(config, key, insertOnly))
  })
  if (status !== 200 && !(insertOnly && status === 614)) throw new Error(`Qiniu upload returned HTTP ${status}.`)
}

async function uploadArchive(config, prefix, path, release) {
  const key = prefix + '/' + release.file
  const endpoint = config.upload + '/buckets/' + config.bucket + '/objects/' +
    safeBase64(Buffer.from(key)) + '/uploads'
  const authorization = 'UpToken ' + uploadToken(config, key, true)
  async function request(url, method, headers = {}, body, retryable = false) {
    for (let attempt = 0; ; attempt++) {
      const response = await fetch(url, {
        method, headers: { Authorization: authorization, ...headers }, body,
        redirect: 'error', signal: AbortSignal.timeout(75000),
      }).catch(error => {
        if (!retryable || attempt >= 3) throw new Error('Qiniu multipart ' + method + ' transport failed.', { cause: error })
        return null
      })
      if (response?.ok) return response.json()
      const status = response?.status
      await response?.body?.cancel()
      if (status === 614) return null
      if (!retryable || attempt >= 3 || (status && status !== 429 && status < 500)) {
        throw new Error('Qiniu multipart ' + method + ' returned HTTP ' + status + '.')
      }
      await delay((attempt + 1) * 2000)
    }
  }

  const initiated = await request(endpoint, 'POST')
  if (initiated === null) return
  if (typeof initiated.uploadId !== 'string' || !initiated.uploadId) throw new Error('Qiniu did not return an upload ID.')
  const upload = endpoint + '/' + encodeURIComponent(initiated.uploadId)
  const archive = await open(path, 'r')
  const partSize = 4 * 1024 * 1024
  const count = Math.ceil(release.size / partSize)
  const parts = new Array(count)
  try {
    for (let batch = 0; batch < count; batch += 4) {
      await Promise.all(Array.from({ length: Math.min(4, count - batch) }, async (_, slot) => {
        const index = batch + slot
        const offset = index * partSize
        const buffer = Buffer.allocUnsafe(Math.min(partSize, release.size - offset))
        let received = 0
        while (received < buffer.length) {
          const { bytesRead } = await archive.read(buffer, received, buffer.length - received, offset + received)
          if (!bytesRead) throw new Error('Unexpected end of release archive.')
          received += bytesRead
        }
        const partNumber = index + 1
        const part = await request(upload + '/' + partNumber, 'PUT', {
          'Content-Type': 'application/octet-stream',
          'Content-MD5': createHash('md5').update(buffer).digest('hex'),
        }, buffer, true)
        if (typeof part?.etag !== 'string' || !part.etag) throw new Error('Qiniu did not confirm part ' + partNumber + '.')
        parts[index] = { partNumber, etag: part.etag }
      }))
      console.log('Qiniu archive parts: ' + Math.min(batch + 4, count) + '/' + count)
    }
    await request(upload, 'POST', { 'Content-Type': 'application/json' }, JSON.stringify({
      parts, fname: release.file, mimeType: 'application/zip',
    }))
  } finally {
    await archive.close()
  }
}

async function readPublicManifest(channel) {
  const response = await fetch(channel.url, {
    redirect: 'error', cache: 'no-store', signal: AbortSignal.timeout(30_000),
  })
  if (!response.ok || !response.body) {
    await response.body?.cancel()
    if (response.status === 404) return null
    throw new Error(`Mirror manifest returned HTTP ${response.status}.`)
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

async function verifyPublicArchive(channel, release) {
  const url = releaseAssetUrl(release.file, release.version, channel.url)
  for (let attempt = 0; attempt < 6; attempt++) {
    const response = await fetch(url, { redirect: 'error', signal: AbortSignal.timeout(10 * 60_000) })
    if (response.status === 404) {
      await response.body?.cancel()
      await delay(3000)
      continue
    }
    if (!response.ok || !response.body) {
      await response.body?.cancel()
      throw new Error(`Mirror archive returned HTTP ${response.status}.`)
    }
    const hash = createHash('sha256')
    let size = 0
    for await (const chunk of response.body) {
      size += chunk.length
      if (size > release.size) throw new Error('Public archive exceeded its signed size.')
      hash.update(chunk)
    }
    if (size !== release.size || hash.digest('hex') !== release.sha256) throw new Error('Mirror archive failed SHA-256 verification.')
    return
  }
  throw new Error('The uploaded archive is not available at the mirror URL.')
}

async function publish(stagedRoot, publicKeyPath, config) {
  const channel = releaseChannel({ feed: config.feed, publicKey: await readFile(publicKeyPath, 'utf8') })
  const feedPath = join(stagedRoot, 'stable', 'latest.json')
  const manifest = await readFile(feedPath)
  const release = readRelease(JSON.parse(manifest), channel)
  const prefix = channel.url.pathname === '/stable/latest.json' ? 'stable' : `test/v${release.version}-test`
  if (channel.url.pathname !== `/${prefix}/latest.json`) {
    throw new Error('The mirror path does not match the signed release channel and version.')
  }
  const prior = await readPublicManifest(channel)
  if (prior) {
    const lastRelease = readRelease(JSON.parse(prior), channel)
    const order = compareVersions(release.version, lastRelease.version)
    if (order < 0 || (order === 0 && release.sha256 !== lastRelease.sha256)) {
      throw new Error('The mirror already serves a newer or conflicting release.')
    }
  }
  const alreadyCurrent = prior?.equals(manifest) === true
  if (alreadyCurrent && !config.verifyWrite) {
    console.log(`Qiniu mirror already current: ${release.version}`)
    return
  }
  const archive = join(stagedRoot, 'stable', release.file)
  if (await fileDigest(archive) !== release.sha256) throw new Error('Staged archive failed SHA-256 verification.')
  if (!alreadyCurrent) {
    console.log(`Uploading Qiniu archive: ${release.version}`)
    await uploadArchive(config, prefix, archive, release)
  }
  console.log(`Verifying public Qiniu archive: ${release.version}`)
  await verifyPublicArchive(channel, release)
  console.log(`Writing signed Qiniu manifest: ${release.version}`)
  await upload(config, prefix, feedPath, 'latest.json', 'application/json', false)
  if (!(await readPublicManifest(channel))?.equals(manifest)) throw new Error('Mirror manifest is not current. Check the CDN cache settings.')
  if (alreadyCurrent) console.log(`Qiniu mirror write verified: ${release.version}`)
  else console.log(`Qiniu mirror published: ${release.version}`)
}

const [,, root, keyFile] = process.argv
const { QINIU_BUCKET: bucket, QINIU_REGION: region, QINIU_MIRROR_FEED: feed,
  QINIU_ACCESS_KEY: accessKey, QINIU_SECRET_KEY: secretKey, QINIU_VERIFY_WRITE: verifyWrite } = process.env
const origin = Object.hasOwn(uploadOrigins, region) ? uploadOrigins[region] : undefined
if (!root || !keyFile || !/^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/.test(bucket ?? '') || !origin || !feed || !accessKey || !secretKey) {
  console.error('Set the Qiniu region, bucket, HTTPS mirror feed, upload credentials and staged release paths.')
  process.exitCode = 1
} else {
  await publish(root, keyFile, { bucket, feed, accessKey, secretKey, upload: origin, verifyWrite: verifyWrite === '1' }).catch(error => {
    console.error(error.message)
    process.exitCode = 1
  })
}
