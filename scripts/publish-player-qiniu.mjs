import { createHash } from 'node:crypto'
import { mkdir, readFile, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import updateFeed from '../electron/app-update-feed.cjs'
import { readPublicManifest, upload, uploadOrigins, verifyPublicArchive } from './publish-manager-qiniu.mjs'
import { verifyPlayerInstaller } from './player-update-signature.mjs'

const prefix = 'stable/hln-c'
const mirror = { url: new URL(`https://updates.wuyouxiang.top/${prefix}/latest.json`) }
const upstream = 'https://github.com/Aron-he/HLN-C/releases/download'
const tagPattern = /^v(?:0|[1-9]\d{0,7})(?:\.(?:0|[1-9]\d{0,7})){2}$/
const [output, publicKeyPath] = process.argv.slice(2)
const { QINIU_BUCKET: bucket, QINIU_REGION: region, QINIU_ACCESS_KEY: accessKey,
  QINIU_SECRET_KEY: secretKey, HLN_C_RELEASE_TAG: requestedTag, GITHUB_TOKEN: githubToken } = process.env
if (!output || !publicKeyPath || !/^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/.test(bucket ?? '') ||
    !Object.hasOwn(uploadOrigins, region) || !accessKey || !secretKey) {
  throw new Error('Missing HLN-C staging paths or Qiniu configuration.')
}
const config = { bucket, accessKey, secretKey, upload: uploadOrigins[region] }
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex')

async function readBytes(url, max, headers) {
  const response = await fetch(url, { signal: AbortSignal.timeout(90_000), headers })
  if (!response.ok || !response.body) {
    await response.body?.cancel()
    throw new Error(`Could not read the release asset (HTTP ${response.status}).`)
  }
  let size = 0
  const chunks = []
  for await (const chunk of response.body) {
    size += chunk.length
    if (size > max) throw new Error('The release asset exceeds its size limit.')
    chunks.push(chunk)
  }
  return Buffer.concat(chunks)
}

async function latestRelease() {
  const headers = { Accept: 'application/vnd.github+json' }
  if (githubToken) headers.Authorization = `Bearer ${githubToken}`
  const release = JSON.parse(await readBytes('https://api.github.com/repos/Aron-he/HLN-C/releases/latest', 128 * 1024, headers))
  if (release.draft || release.prerelease || !tagPattern.test(release.tag_name) || !Array.isArray(release.assets)) {
    throw new Error('GitHub did not return a stable HLN-C release.')
  }
  return release
}

async function run() {
  const release = await latestRelease()
  const tag = release.tag_name
  if (requestedTag && requestedTag !== tag) throw new Error('Only the newest stable HLN-C release can be mirrored.')
  const version = tag.slice(1)
  const file = `HLN-C_${version}_x64-setup.exe`
  const readAsset = async (name, max) => {
    const asset = release.assets.find(row => row.name === name && row.state === 'uploaded')
    const expected = /^sha256:([a-f0-9]{64})$/.exec(asset?.digest ?? '')
    if (!expected || !Number.isSafeInteger(asset.size) || asset.size < 1 || asset.size > max) {
      throw new Error(`Official release asset metadata is missing: ${name}.`)
    }
    const bytes = await readBytes(`${upstream}/${tag}/${name}`, asset.size)
    if (bytes.length !== asset.size || sha256(bytes) !== expected[1]) throw new Error(`GitHub asset checksum failed: ${name}.`)
    return bytes
  }
  const official = JSON.parse(await readAsset('latest.json', updateFeed.maxFeedBytes))
  const platform = official.platforms?.['windows-x86_64']
  if (official.version !== version || platform?.url !== `${upstream}/${tag}/${file}` || typeof platform.signature !== 'string') {
    throw new Error('The official manifest does not match the stable release.')
  }
  const mirrored = { ...official, platforms: {
    'windows-x86_64': { ...platform, url: new URL(file, mirror.url).href },
  } }
  const manifest = Buffer.from(JSON.stringify(mirrored, null, 2) + '\n')
  if (manifest.length > updateFeed.maxFeedBytes) throw new Error('The mirror manifest exceeds the updater size limit.')
  const prior = await readPublicManifest(mirror)
  if (prior) {
    const last = JSON.parse(prior)
    if (!tagPattern.test('v' + last.version)) throw new Error('Invalid existing mirror version.')
    const order = updateFeed.compareVersions(version, last.version)
    if (order < 0 || (order === 0 && last.platforms?.['windows-x86_64']?.signature !== platform.signature)) {
      throw new Error('The mirror already serves a newer or conflicting HLN-C version.')
    }
    if (prior.equals(manifest)) {
      console.log(`HLN-C Qiniu mirror already current: ${version}.`)
      return
    }
  }
  const [installer, signature, publicKey] = await Promise.all([
    readAsset(file, 64 * 1024 * 1024),
    readAsset(file + '.sig', 4096),
    readFile(publicKeyPath, 'utf8'),
  ])
  if (signature.toString().trim() !== platform.signature) throw new Error('The installer signature differs from the official manifest.')
  verifyPlayerInstaller(installer, signature, publicKey, version)
  await mkdir(output, { recursive: true })
  const installerPath = join(output, file)
  const manifestPath = join(output, 'latest.json')
  await writeFile(installerPath, installer)
  await writeFile(manifestPath, manifest)
  await upload(config, prefix, installerPath, file, 'application/octet-stream', true)
  await verifyPublicArchive(mirror, { version, file, size: installer.length, sha256: sha256(installer) })
  if ((await latestRelease()).tag_name !== tag) throw new Error('The latest release changed while verifying the mirror.')
  await upload(config, prefix, manifestPath, 'latest.json', 'application/json', false)
  if (!(await readPublicManifest(mirror))?.equals(manifest)) throw new Error('The public mirror is not serving the verified manifest.')
  console.log(`HLN-C Qiniu mirror published and verified: ${version}.`)
}

await run().catch(error => {
  console.error(error.message)
  process.exitCode = 1
})
