import { createHash, createPublicKey, verify } from 'node:crypto'

const derHeader = Buffer.from('302a300506032b6570032100', 'hex')
const commentPrefix = 'trusted comment: '
const unpack = value => Buffer.from(String(value).trim(), 'base64').toString('utf8').trim().split(/\r?\n/)

export function verifyPlayerInstaller(installer, signature, publicKey, version) {
  // Tauri stores Minisign documents inside a second base64 envelope.
  const [, keyLine = ''] = unpack(publicKey)
  const [, signatureLine = '', commentLine = '', globalLine = ''] = unpack(signature)
  const key = Buffer.from(keyLine, 'base64')
  const sig = Buffer.from(signatureLine, 'base64')
  const contextSignature = Buffer.from(globalLine, 'base64')
  const comment = commentLine.slice(commentPrefix.length)
  if (key.length !== 42 || key.subarray(0, 2).toString() !== 'Ed' || sig.length !== 74 ||
      sig.subarray(0, 2).toString() !== 'ED' || !sig.subarray(2, 10).equals(key.subarray(2, 10)) ||
      contextSignature.length !== 64 || !commentLine.startsWith(commentPrefix) ||
      !comment.split('\t').includes('version:' + version)) {
    throw new Error('Installer signature has the wrong key, algorithm or version.')
  }
  const ed25519 = createPublicKey({ key: Buffer.concat([derHeader, key.subarray(10)]), format: 'der', type: 'spki' })
  const packageSignature = sig.subarray(10)
  if (!verify(null, createHash('blake2b512').update(installer).digest(), ed25519, packageSignature) ||
      !verify(null, Buffer.concat([packageSignature, Buffer.from(comment)]), ed25519, contextSignature)) {
    throw new Error('Installer signature verification failed.')
  }
}
