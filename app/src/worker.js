import { MAX_PLAINTEXT_BYTES, TIER3_DESKTOP_MAX_PLAINTEXT_BYTES, TIER3_MOBILE_MAX_PLAINTEXT_BYTES } from '../../core/constants.js'
import { SumiCryptoError } from '../../core/errors.js'
import { handleWorkerRequest } from '../../core/worker.js'
import { parseHeader, unwrapHeaderAndDerivePayloadKey, inspectHeader } from '../../core/header.js'
import { createBlobDecryptSink, decryptStreamToSink, sealFilesStream } from '../../core/stream.js'
import { StreamingTarDecoder, encodePaxRecord, validateAndNormalizeTarPath } from '../../core/tar.js'
import { inspectCandidatePlaintextForSecrets } from '../../core/bech32m.js'
import { tarEntrySize, TAR_END, MAX_FILES } from './limits.js'

// Account for the archive itself before starting a KDF. Paths and PAX sizes follow packTarStream.
async function preflight({files,limit,password}) {
  let size=TAR_END
  const paths=new Set()
  // The tar format allows at most 10,000 entries (TAR_MAX_ENTRIES); report it as a file-count limit on every device.
  if(files.length>MAX_FILES) throw Error('count')
  for (const {path,file} of files) {
    const {collisionKey,normalizedPath:name}=validateAndNormalizeTarPath(path)
    if(paths.has(collisionKey)) throw Error()
    paths.add(collisionKey)
    size+=tarEntrySize(name,file.size)
    if(size>limit) throw Error('limit')
    const sample=new Uint8Array(await file.slice(0,4096).arrayBuffer())
    try {
      const text=new TextDecoder().decode(sample).normalize('NFC')
      if(inspectCandidatePlaintextForSecrets(file.name,sample).warning ||
        /-----BEGIN |SUMI-(SECRET-KEY|KEY)-/i.test(text) ||
        (password && (text.includes(password.normalize('NFC')) || name.includes(password.normalize('NFC')))))
        throw Error('blocked')
    } finally { sample.fill(0) }
  }
  return size
}

// Large exports keep only the stream and its authenticated header until the user chooses a file.
let pending
async function prepare({files,options},onProgress) {
  pending=sealFilesStream(files,{...options,onProgress})
  const {value:header}=await pending.next()
  return {header,headerInfo:inspectHeader(header)}
}
async function writePending(handle){
  const writer=await handle.createWritable()
  try {
    await writer.write(pendingHeader)
    for await (const chunk of pending) await writer.write(chunk)
    await writer.close()
  } catch(err) {
    await writer.abort().catch(()=>{})
    throw err
  }
  return true
}
let pendingHeader

// Small files use private segmented Blobs. Large files use a manifest-only first pass,
// then a second authenticated pass per selected path, committing only at verified EOF.
async function extract({file,credential,info,expectedHeaderHash,maxTotalBytes,large,handle,path,mobilePolicy},onProgress) {
  if(!info || typeof info.isPaxTar!=='boolean') throw new SumiCryptoError()
  const cap=maxTotalBytes ?? (mobilePolicy?TIER3_MOBILE_MAX_PLAINTEXT_BYTES:large||handle?MAX_PLAINTEXT_BYTES:TIER3_DESKTOP_MAX_PLAINTEXT_BYTES)
  let writer,part,selected=false
  const files=[]
  async function start(meta) {
    selected=meta.type==='file' && (!handle || meta.path===path)
    if(!selected) return
    files.push(meta)
    if(handle) writer=await handle.createWritable()
    else if(!large) part=createBlobDecryptSink(Math.min(8388608,Math.max(1,meta.size)),cap)
  }
  async function data(bytes){
    if(!selected) return
    if(writer) await writer.write(bytes)
    else part?.write(bytes)
  }
  function end(){
    if(part) files.at(-1).blob=part.commit().blob
    part=null
  }
  const decoder=info.isPaxTar?new StreamingTarDecoder({maxTotalBytes:cap,onEntryStart:start,onEntryData:data,onEntryEnd:end}):null
  const sink={
    async write(bytes){
      if(decoder) return decoder.write(bytes)
      if(!files.length) await start({path:'unsealed.bin',type:'file',size:file.size})
      await data(bytes)
    },
    async commit(){
      if(decoder){
        await decoder.finish()
        // V1 requires BOTH zero blocks even if the last entry ended on a block boundary.
        if(decoder.state!=='EOF_TRAILING_ZEROS') throw Error()
      } else end()
      if(handle && !writer) throw new SumiCryptoError()
      if(writer) await writer.close()
      return handle?true:files
    },
    async abort(){
      part?.abort()
      files.length=0
      if(writer) await writer.abort().catch(()=>{})
    }
  }
  const boundHash=expectedHeaderHash ?? info.headerHash ?? info.headerHashHex
  return (await decryptStreamToSink(file,credential,sink,{
    onProgress,
    mobilePolicy,
    maxTotalBytes:cap,
    expectedIsPaxTar:Boolean(info.isPaxTar),
    expectedHeaderHash:boundHash,
    _skipInternalTarValidator:Boolean(decoder)
  })).committed
}

self.onmessage=async ({data:message})=>{
  const {type,payload:p}=message
  let last=-1
  function progress({bytesProcessed,totalBytes,phase}) {
    const percent=Math.min(100,Math.floor(100*bytesProcessed/(totalBytes||1)))
    if (percent!==last || phase==='done') self.postMessage({type:'progress',phase,percent})
    last=percent
  }
  try {
    let result
    switch(type) {
      case 'preflight': result=await preflight(p);break
      case 'trial': {
        const h=parseHeader(p.header,{mobilePolicy:p.mobilePolicy})
        await unwrapHeaderAndDerivePayloadKey(h,p.credential,{mobilePolicy:p.mobilePolicy})
        result=true
        break
      }
      case 'prepare':
        result=await prepare(p,progress)
        pendingHeader=result.header
        break
      case 'write': result=await writePending(p.handle);break
      case 'extract': result=await extract(p,progress);break
      default: result=(await handleWorkerRequest(message,progress)).result
    }
    self.postMessage({type:'result',result})
  } catch(err) {
    self.postMessage({type:'error',code:['limit','blocked','count'].includes(err.message)?err.message:err.code})
  }
}
