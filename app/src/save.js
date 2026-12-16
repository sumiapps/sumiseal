// Write bounded Blob slices in order. Only a successful close commits the file.
export async function writeBlob(handle,blob){
  const writer=await handle.createWritable()
  const chunkSize=1024*1024
  try {
    for(let offset=0;offset<blob.size;offset+=chunkSize){
      await writer.write(blob.slice(offset,offset+chunkSize))
    }
    await writer.close()
  } catch(err) {
    await writer.abort().catch(()=>{})
    throw err
  }
}
