import { createServer } from 'node:http'
import { readFileSync, statSync, createReadStream } from 'node:fs'
import { extname, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = fileURLToPath(new URL('./dist/', import.meta.url))
const rules = readFileSync(root + '_headers','utf8').trim().split(/\n\s*\n/).map(block => {
  const [pattern, ...lines] = block.split('\n').filter(line => !line.startsWith('#'))
  return [pattern, Object.fromEntries(lines.map(line => {
    const i = line.indexOf(':')
    return [line.slice(0,i).trim(), line.slice(i+1).trim()]
  }))]
})
// Cloudflare Pages-style _redirects: "from to status". "/x/*" is a case-sensitive prefix
// match whose remainder replaces ":splat"; anything else must match the path exactly.
let redirects=[]
try {
  redirects=readFileSync(root + '_redirects','utf8').split('\n').map(l=>l.trim())
    .filter(l=>l && !l.startsWith('#')).map(l=>l.split(/\s+/))
} catch {}
export function redirect(path) {
  for (const [from,to,status='302'] of redirects) {
    if (from.endsWith('/*') ? path.startsWith(from.slice(0,-1)) : path===from)
      return [Number(status), from.endsWith('/*') ? to.replace(':splat',path.slice(from.length-1)) : to]
  }
}
const mime = {'.html':'text/html; charset=utf-8','.js':'text/javascript; charset=utf-8',
  '.mjs':'text/javascript; charset=utf-8','.css':'text/css; charset=utf-8','.svg':'image/svg+xml',
  '.wasm':'application/wasm','.txt':'text/plain; charset=utf-8','.woff2':'font/woff2'}

export function serve(req,res) {
  let path
  try { path = decodeURIComponent(new URL(req.url, 'http://localhost').pathname) } catch {}
  if (!path || path.includes('\0') || path.includes('\\') || path.split('/').includes('..')) {
    res.writeHead(400).end()
    return
  }
  const moved = redirect(path)
  if (moved) {
    const search = new URL(req.url, 'http://localhost').search
    return res.writeHead(moved[0],{Location:moved[1]+search,'Content-Length':0,'Cache-Control':'no-store'}).end()
  }
  let file = resolve(root, '.'+path)
  if (!file.startsWith(root) && file+sep!==root) return res.writeHead(403).end()
  if (statSync(file,{throwIfNoEntry:false})?.isDirectory()) file = resolve(file,'index.html')
  const ok = !['/_headers','/_redirects'].includes(path) && statSync(file,{throwIfNoEntry:false})?.isFile()
  if (!ok) file = root+'404.html'
  for (const [pattern,headers] of rules) {
    if (pattern==='/*' || pattern==='/'+file.slice(root.length)) {
      for (const [key,value] of Object.entries(headers)) res.setHeader(key,value)
    }
  }
  if (!['GET','HEAD'].includes(req.method)) return res.writeHead(405).end()
  res.writeHead(ok?200:404,{'Content-Type':res.getHeader('Content-Type') || mime[extname(file)] || 'application/octet-stream',
    'Content-Length':statSync(file).size,'Cache-Control':'no-store'})
  if (req.method==='HEAD') return res.end()
  createReadStream(file).on('error',()=>res.destroy()).pipe(res)
}

if (resolve(process.argv[1] || '')===fileURLToPath(import.meta.url)) {
  const server=createServer(serve)
  server.listen(Number(process.env.PORT ?? 4173),'127.0.0.1',()=>{
    console.log('http://127.0.0.1:'+server.address().port)
  })
}
