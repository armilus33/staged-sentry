import {execFileSync} from 'node:child_process'
import {lstatSync,readdirSync,existsSync} from 'node:fs'
import {join,resolve} from 'node:path'
import {pathToFileURL} from 'node:url'

const patterns = [
  ['private-key', /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/],
  ['provider-token', /(?:github_pat_|gh[pousr]_|sk-(?:proj-|svcacct-)?|xox[baprs]-)[\w-]{16,}|AKIA[A-Z0-9]{16}/],
  ['embedded-auth', /[a-z]{1,32}:\/\/[^/\s:@'"]+:[^/\s@'"]+@/i],
  ['credential-assignment', /\b(?:api[_-]?key|password|secret|access[_-]?token|client_secret|token)["']?\s*[:=]\s*["']?[A-Za-z0-9+_./=-]{8,}/i],
  ['local-path', /(?:[a-z]:[\\/]Users[\\/]|\/(?:home|Users)\/)[^/\\\s'"]+[\\/]/i],
  ['email', /[\w.+-]@(?!users\.noreply\.github\.com(?![\w.-]))[\w.-]+\.[a-z]{2,}/i]
]
export function inspect(name,bytes){
  const flags = new Set()
  if (/(^|\/)(?:\.env(?:\..*)?|\.npmrc|\.netrc|id_rsa|id_ed25519|credentials(?:\.json)?|.*\.(?:pem|p12|pfx|key|kdbx|sqlite|log|token))$/i.test(name)) flags.add('restricted-file')
  if(bytes.includes(0)||bytes.toString().includes('\ufffd')) flags.add('binary-review')
  const text=name+'\n'+bytes.toString()
  for(const [label,re] of patterns) if(re.test(text)) flags.add(label)
  return [...flags]
}
function git(cwd,args,input){
  return execFileSync('git',['--no-replace-objects',...args],{cwd,input,stdio:['pipe','pipe','pipe'],maxBuffer:32*1024*1024,timeout:30000})
}
export function check(dir){
  const issues = []
  let files=0
  try{
    if(lstatSync(dir).isSymbolicLink()||lstatSync(join(dir,'.git')).isSymbolicLink()||!lstatSync(join(dir,'.git')).isDirectory()) throw Error()
    const entries=git(dir,['ls-files','--stage','-z']).toString().split('\0').filter(Boolean)
    if(!entries.length) issues.push({rule:'empty-index'})
    const records=entries.map(line=>{
      const tab=line.indexOf('\t')
      const [mode,id,stage]=line.slice(0,tab).split(' ')
      if(!/^100(644|755)$/.test(mode)||stage!=='0'||!/^([0-9a-f]{40}|[0-9a-f]{64})$/.test(id)) throw Error()
      return {id,name:line.slice(tab+1)}
    })
    const request=records.map(r=>r.id+'\n').join('')
    const sizes=git(dir,['cat-file','--batch-check'],request).toString().trim().split('\n')
    let total=0
    for(const [i,r] of records.entries()){
      const [id,type,n]=sizes[i].split(' ')
      if(id!==r.id||type!=='blob'||!/^\d+$/.test(n)||+n>2**21||(total+=+n)>24*2**20) throw Error()
      r.size=+n
    }
    const data=git(dir,['cat-file','--batch'],request)
    let offset=0
    for(const r of records){
      const end=data.indexOf(10,offset)
      if(end<0||data.toString('ascii',offset,end)!==r.id+' blob '+r.size) throw Error()
      const bytes=data.subarray(end+1,end+1+r.size)
      if(bytes.length!==r.size) throw Error()
      offset=end+r.size+2
      files++
      for(const rule of inspect(r.name,bytes)) issues.push({entry:files,rule})
    }
    for(const role of ['AUTHOR','COMMITTER']){
      const identity=git(dir,['var','GIT_'+role+'_IDENT']).toString()
      if(!/<[a-z0-9+-]+@users\.noreply\.github\.com>/i.test(identity)) issues.push({rule:'identity-review'})
    }
  }catch{issues.push({rule:'incomplete-or-unsupported'})}
  return {files,issues,status:issues.length?'hold':'screened'}
}
export function audit(root){
  const folders=readdirSync(root,{withFileTypes:true}).filter(d=>d.isDirectory()&&!d.isSymbolicLink()&&existsSync(join(root,d.name,'.git'))).sort((a,b)=>a.name.localeCompare(b.name))
  const results=folders.map((d,i)=>({position:i+1,...check(join(root,d.name))}))
  return {target:100,found:results.length,screened:results.filter(x=>x.status==='screened').length,results}
}
if(process.argv[1]&&pathToFileURL(resolve(process.argv[1])).href===import.meta.url){
  const [op,path='.']=process.argv.slice(2)
  if(!['check','audit'].includes(op)) process.exit(2)
  try{
    const result=op==='check'?check(resolve(path)):audit(resolve(path))
    console.log(JSON.stringify(result,null,2))
    if(op==='check'?result.status!=='screened':!result.found||result.found!==result.screened) process.exitCode=1
  }catch{console.error('Audit unavailable');process.exitCode=2}
}
