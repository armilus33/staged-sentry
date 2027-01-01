import test from 'node:test'
import assert from 'node:assert/strict'
import {execFileSync} from 'node:child_process'
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {audit,check,inspect} from './guard.mjs'

for (const [label,name,value] of [
  ['private-key','notes','-----BEGIN '+'OPENSSH PRIVATE KEY-----'],
  ['provider-token','code','ghp_'+'x'.repeat(36)],
  ['embedded-auth','config','https://'+'test:sample'+'@'+'example.invalid'],
  ['credential-assignment','app','password='+ 'v'.repeat(16)],
  ['local-path','docs','/home/'+'tester/work'],
  ['email','readme','sample'+'@example.invalid'],
  ['restricted-file','nested/.env.local',''],
  ['binary-review','data','\0']
]) test(label,()=>assert.ok(inspect(name,Buffer.from(value)).includes(label)))
test('noreply is allowed',()=>assert.deepEqual(inspect('a',Buffer.from('1+demo@users.noreply.github.com')),[]))
test('missing repo fails closed',()=>assert.equal(check('missing-directory').status,'hold'))
test('scan the index even if a secret disappeared from disk',t=>{
  const dir=mkdtempSync(join(tmpdir(),'guard-'))
  t.after(()=>rmSync(dir,{recursive:true,force:true}))
  const env={...process.env}
  for(const k in env) if(k.startsWith('GIT_')) delete env[k]
  const git=(...args)=>execFileSync('git',args,{cwd:dir,env})
  git('init','-q')
  git('config','user.name','Tester')
  git('config','user.email','1+demo@users.noreply.github.com')
  assert.equal(check(dir).status,'hold')
  const file=join(dir,'test.txt')
  const fake='github_pat_'+'x'.repeat(50)
  writeFileSync(file,fake)
  git('add','test.txt')
  writeFileSync(file,'clean')
  const result=check(dir)
  assert.equal(result.status,'hold')
  assert.ok(result.issues.some(x=>x.rule==='provider-token'))
  assert.ok(!JSON.stringify(result).includes(fake))
  git('add','test.txt')
  assert.equal(check(dir).status,'screened')
  git('config','user.email','private'+'@example.invalid')
  assert.equal(check(dir).status,'hold')
})
test('empty portfolio counts zero updates',t=>{
  const dir=mkdtempSync(join(tmpdir(),'empty-'))
  t.after(()=>rmSync(dir,{recursive:true,force:true}))
  assert.equal(audit(dir).screened,0)
})
test('long single-line text can be screened',()=>{
  assert.deepEqual(inspect('data',Buffer.from('x'.repeat(200000))),[])
})
test('lookalike noreply domain still requires review',()=>{
  assert.ok(inspect('a',Buffer.from('user'+'@'+'users.noreply.github.com.invalid')).includes('email'))
})
