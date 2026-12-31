import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFileSync, readdirSync, existsSync } from 'node:fs';
import { join } from 'node:path';
const modules = ['Identity', 'Users', 'MiniApps', 'Notifications'];
function walk(dir) { return readdirSync(dir,{withFileTypes:true}).flatMap(x=>x.isDirectory()?walk(join(dir,x.name)):[join(dir,x.name)]); }
test('module files live in domain, features, contracts, infrastructure or endpoints',()=>{
 for(const module of modules) {
   const parent=join('Modules',module);
   assert(existsSync(join(parent,'Domain')));
   assert(existsSync(join(parent,'Features')));
   for(const entry of readdirSync(parent,{withFileTypes:true})) {
     assert(entry.isDirectory() && ['Domain','Features','Contracts','Infrastructure','Endpoints'].includes(entry.name),parent+'/'+entry.name);
   }
   for(const file of walk(join(parent,'Domain')).filter(f=>f.endsWith('.cs'))) {
     const source=readFileSync(file,'utf8');
     assert(!/^\s*using\s+(?:Microsoft\.(?:AspNetCore|EntityFrameworkCore)|Npgsql|OpenIddict|YSuper_BE\.Data)\b/m.test(source),file+' domain references infrastructure');
   }
 }
});
