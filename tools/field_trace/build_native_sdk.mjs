// Diagnostic-only SDK artifact builder. The canonical SDK and uploaded normal
// browser bundle are never modified. The source manifest binds the exact Git
// revision, original TypeScript source and output artifact independently.
import {createHash} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {cpSync,existsSync,mkdirSync,mkdtempSync,readFileSync,realpathSync,rmSync,writeFileSync} from 'node:fs';
import {dirname,join,resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {tmpdir} from 'node:os';
const here=dirname(fileURLToPath(import.meta.url));
const root=realpathSync(join(here,'../..'));
const source=join(root,'sdk/typescript/src');
const output=resolve(process.argv[2]??'');
const bin=process.argv[3]??'';
if(!process.argv[2]||!bin||output===root||output.startsWith(root+'/')||existsSync(output))
  throw Error('new diagnostic output outside the checkout and explicit esbuild executable required');
const git=(...args)=>execFileSync('git',['-C',root,...args],{encoding:'utf8'}).trim();
const sourceSha=git('rev-parse','HEAD');
const originalBlob=git('rev-parse','HEAD:sdk/typescript/src/native_rtp_e2ee.ts');
git('diff','--quiet','HEAD','--','sdk/typescript/src');
if(git('ls-files','--others','--','sdk/typescript/src'))throw Error('untracked SDK source');
for(const relative of git('ls-files','--','sdk/typescript/src').split('\n')){
  const file=join(root,relative);
  if(realpathSync(file)!==file||git('hash-object','--no-filters',file)!==git('rev-parse','HEAD:'+relative))throw Error('SDK source differs from exact Git HEAD');
}
const sha=value=>createHash('sha256').update(value).digest('hex');
const temporary=mkdtempSync(join(tmpdir(),'ucr-field-sdk-'));
try{
  const overlay=join(temporary,'sdk');
  cpSync(source,overlay,{recursive:true});
  const native=join(overlay,'native_rtp_e2ee.ts');
  rmSync(native);
  execFileSync(process.execPath,[join(here,'instrument_native_frame.mjs'),join(source,'native_rtp_e2ee.ts'),native,originalBlob],{stdio:'inherit'});
  const nativeManifest=JSON.parse(readFileSync(native+'.manifest.json','utf8'));
  mkdirSync(output);
  const target=join(output,'reference_browser_media_installer.js');
  const esbuildVersion=execFileSync(bin,['--version'],{encoding:'utf8'}).trim();
  if(esbuildVersion!=='0.25.5')throw Error('require repository-pinned esbuild 0.25.5');
  execFileSync(bin,['sdk/reference_browser_media_installer.ts','--bundle','--format=esm','--platform=browser','--target=es2022','--outfile='+target],{stdio:'inherit',cwd:temporary});
  if(!readFileSync(target).includes(Buffer.from('nativeFrameEnqueued')))throw Error('native diagnostics missing from generated SDK');
  const bundleSha256=sha(readFileSync(target));
  writeFileSync(join(output,'manifest.json'),JSON.stringify({...nativeManifest,sourceSha,originalBlob,bundleSha256,esbuildVersion},null,2)+'\n',{flag:'wx'});
  git('diff','--quiet','HEAD','--','sdk/typescript/src');
  console.log('Diagnostic SDK: '+sourceSha.slice(0,12)+' '+bundleSha256+' (esbuild '+esbuildVersion+')');
}finally{rmSync(temporary,{recursive:true,force:true});}
