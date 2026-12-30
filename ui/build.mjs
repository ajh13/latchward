import { compile } from 'svelte/compiler'
import { build } from 'esbuild'
import { readFile, mkdir, writeFile } from 'node:fs/promises'
const { js, css, warnings } = compile(await readFile('Review.svelte','utf8'), {
  filename:'Review.svelte', css:'external', dev:false
})
if(warnings.length) throw Error(warnings.map(x=>x.message).join('\n'))
await mkdir('dist',{recursive:true})
await writeFile('dist/review.css',css.code)
await build({
  entryPoints:['main.ts'], bundle:true, outfile:'dist/review.js', minify:true,
  plugins:[{name:'svelte',setup(b){
    b.onResolve({filter:/Review\.svelte$/},()=>({path:'Review',namespace:'compiled'}))
    b.onLoad({filter:/.*/,namespace:'compiled'},()=>({contents:js.code,resolveDir:process.cwd()}))
  }}]
})
