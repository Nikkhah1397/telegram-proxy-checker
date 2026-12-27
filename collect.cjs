// Keep legacy entry point; use one canonical parser for both collection and publishing.
const {spawnSync}=require('node:child_process');
const result=spawnSync('python3',['publish.py','collect'],{stdio:'inherit'});
if(result.error){console.error('COLLECT_FAILED',result.error.code);process.exit(1);}
process.exit(result.status===null?1:result.status);
