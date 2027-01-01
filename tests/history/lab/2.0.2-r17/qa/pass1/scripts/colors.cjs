if (typeof process === 'undefined' || process.env.PG_HISTORY !== 'disconnected') throw new Error('Isolated historical fixture required');
// Read unmodified RGB Chromium screenshots and count pixels of known theme colors.
const fs=require('node:fs'),zlib=require('node:zlib')
function channels(p){
 const png=fs.readFileSync(p),w=png.readUInt32BE(16),h=png.readUInt32BE(20)
 if(png[25]!==2||png[24]!==8||png[28]!==0)throw Error('Expected 8-bit RGB non-interlaced PNG')
 let blocks=[]
 for(let i=8;i<png.length;){const size=png.readUInt32BE(i);if(png.toString('ascii',i+4,i+8)==='IDAT')blocks.push(png.subarray(i+8,i+8+size));i+=12+size}
 const data=zlib.inflateSync(Buffer.concat(blocks)),stride=w*3+1
 if(data.length!==h*stride)throw Error('Bad image dimensions')
 for(let y=0;y<h;y++){
  const off=y*stride, f=data[off]
  for(let i=off+1;i<off+stride;i++){
   const a=i>off+3?data[i-3]:0,b=y?data[i-stride]:0,c=(i>off+3&&y)?data[i-stride-3]:0
   if(f===1)data[i]+=a
   if(f===2)data[i]+=b
   if(f===3)data[i]+=(a+b)>>1
   if(f===4){const x=Math.abs(b-c),z=Math.abs(a-c),t=Math.abs(a+b-c-c);data[i]+=x<=z&&x<=t?a:z<=t?b:c}
  }
 }
 const bins=new Map()
 for(let y=0;y<h;y++)for(let k=1;k<stride;k+=3){const n=y*stride+k,value=data[n]*65536+data[n+1]*256+data[n+2];bins.set(value,1+(bins.get(value)||0))}
 return bins
}
function inspect(p,color,amount){
 let bins=channels(p), count=bins.get(parseInt(color,16))||0
 const top=[...bins].sort((a,b)=>b[1]-a[1]).slice(0,4).map(([value,n])=>value.toString(16).padStart(6,'0')+'('+n+')')
 console.log(p,'#'+color,count,top.join(' '))
 if(count<amount)throw Error(p+' color was not found in the expected region size')
}
for(const w of [1440,390]){
 inspect('checks/ref/is24/zh-'+w+'-general-top.png','11cdef',20000)
 if(process.argv.includes('--original'))continue
 inspect('output/playwright/pilot/is24/zh-'+w+'-status.png','11cdef',20000)
 inspect('output/playwright/pilot/is24/zh-'+w+'-status.png','32325d',100)
 inspect('output/playwright/pilot/ow24/zh-'+w+'-status.png','f5f5f5',20000)
 for(const [state,is24,ow24] of [['blocked','f0e68c','f2d24f'],['fault','ff7d60','d00000'],['normal','11cdef','f5f5f5']]){
   for(const fw of ['is24','ow24']) inspect('output/playwright/timing/'+fw+'/sample-'+state+'-'+w+'-status.png',fw==='is24'?is24:ow24,20000)
 }
 inspect('output/playwright/timing/is24/sample-error-'+w+'.png','ff7d60',3000)
 inspect('output/playwright/timing/ow24/sample-error-'+w+'.png','d00000',3000)
}

