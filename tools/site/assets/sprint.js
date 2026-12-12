(() => {
'use strict';
// Preserve links to the former documentation overview at the site root.
function forwardBookmark() {
 if (!['#architecture-layers','#quickstart','#guides','#milestones'].includes(location.hash)) return false;
 location.replace('docs.html'+location.search+location.hash);
 return true;
}
if (forwardBookmark()) return;
addEventListener('hashchange',forwardBookmark);

const $ = s => document.querySelector(s);
const plate = $('.poster'), opening = $('.prelude'), print = $('.print img');
const field = document.createElement('canvas');
const ctx = field.getContext('2d', {alpha:true});
const motion = matchMedia('screen and (prefers-reduced-motion:no-preference) and (min-height:540px) and (max-aspect-ratio:23/10)');
if (!ctx || !CSS.supports('animation-timeline:view()') ||
    !CSS.supports('animation-range:contain 0px contain 10svh') || !CSS.supports('overflow:clip')) return;
field.className='sprintFilm';
field.setAttribute('aria-hidden','true');
plate.append(field);
const {sin,cos,PI,min,max,hypot,abs} = Math, tau = 2*PI;
const lerp = (a,b,t) => a + (b-a)*t;
const clamp = n => min(1,max(0,n));
const smooth = (a,b,u) => {const v = clamp((u-a)/(b-a)); return v*v*(3-2*v)};
const mix = (a,b,t) => a.map((x,i)=>lerp(x,b[i],t));
let seed = 123456;
const rand = () => ((seed=Math.imul(seed,1664525)+1013904223>>>0)/4294967296);

// Side elevation in the engraving's 900 × 600 coordinate system.
// Joints are offsets from the shoulder or hip. Two suspensions per stride.
// The toe follows the travelling ground exactly throughout each stance.
const front = [
 [0, 24,59, 144,51, 277,99, 326,124],
 [.10, 6,54, 112,132, 210,222, 247,251],
 [.18, -8,58, 72,160, 138,273, 160,310],
 [.27, -32,58, -15,173, -17,269, 10,308],
 [.36, -57,54, -100,164, -159,278, -139,314],
 [.413,-56,58, -97,169, -211,224, -232,262],
 [.49,-32,58, -32,167, -159,157, -184,192],
 [.58,0,66, 44,148, -80,156, -59,202],
 [.69,3,76, 102,151, -1,219, -23,255],
 [.8,21,72, 133,111, 81,227, 47,261],
 [.89,35,64, 152,56, 143,185, 117,220],
 [.947,30,60, 152,51, 234,151, 261,185]
];
const rear = [
 [0, -16,59,-135,102,-237,197,-279,228],
 [.09, 18,68,-86,147,-211,199,-249,233],
 [.18,42,57, -28,174, -151,170, -194,195],
 [.29,70,46, 35,169, -95,153, -126,192],
 [.38,84,34, 103,153, 2,240, 2,280],
 [.47,85,26, 149,139, 137,272, 169,306],
 [.517,80,38, 143,147, 185,264, 216,293],
 [.56,74,46, 112,155, 137,277, 165,314],
 [.65,52,55, -18,157, -14,267, 16,308],
 [.74,8,72, -88,154, -154,273, -134,312],
 [.815,-25,65, -144,127, -254,204, -270,245],
 [.92,-41,58, -169,72, -292,126, -337,155]
];
// Unevenly spaced poses need time-weighted tangents, especially across
// toe-off and over the wrap from the last flight pose to the first.
function cycle(keys,t) {
 const n=keys.length;
 let i=n-1;
 while(keys[i][0]>t)i--;
 const a=keys[(i+n-1)%n],b=keys[i],c=keys[(i+1)%n],d=keys[(i+2)%n];
 const interval=(x,y)=>y[0]-x[0]+Number(y[0]<x[0]);
 const h=interval(b,c),u=(t-b[0])/h;
 const m0=h/(interval(a,b)+h),m1=h/(interval(c,d)+h);
 return b.map((v,k)=>lerp(v,c[k],u*u*(3-2*u))+
   u*(1-u)*((1-u)*m0*(c[k]-a[k])-u*m1*(d[k]-v)));
}
const strideLength=1660;
function footfall(i) {
 const fore=i%2;
 const delay=i<2?(fore ? .102 : .089):0;
 const strike=fore ? .18 : .56;
 const phase=strike+delay;
 const rootX=(fore?560:264)+(fore?-15:18)*cos(tau*phase-PI*.91);
 return {delay,strike,contact:rootX+(fore?160:165)};
}
const feet=[0,1,2,3].map(footfall);
const startLegs=[
 [0,-9,51,-120,80,-209,177,-257,213], [0,46,47,166,16,132,97,83,138],
 [0,15,53,-114,111,-210,220,-255,259], [0,19,64,148,59,277,112,333,134]
];
function limb(index,phase,root,amount) {
 const fore=index%2;
 const {delay,strike,contact}=feet[index];
 const t=(phase+1-delay)%1;
 const f=t-strike,stance=smooth(-.085,0,f)*(1-smooth(.18,.25,f));
 const v=cycle(fore?front:rear,t);
 // Lock the planted toe in ground coordinates, independent of body pitch.
 // Drop the fetlock under load and unroll it before the foot lifts.
 const toe=644-root[1], x=contact-strideLength*f-root[0];
 const dx=(x-v[7])*stance, dy=min(toe-v[8],(toe-v[8])*stance);
 const load=sin(PI*clamp(f/.18))**2;
 v[7]+=dx; v[8]+=dy;
 v[5]+=dx; v[6]+=dy+8*load;
 v[3]+=dx*.45+(fore?8:-11)*load; v[4]+=dy*.5+5*load;
 // Keep a firm hoof length as the pastern folds during recovery.
 const fx=v[5]-v[7],fy=v[6]-v[8],len=hypot(fx,fy);
 const k=lerp(1,43/max(1,len),.78);
 v[5]=v[7]+fx*k; v[6]=v[8]+fy*k;
 const p=mix(startLegs[index],v,amount);
 const joint=(k,r)=>[root[0]+p[k],root[1]+p[k+1],r];
 const top=[...root,fore?37:62], bend=joint(1,fore?21:34), knee=joint(3,fore?13:15);
 const ankle=joint(5,10), end=joint(7,.5);
 const blend=(a,b,t,r)=>[lerp(a[0],b[0],t),lerp(a[1],b[1],t),r];
 return [top,blend(top,bend,.43,fore?35:51),bend,blend(bend,knee,.56,fore?15:21),knee,
         blend(knee,ankle,.67,8.45),ankle,blend(ankle,end,.29,9),blend(ankle,end,.55,13),blend(ankle,end,.85,7),end];
}

// Store the occupied surface as particles in local coordinates. Each joint
// carries a cross-section; adjacent sections share a tangent at the seam.
const parts=[];
const ink=0, umber=1, linen=2, peach=3, white=4;
const colors=['#1d1915','#642714','#ffedc8','#ffab70','#fff9eb'];
const torso=[[195,343,373],[203,313,387],[226,297,403],[247,287,405],[288,276,399],
 [330,279,396],[389,282,412],[432,277,416],[484,259,405],[535,236,384],
 [571,237,370],[601,256,350],[616,295,324]];
const skull=[[640,149,178],[661,128,199],[680,126,210],[700,133,211],
 [718,146,212],[749,174,216],[770,191,220],[777,201,211]];
const horn=[[679,134,15],[663,107,12],[642,88,11],[617,80,10],[587,78,9],[551,81,8],[526,76,7],[509,66,6],[498,49,4],[494,28,3],[497,7,.45]];
const second=[[696,139,11],[680,104,11],[660,78,10],[640,63,9],[618,57,8],[591,59,8],[564,57,7],[542,48,6],[530,36,4],[523,21,3],[524,4,.45]];
function sprinkle(name,rows,density,paint,profile=false){
 const dots=[];
 for(let i=0;i<rows.length-1;i++){
   const [x0,y0,r0]=rows[i],[x1,y1,r1]=rows[i+1];
   const area=profile?(x1-x0)*(r1+r0-y1-y0)*.5:hypot(x1-x0,y1-y0)*(r0+r1);
   const count=Math.ceil(area*density);
   for(let j=0;j<count;j++){
     const u=rand(), a=(rand()-.5)*PI, v=sin(a), z=cos(a), light=rand();
     const x=lerp(x0,x1,u), y=lerp(y0,y1,u), r=lerp(r0,r1,u);
     const slot=paint(x,profile?lerp(y,r,(v+1)*.5):y,v,z,light,i+u);
     const size=(1.25+rand()*1.45+(rand()>.975?2.2:0))*(slot===ink?1.08:1);
     dots.push({i,u,v,z,slot,size,s:rand(),a:rand()*2-1,delay:rand(),shade:rand()});
   }
 }
 parts.push({name,dots,profile});
}
function addLeg(i){
 const leg=limb(i,0,i%2?[560,300]:[265,330],0);
 sprinkle(i,leg,i<2 ? .152 : .173,(x,y,v,z,l,k)=>{
   if(z<.47 || k>7.22)return ink;
   if(i<2)return l<.64?ink:umber;
   if(k<2.65) return l < (v<-.1?.41:.75)?ink:umber;
   return v<-.28?ink:(l<.68?linen:ink);
 });
}
function build(){
 addLeg(0);addLeg(1);
 sprinkle('tail',[[223,303,6],[205,292,14],[191,277,14],[173,247,.6]],.21,()=>ink);
 sprinkle('body',torso,.151,(x,y,v,z,l)=>{
   if(z<.28)return ink;
   if(x<268-(y-285)*.60)return linen;
   const stripe=334+9*sin((x-395)/45);
   if(x>380-(y-270)*.84 && x<558 && abs(y-stripe)<15)return ink;
   if(y>stripe+15 && x>323 && x<549) return l<.92?linen:peach;
   if(l<.21+.44*(v+.8))return ink;
   return l<.76?umber:peach;
 },true);
 sprinkle('neck',[[567,292,55],[613,265,42],[637,217,33],[659,166,26]],.16,
   (x,y,v,z,l)=>z<.39?ink:v>.45?linen:l<.55?ink:l<.8?umber:peach);
 addLeg(2);addLeg(3);
 sprinkle('face',skull,.26,(x,y,v,z,l)=>{
   if(z<.36 || x>767 && y<211)return ink;
   if(abs(y-(160+(x-696)*.77))<5 && x<756 || y<135)return ink;
   return l<.87?white:peach;
 },true);
 sprinkle('ear',[[661,157,8],[635,134,18],[607,117,12],[589,95,.7]],.27,
  (x,y,v,z,l)=>z<.45 || v<.4 && v>-.3?ink:linen);
 for(const [key,line] of [['farHorn',second],['horn',horn]]){
   sprinkle(key,line,.47,(x,y,v,z,l,k)=>v<-.37&&k*4%1<.22&&l<.7?linen:ink);
 }
 sprinkle('eye',[[683,158,.5],[694,160,9],[701,161,8],[707,162,.5]],.73,()=>ink);
}
function skeleton(phase,s) {
 const a=phase*tau, coil=cos(a-PI*.91);
 const H=mix([265,330],[264+18*coil,294-42*cos(a-.94)],s);
 const C=mix([560,300],[560-15*coil,292+42*cos(a-1.63)],s);
 const E=mix([696,160],[C[0]+162-12*coil,157+27*cos(a-2.17)],s);
 const tilt=s*(-.12+.13*sin(a-1.2)), ct=cos(tilt),st=sin(tilt);
 const head=([x,y,r])=>[E[0]+(x-696)*ct-(y-160)*st,E[1]+(y-160)*ct+(x-696)*st,r];
 const body=torso.map(([x,t,b])=>{
   const u=clamp((x-265)/295), arch=sin(u*PI);
   const dy=lerp(H[1]-330,C[1]-300,u)-arch*s*(9+23*coil);
   return [x+lerp(H[0]-265,C[0]-560,u),t+dy,b+dy+arch*coil*s*9];
 });
 const neck=[ [C[0]+7,C[1]-8,55],
    [lerp(C[0],E[0],.39),C[1]-35,42],
    [lerp(C[0],E[0],.57),lerp(C[1],E[1],.59),34],head([659,166,26]) ];
 const tail=[[H[0]-42,H[1]-27,6],[H[0]-60,H[1]-38,14],
    [H[0]-74-11*s,H[1]-53+s*(11+10*sin(a)),14],[H[0]-92-34*s,H[1]-83+s*(28+16*sin(a-.75)),.6]];
 const bones={body,neck,tail,horn:horn.map(head),farHorn:second.map(head),eye:[[683,158,.5],[694,160,9],[701,161,8],[707,162,.5]].map(head),
    ear:[[661,157,8],[635,134,18],[607,117,12],[589,95,.7]].map(head),
    face:skull.map(([x,t,b])=>[head([x,(t+b)/2])[0],head([x,t])[1],head([x,b])[1]])};
 for(let i=0;i<4;i++)bones[i]=limb(i,phase,i%2?C:H,s);
 return bones;
}

// A fixed seed keeps each speck attached to its own part when reversing.
const air=Array.from({length:134},()=>[rand(),rand(),rand(),rand()]);
const dust=Array.from({length:48},()=>[rand(),rand(),rand()]);
function framePoints(bones, dissolve, release, turns, scale, speed,target) {
 const outward=release>0;
 const edge=dissolve*1.28-.14;
 const unit=1/scale;
 const narrow=scale<.47;
 const {cx,cy,radius}=target;
 const stride=turns*tau;
 for(const {name,dots,profile} of parts){
   const nodes=bones[name];
   const slices=nodes.map(([x,y,r],i)=>{
     if(profile)return [x,(r+y)*.5,0,(r-y)*.5];
     const a=nodes[max(0,i-1)],b=nodes[min(i+1,nodes.length-1)];
     const dx=b[0]-a[0],dy=b[1]-a[1],k=r/(hypot(dx,dy)||1);
     return [x,y,-dy*k,dx*k];
   });
   for(let k=0;k<dots.length;k++){
     const {i,u,v,z,slot,size,s,a,delay,shade}=dots[k];
     const l=slices[i],r=slices[i+1];
     let x=lerp(l[0],r[0],u)+lerp(l[2],r[2],u)*v;
     let y=lerp(l[1],r[1],u)+lerp(l[3],r[3],u)*v;
     let w=1, trail=0;
     if(dissolve<1){
       const d=edge-x/900;
       if(d<-.14*delay)continue;
       const burst=clamp(1-(d+.14*delay)*4);
       x-=burst*burst*155*s; y+=burst*burst*83*a;
       w=.5+.5*(1-burst);
     }
     if(s<.064 && !(typeof name==="number" && i>=4 && s>.019)) {
       const t=(1-s/.064);
       const wave=t*t*speed;
       x-=wave*(25+310*delay); y+=wave*58*a+wave*15*sin(3*stride+12*shade);
       if(shade>.93 && x<610)trail=wave*56;
     }
     if(outward){
        // Compress into the expanding ring of the block clock. The same
        // particles fan back into their anatomical positions on scroll-up.
        const t=smooth(0,.56,release-.30*(1-x/900)-.14*delay);
        const angle=a*PI+.55*t;
        const r=radius*(1+.22*(shade-.5));
        const arc=4*t*(1-t);
        x=lerp(x,cx+r*cos(angle),t)+arc*s*123;
        y=lerp(y,cy+r*sin(angle),t)+arc*a*137;
        trail+=arc*arc*23*s;
        w*=1-smooth(.63+.25*delay,1,release);
        if(w<.16 || t>.71 && s<.8*(t-.71)/.29)continue;
     }
     const d=max(narrow?unit:unit*.82,size)*w;
     ctx.fillStyle=colors[slot];
     ctx.fillRect(x-d*.5-trail,y-d*.5,d+trail,d);
   }
 }
}
function tracks(turns, strength, width, x0, scale){
 const left=-x0/scale, right=left+width/scale, span=right-left;
 const offset=turns*strideLength;
 const px=1/scale;
 ctx.globalAlpha=strength;
 ctx.fillStyle=colors[ink];
 // Spacing is tied to the stride, including the planted hoof.
 for(let i=0;i<air.length;i++){
   const [u,v,w,b]=air[i],z=(u+100-offset*(.25+.75*b)/span)%1;
   const x=left+z*span, y=104+v*479;
   if(x>180&&x<755&&y>112&&y<566)continue;
   ctx.fillStyle=i%4===0?colors[white]:colors[ink];
   ctx.globalAlpha=strength*(.14+b*.6);
   ctx.fillRect(x,y,w>.82?(1-w)*330:3+w*4,w>.82?px:(3+w*4));
 }
 ctx.fillStyle=colors[ink];
 ctx.globalAlpha=strength*.55;
 ctx.fillRect(left,646,span,px);
 for(let i=Math.ceil((left+offset)/41.5);i*41.5-offset<right;i++){
   const x=i*41.5-offset;
   ctx.fillRect(x,646,px,i%10===0?16:i%5===0?10:4);
 }
 for(let i=0;i<4;i++){
   const {delay,strike,contact}=feet[i];
   const t=(turns+2-delay-strike)%1;
   if(t>.46)continue;
   const anchor=contact-strideLength*t;
   for(const [a,b,c] of dust){
     const age=clamp((t-c*.14)/.32);
     if(!age||age===1)continue;
     ctx.fillStyle=c>.66?colors[white]:colors[ink];
     ctx.globalAlpha=strength*(1-age);
     const d=(1+5*c)*max(1,px*.65);
     ctx.fillRect(anchor-(55+215*a)*age,641-(10+62*b)*4*age*(1-age),d,d);
   }
 }
 ctx.globalAlpha=1;
}
// Registration marks and a short contact sheet on portrait displays.
let studies;
function caption(W,H,dpr,opacity,turns) {
 ctx.save();
 ctx.setTransform(dpr,0,0,dpr,0,0);
 ctx.globalAlpha=opacity;
 ctx.fillStyle=colors[ink];
 const tall=H>W*1.16;
 const gap=max(16,W*.05),y=tall?H*.176:max(24,H*.069);
 const face=layout.mono;
 ctx.font='500 '+(W>840?12:10)+'px '+face;
 ctx.textBaseline='middle';
 const frame=Math.floor(min(95,turns*32))+1;
 ctx.fillText('FIG. 01',gap+21,y);
 ctx.textAlign='right';
 ctx.fillText('FRAME   '+String(frame).padStart(2,'0')+' / 96',W-gap-22,y);
 ctx.textAlign='left';
 ctx.font='italic '+(W>840?19:16)+'px Georgia,serif';
 if(W>600)ctx.fillText('Antidorcas marsupialis',gap+103,y);
 else ctx.fillText('Antidorcas marsupialis',gap+21,y+24);
 for(const x of [gap,W-gap]){
   ctx.fillRect(x-.5,y-5,1,11);ctx.fillRect(x-5,y-.5,11,1);
 }
 if(tall){
   if(!studies)studies=Array.from({length:6},(_,i)=>skeleton(i/6,1));
   const strip=W*.86,unit=strip/6,top=(H+W*.62)*.5+max(24,(H-W*.62)*.136);
   const current=Math.floor((turns*6+.5)%6);
   studies.forEach((pose,n)=>{
     const off=(W-strip)*.5+unit*n;
     ctx.save();
     ctx.translate(off,top);
     ctx.globalAlpha=opacity*(current===n?1:.49);
     ctx.fillRect(2,unit*.76,unit-4,current===n?3:1);
     const k=unit/1060;
     ctx.scale(k,k);ctx.translate(85,10);
     for(const {name,profile} of parts){
       const nodes=pose[name];ctx.beginPath();
       if(profile){
         for(const [x,y] of nodes)ctx.lineTo(x,y);
         for(let i=nodes.length-1;i>=0;i--)ctx.lineTo(nodes[i][0],nodes[i][2]);
         ctx.fill();
       }else{
         ctx.lineCap='round';
         for(let i=1;i<nodes.length;i++){
           const [x,y,r]=nodes[i-1],[x2,y2,r2]=nodes[i];
           ctx.beginPath();ctx.lineWidth=max(19,r+r2);
           ctx.moveTo(x,y);ctx.lineTo(x2,y2);ctx.stroke();
         }
       }
     }
     ctx.restore();
   });
 }
 ctx.restore();
}

const root=document.documentElement;
const dial=$('.dial');
let active=false, pending=false, layout, previous=-1, prepared=false;
function measure(){
 if(!active)return;
 const svh=parseFloat(getComputedStyle(opening,'::after').height)/2.42;
 const top=opening.getBoundingClientRect().top+scrollY;
 // Measure the resting pose, independent of the engraving's entrance transform.
 const area=plate.getBoundingClientRect(),figure=print.parentElement.getBoundingClientRect();
 const W=area.width,H=area.height, ratio=min(2,devicePixelRatio||1,2600/W);
 const height=1.02*svh+68, extra=1.34*svh;
 layout={W,H,mono:getComputedStyle(root).getPropertyValue('--mono'),stageHeight:min(H,svh),ratio,top:top-68,height,extra,
    ox:figure.left-area.left+print.offsetLeft,oy:figure.top-area.top+print.offsetTop,os:print.offsetWidth/900};
 const dialBox=dial.getBoundingClientRect();
 layout.dialX=dialBox.x-area.x+dialBox.width*.5;
 layout.dialY=dialBox.y-area.y+dialBox.height*.5;
 layout.dialR=min(dial.clientWidth/580,dial.clientHeight/540)*196;
 const w=Math.ceil(W*ratio),h=Math.ceil(H*ratio);
 if(field.width!==w || field.height!==h){field.width=w;field.height=h;}
 previous=-1;draw();
}
function draw(){
 pending=false;
 if(!active || !layout)return;
 const {W,stageHeight:H,ratio,top,height,extra,ox,oy,os}=layout;
 const dist=scrollY-top, d=dist/height;
 const lap=(dist-.205*height)/extra;
 const value=clamp((dist-.018*height)/(extra+.328*height));
 const dissolve=smooth(.018,.213,d);
 if(previous===value)return;
 previous=value;
 const mask=128*dissolve-14;
 print.style.maskImage=dissolve===1?'linear-gradient(transparent,transparent)':dissolve===0?'':'linear-gradient(to right,transparent '+(mask-10)+'%,#000 '+(mask+10)+'%)';
 ctx.setTransform(1,0,0,1,0,0);
 ctx.clearRect(0,0,field.width,field.height);
 if(dissolve===0||value===1)return;
 if(!prepared){build();prepared=true;}
 const clockTime=(dist-extra)/height;
 const release=smooth(.042,.328,clockTime);
 const recenter=smooth(.171,.43,d);
 const run=smooth(-.01,.105,lap);
 const turns=max(0,lap)*3.45;
 const speed=run*(1-smooth(.01,.24,clockTime));
 const size=min(W*.000895,H*.00124);
 const scale=lerp(os,size,recenter);
 const sweep=(.5+min(.132,(W/size-1050)/2000)*(.15+clamp(lap)*1.78-1));
 const x0=lerp(ox,W*sweep-435*scale,recenter);
 const y0=lerp(oy,H*.5-330*scale,recenter);
 const bones=skeleton(turns%1,run);
 ctx.setTransform(ratio*scale,0,0,ratio*scale,ratio*x0,ratio*y0);
 if(speed>0)tracks(turns,speed,W,x0,scale);
 const target={
   cx:(layout.dialX-x0)/scale,cy:(layout.dialY-y0)/scale,
   radius:layout.dialR*lerp(.24,1,clamp((clockTime-.17)/.20))/scale
 };
 framePoints(bones,dissolve,release,turns,scale,speed,target);
 if(speed>0) caption(W,H,ratio,speed,turns);
}
function update(){
 if(!pending && active && motion.matches){pending=true;requestAnimationFrame(draw);}
}

function configure() {
 active=motion.matches;
 root.classList.toggle('sprint',active);
 print.style.maskImage='';
 if(active)measure();
 else field.width=field.height=0;
}
motion.addEventListener('change',configure);
addEventListener('scroll',update,{passive:true});
addEventListener('resize',measure);
configure();
new ResizeObserver(measure).observe(plate);
document.fonts.ready.then(measure);
})();
