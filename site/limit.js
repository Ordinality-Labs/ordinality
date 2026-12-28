const canvas = document.getElementById('limit');
let ctx = canvas.getContext('2d');
let time = 0;
const cursor = { x: 0, y: 0, strength: 0 };
const target = { ...cursor };
let seed=2351;
function rand() {
  seed=(seed*16807)%2147483647;
  return seed/2147483647;
}
function glow(x,y,w,h,color) {
  ctx.save();
  ctx.translate(x,y);
  ctx.scale(w,h);
  const g=ctx.createRadialGradient(0,0,0,0,0,1);
  g.addColorStop(0,color);
  g.addColorStop(1,'transparent');
  ctx.fillStyle=g;
  ctx.fillRect(-1,-1,2,2);
  ctx.restore();
}
function stroke(points,color,width) {
  ctx.beginPath();
  for(const [x,y] of points) ctx.lineTo(x,y);
  ctx.strokeStyle=color;
  ctx.lineWidth=width;
  ctx.stroke();
}
const horizon=1924;
const level=391;
// The projected distance to the limit shrinks geometrically with position.
// The two edges of each page follow different phases of the same wave.
function point(t,edge) {
  const d=Math.exp(-.034*t);
  const x=horizon-1990*d;
  const wave = Math.sin(9 * d + time * 1.25);
  const center = level + d * (330 + 236 * Math.cos(8.6 * d + 1.6) + 39 * wave);
  const angle = 7 * d - 1.7 + .23 * Math.sin(6 * d + time);
  const pull = cursor.strength * Math.exp(-(((cursor.x - x) / 340) ** 2));
  const width=175*d;
  const height=216*d;
  return [x+width*edge*Math.sin(angle),center+height*edge*Math.cos(angle) + d * pull * (cursor.y - center) * .23];
}

function drawBackground() {
  ctx.globalCompositeOperation='lighter';
  glow(horizon,level,620,335,'#753d142f');
  for(let i=0;i<3000;i++) {
    ctx.fillStyle=`rgba(249,219,163,${rand()**3*.54})`;
    ctx.fillRect(rand()*2600,rand()**.57*930,2,2);
  }
  for(let k=0;k<135;k++) {
    const side=rand()*2-1, gap=(rand()-.5)*110;
    const line=[];
    for(let x=0;x<=2600;x+=8) {
      const d=(x-horizon)/horizon;
      const y=level+d*(gap-410+420*Math.sin(7*d+side*.9))+side*d*370;
      line.push([x,y]);
    }
    stroke(line,`rgba(248,176,85,${rand()*.32})`,rand()*1.4+.4);
  }
  for(let j=0;j<140;j++) {
    const side=rand()>.5?1:-1;
    const shift=(rand()-.5)*360;
    const line=[];
    for(let i=-8;i<165;i+=.38) {
      const d=Math.exp(-.034*i);
      const [x,y]=point(i,side);
      line.push([x+shift*d*.54,y+d*(shift-84)]);
    }
    stroke(line,`rgba(250,177,70,${rand()*.34})`,rand()**2*1.2+.3);
  }
  for(let i=0;i<12000;i++) {
    const t=rand()*90-6;
    const [x,y]=point(t,rand()*2-1);
    const s=rand()**4*2+.6;
    ctx.fillStyle=`rgba(218,155,67,${rand()*.6})`;
    ctx.fillRect(x,y+(rand()-.58)*Math.exp(-.034*t)*840,s,s);
  }
  glow(horizon,level,590,65,'#fb8b2e85');
  glow(horizon,level,670,3,'#ffe2a1');
  glow(horizon,level,155,155,'#e58b41b3');
  glow(horizon,level,54,40,'#ffcc80');
  glow(horizon,level,18,370,'#ffbf601c');
  glow(753,550,300,235,'#95410755');
}

function drawPages(offset) {
  ctx.globalCompositeOperation='source-over';
  ctx.clearRect(0, 0, canvas.width, canvas.height);
  for(let i=175+offset;i>=-6;i--) {
    const d=Math.exp(-.034*i);
    const [x,y]=point(i,-1), [u,v]=point(i,1);
    const drop=205*d;
    const face=[[x,y-drop/2],[u,v-drop/2],[u,v+drop/2],[x,y+drop/2],[x,y-drop/2]];
    const glass=ctx.createLinearGradient(x,y-drop/2,u,v+drop/2);
    glass.addColorStop(0,'#ffda8899');
    glass.addColorStop(.05,'#be86433d');
    glass.addColorStop(.38,'#1e1d25b0');
    glass.addColorStop(.85,'#080e1daa');
    glass.addColorStop(1,'#d5994555');
    stroke(face,'#cc903570',1.3);
    ctx.fillStyle=glass;
    ctx.fill();
    stroke(face.slice(0,2),'#ffde99',1.5);
    stroke([face[0],face[3]],'#ffb9498c',2);
    if(Math.round(i-offset)%5===0) glow(x,y-drop/2,9,9,'#ffcb6b');
  }
  glow(horizon,level,110,24,'#ffd183');
}

function animatePages(flow) {
  let visible = false;
  let frame, last;

  function tick(now) {
    const elapsed = Math.min(.06, (now - last) / 1000);
    if (elapsed >= .03) {
      last = now;
      time += elapsed;
      for (const key of Object.keys(cursor)) cursor[key] += (target[key] - cursor[key]) * .14;
      drawPages((time * 2.5) % 5);
    }
    frame = requestAnimationFrame(tick);
  }

  function sync() {
    cancelAnimationFrame(frame);
    if (!document.body.classList.contains('moving') || !visible || document.hidden) return;
    last = performance.now();
    frame = requestAnimationFrame(tick);
  }

  flow.addEventListener('pointermove', event => {
    if (event.pointerType === 'touch') return;
    const rect = flow.getBoundingClientRect();
    target.x = (event.clientX - rect.left) * flow.width / rect.width;
    target.y = (event.clientY - rect.top) * flow.height / rect.height;
    target.strength = 1;
  });
  flow.addEventListener('pointerleave', () => { target.strength = 0; });
  document.addEventListener('visibilitychange', sync);
  document.addEventListener('motionchange', sync);
  new IntersectionObserver(([entry]) => {
    visible = entry.isIntersecting;
    sync();
  }).observe(flow);
}

if (ctx) {
  drawBackground();
  const flow = document.getElementById('flow');
  ctx = flow.getContext('2d');
  if (ctx) {
    drawPages(0);
    animatePages(flow);
  }
}
