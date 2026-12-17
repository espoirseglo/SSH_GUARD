// Graphique sans CDN : tracé canvas minimal, adapté à un environnement hors ligne.
(() => {
  const canvas = document.getElementById('hourChart');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const labels = chartLabels, series = [failData, successData];
  const colors = ['#d04b4b', '#27836f'];
  function draw() {
    const ratio = window.devicePixelRatio || 1;
    const width = canvas.clientWidth, height = 260;
    canvas.width = width * ratio; canvas.height = height * ratio;
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0); ctx.clearRect(0, 0, width, height);
    const pad = {l: 42, r: 14, t: 20, b: 38}, plotW = width-pad.l-pad.r, plotH = height-pad.t-pad.b;
    const max = Math.max(1, ...series.flat());
    ctx.font = '11px system-ui'; ctx.strokeStyle = '#e7eaf0'; ctx.fillStyle = '#657084'; ctx.lineWidth = 1;
    for (let i=0;i<=4;i++) { const y=pad.t+plotH*i/4; ctx.beginPath();ctx.moveTo(pad.l,y);ctx.lineTo(width-pad.r,y);ctx.stroke();ctx.fillText(String(Math.round(max*(4-i)/4)),5,y+4); }
    const groupW=plotW/labels.length, barW=Math.max(2,groupW*.32);
    series.forEach((data,s)=> { ctx.fillStyle=colors[s]; data.forEach((v,i)=> { const h=(v/max)*plotH, x=pad.l+i*groupW+groupW*.16+s*barW; ctx.fillRect(x,pad.t+plotH-h,barW-1,h); }); });
    labels.forEach((label,i)=> { if(i%3===0 || i===labels.length-1) {const x=pad.l+i*groupW+groupW/2;ctx.fillStyle='#657084';ctx.textAlign='center';ctx.fillText(label,x,height-12);} });
    const dot = (x, color) => { ctx.beginPath(); ctx.arc(x+5, 9, 5, 0, Math.PI*2); ctx.fillStyle=color; ctx.fill(); };
    ctx.textAlign='left';dot(pad.l,colors[0]);ctx.fillStyle='#394256';ctx.fillText('Échecs',pad.l+15,13);dot(pad.l+80,colors[1]);ctx.fillStyle='#394256';ctx.fillText('Acceptées',pad.l+95,13);
  }
  draw(); window.addEventListener('resize', draw);
})();
