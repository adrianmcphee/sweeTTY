function parseCast(text){
  var out=[],lines=text.split('\n'),last=0;
  for(var i=1;i<lines.length;i++){
    var ln=lines[i];if(!ln)continue;
    try{
      var a=JSON.parse(ln);
      if(!Array.isArray(a)||a.length!==3||!Number.isFinite(a[0])||typeof a[2]!=='string'||(a[1]!=='o'&&a[1]!=='i'))continue;
      last=Math.max(last,a[0]);
      out.push({t:last,d:a[2],inp:a[1]==='i'});
    }catch(e){/* Skip incomplete frames. */}
  }
  return out;
}

var castRequest=null,castTimer=0;
function stopPlayback(){
  if(castRequest){castRequest.abort();castRequest=null;}
  clearTimeout(castTimer);
  document.getElementById('replay_foot').replaceChildren();
}
function playCast(id,pick){
  openTheater(id,pick?'#'+pick.rank+' · '+pick.p.ip:'Session replay');
  var meta=document.getElementById('replay_meta');
  meta.textContent='Loading';
  var generation=replayGeneration;
  castRequest=new AbortController();
  fetch('/dashboard/cast/'+encodeURIComponent(id),{credentials:'same-origin',signal:castRequest.signal})
    .then(function(r){if(!r.ok)throw Error();return r.text();})
    .then(function(text){if(generation===replayGeneration)playFrames(parseCast(text),generation,pick);})
    .catch(function(){
      if(generation!==replayGeneration)return;
      termEl.textContent='(recording unavailable)';meta.textContent='Unavailable';
      nextPick(pick);
    });
}
function nextPick(pick){
  if(!pick||!pick.next)return;
  var next=el('button','fbtn picknext','Next pick ›');
  next.onclick=pick.next;
  document.getElementById('replay_foot').appendChild(next);
}
function playFrames(frames,generation,pick){
  var foot=document.getElementById('replay_foot'),meta=document.getElementById('replay_meta');
  if(!frames.length){meta.textContent='No frames';nextPick(pick);return;}
  replayActive=true;
  var i=0,paused=false,end=frames[frames.length-1].t;
  var pause=el('button','fbtn','Pause'),again=el('button','fbtn','Restart'),rate=el('select','fsel');
  var position=el('span','stamp'),seek=el('input');
  rate.setAttribute('aria-label','Playback speed');
  [0.5,1,1.6,2,4,8].forEach(function(v){rate.appendChild(optEl(String(v),v+'×'));});
  rate.value='1.6';
  seek.type='range';seek.min='0';seek.max=String(Math.ceil(end*1000));seek.step='1';seek.disabled=!end;
  seek.setAttribute('aria-label','Seek recording');
  if(pick){
    var bar=el('div','cuebar');
    pick.p.cues.forEach(function(c){
      var b=el('button','fbtn',c.label+' · '+(c.at_ms/1000).toFixed(1)+'s');
      b.disabled=c.at_ms/1000>end+0.1;
      if(b.disabled)b.title='Beyond the retained recording';
      b.onclick=function(){highlight(c);};
      bar.appendChild(b);
    });
    foot.appendChild(bar);
  }
  foot.append(seek,pause,again,rate,position);
  nextPick(pick);

  function status(t){
    var done=i>=frames.length;
    pause.disabled=done;
    pause.textContent=paused&&!done?'Resume':'Pause';
    meta.textContent=done?'Finished':paused?'Paused':'Idle gaps shortened';
    position.textContent=t.toFixed(1)+'s / '+end.toFixed(1)+'s';
    seek.value=String(Math.round(t*1000));
    seek.setAttribute('aria-valuetext',position.textContent);
  }
  function schedule(t){
    clearTimeout(castTimer);
    status(t);
    if(paused||i===frames.length)return;
    var gap=Math.min(frames[i].t-t,1.2);
    castTimer=setTimeout(step,Math.max(gap*1000/Number(rate.value),8));
  }
  function step(){
    if(!replayActive||generation!==replayGeneration||paused)return;
    var f=frames[i++];
    appendTerm(f.d,f.inp);
    schedule(f.t);
  }
  function jump(t,run){
    clearTimeout(castTimer);
    clearMatch();termEl.textContent='';
    // Binary search by cast time. Repaint a bounded window even for a
    // many-megabyte recording, with a single scroll after the whole batch.
    var lo=0,hi=frames.length;
    while(lo<hi){
      var mid=(lo+hi)>>>1;
      if(frames[mid].t<=t)lo=mid+1;else hi=mid;
    }
    i=lo;
    var from=i,bytes=0;
    while(from>0&&i-from<256&&bytes<262144)bytes+=frames[--from].d.length;
    if(from)termEl.textContent='[earlier frames omitted after seek]\n';
    for(var j=from;j<i;j++)appendTerm(frames[j].d,frames[j].inp,true);
    termEl.scrollTop=termEl.scrollHeight;
    paused=!run;
    schedule(t);
  }
  function highlight(c){
    if(c.at_ms<500){restart();return;}
    jump(Math.min(end,c.at_ms/1000-0.5),true);
  }
  function restart(){
    clearTimeout(castTimer);clearMatch();i=0;paused=false;termEl.textContent='';step();
  }
  pause.onclick=function(){
    paused=!paused;
    if(paused)schedule(Number(seek.value)/1000);else step();
  };
  seek.oninput=function(){jump(Math.min(end,Number(seek.value)/1000),false);};
  seek.onkeydown=function(e){
    if(e.key!=='ArrowLeft'&&e.key!=='ArrowRight')return;
    e.preventDefault();
    jump(Math.min(end,Math.max(0,Number(seek.value)/1000+(e.key==='ArrowRight'?1:-1))),false);
  };
  again.onclick=restart;
  if(pick)highlight(pick.p.cues[pick.index]);else restart();
}
