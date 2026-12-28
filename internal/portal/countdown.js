// Hold the displayed order until refresh, including while stepping between
// replays. Only the current response can replace a chart.
var chartDay=document.getElementById('chart_day'),chartList=document.getElementById('chart_list');
var chartShow='all',chartSeq=0;
document.getElementById('top_ten').onclick=function(){showView('countdown');};
document.getElementById('chart_refresh').onclick=loadCountdown;
chartDay.onchange=loadCountdown;
document.querySelectorAll('[data-chart]').forEach(function(button){
  button.onclick=function(){
    chartShow=button.dataset.chart;
    document.querySelectorAll('[data-chart]').forEach(function(b){b.setAttribute('aria-pressed',String(b===button));});
    loadCountdown();
  };
});
function loadCountdown(){
  var seq=++chartSeq;
  chartList.textContent='';
  setNum('chart_date','Loading…');
  fetch('/dashboard/countdown?day='+chartDay.value+'&show='+chartShow,{credentials:'same-origin'})
    .then(function(r){if(!r.ok)throw Error();return r.json();})
    .then(function(d){
      if(seq!==chartSeq)return;
      setNum('chart_date',d.date+' UTC · '+quantity(d.picks.length,'pick'));
      if(!d.picks.length){
        var empty=el('div','chartempty');
        empty.append(el('strong',null,'Nothing on tape for this selection.'),
          el('p',null,'Finished sessions with a command, payload attempt, fan club activity or JT reveal appear here.'),
          el('button','fbtn','Preview Justin’s cards'));
        empty.lastChild.onclick=function(){previewCard(0);};
        chartList.appendChild(empty);
      }
      d.picks.forEach(function(p,i){chartList.appendChild(chartRow(p,i,d.picks));});
    })
    .catch(function(){if(seq===chartSeq)setNum('chart_date','Could not load. Try Refresh.');});
}
function pickTitle(p){
  var action=p.cues[p.highlight].label;
  if(action==='Fan club post')return 'Someone signed Justin’s message board.';
  if(action==='Fan club vote')return 'Someone voted for Justin’s best look.';
  if(action==='JT reveal'){
    if(p.reveal==='Fortune')return prizeLine('web-club:fortune');
    if(p.reveal==='Exclusive')return prizeLine('web-club:photo');
    if(p.reveal==='Ollama'||p.reveal==='Elasticsearch')return prizeLine('web-api:'+p.reveal.toLowerCase());
    var card=Array.from(byToken.values()).find(function(c){return c.name===p.reveal;});
    if(card)return card.face.querySelector('p').textContent+' '+card.answer;
    if(p.reveal==='Vault')return 'They wanted root. Justin only shares the tips.';
    if(p.reveal==='Wallet')return 'Justin spent the balance on blue sunglasses.';
    if(p.reveal==='WordPress')return 'WordPress admin, meet Justin Timberlake.';
    return 'They found Justin’s photo.';
  }
  if(action==='Dropper')return 'Assembled a file and tried to run it';
  if(action==='Execution attempt')return 'Tried to run a payload';
  if(action==='Download attempt')return 'Tried to download a file';
  return quantity(p.commands,'command')+' over '+p.protocol.toUpperCase();
}
function chartRow(p,i,picks){
  var row=el('article','pick'),info=el('div','pickinfo'),data=el('div','pickdata');
  var source=el('button','jtopen',p.ip);
  source.title='Open source history';source.onclick=function(){openIP(p.ip);};
  var stats=[p.protocol.toUpperCase()+' :'+p.port,hms(new Date(p.end_ms).toISOString()),(p.duration_ms/1000).toFixed(1)+'s'];
  if(p.commands&&p.cues[p.highlight].label!=='Command')stats.push(quantity(p.commands,'command'));
  data.appendChild(source);
  stats.forEach(function(s){data.appendChild(el('span',null,s));});
  var trail=el('div','picktrail');
  p.cues.forEach(function(c,index){
    var cue=el(p.recorded?'button':'span',index===p.highlight?'focuscue':'',
      c.label+(c.label==='JT reveal'&&p.reveal?' · '+p.reveal:''));
    if(p.recorded){
      cue.title='Play from '+(c.at_ms/1000).toFixed(1)+'s';
      cue.onclick=function(){playPick(picks,i,index);};
    }
    trail.appendChild(cue);
  });
  info.append(data,el('strong',null,pickTitle(p)));
  if(p.topics&&p.topics.length)info.appendChild(el('div','topics',p.topics.join(' → ')));
  info.appendChild(trail);
  var play=el(p.recorded?'button':'span',p.recorded?'playpick':'nocast',p.recorded?'▶ Play highlight':'No recording');
  if(p.recorded)play.onclick=function(){playPick(picks,i,p.highlight);};
  row.append(el('span','rank',String(i+1).padStart(2,'0')),info,play);
  return row;
}
function playPick(picks,i,index){
  var p=picks[i],next=picks.findIndex(function(x,j){return j>i&&x.recorded;});
  playCast(p.id,{p:p,rank:i+1,index:index,next:next<0?null:function(){
    playPick(picks,next,picks[next].highlight);
  }});
}
