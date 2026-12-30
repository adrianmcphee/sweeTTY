var clubStage="",clubData={},clubTimer=0,clubSeq=0;
var clubSearch=document.getElementById('club_search'),clubFeed=document.getElementById('club_feed');
clubSearch.oninput=function(){clubFeed.scrollTop=0;renderClub();};
function loadClub(){
  var seq=++clubSeq;
  fetch('/dashboard/fanclub?route='+clubRoute+'&stage='+clubStage,{credentials:'same-origin'}).then(function(r){
    if(!r.ok)throw Error();
    return r.json();
  }).then(function(data){
    if(seq!==clubSeq)return;
    clubData=data;
    renderJourney(data);
    setNum('club_totals',quantity(data.topics,'topic')+' · '+data.replies+' '+(data.replies===1?'reply':'replies')+' · '+quantity(data.votes,'vote'));
    renderClub();
  }).catch(function(){if(seq===clubSeq){setNum('club_totals','Unable to refresh the board.');if(!clubData.recent)clubFeed.replaceChildren(el('p','empty','Refresh failed. Select a route to try again.'));}});
}
function renderClub(){
  var q=clubSearch.value.toLowerCase().trim(),recent=clubData.recent||[];
  var list=document.createDocumentFragment();
  recent.forEach(function(a){
    if(q&&[a.ip,a.protocol,a.name,a.kind,a.room,a.title,a.text].join(' ').toLowerCase().indexOf(q)<0)return;
    var post=el('article','clubpost'),meta=el('div','clubmeta'),ip=el('button','jtopen',a.ip);
    ip.onclick=function(){openIP(a.ip);};
    if(!clubStage)meta.appendChild(el('strong',null,a.name||'Anonymous'));
    var label=[(a.protocol||'').toUpperCase(),clubStage?'':a.kind,a.room].filter(Boolean).join(' · ');
    meta.append(el('span',null,label),ip,el('time',null,(a.time||'').slice(5,10)+' '+hms(a.time)+' UTC'));
    if(a.recorded){
      var play=el('button','jtplay fbtn','▶ Replay');
      play.onclick=function(){playCast(a.session);};
      meta.appendChild(play);
    }
    post.append(meta,el('b',null,(a.kind==='Vote'?'Voted for ':'')+a.title));
    if(a.text)post.appendChild(el('p',null,a.text));
    list.appendChild(post);
  });
  if(!list.childElementCount)list.appendChild(el('p','empty',recent.length?'No matching activity in the latest 48 entries.':clubStage?'No visits reached this step on the selected route.':'No posts or votes yet. Invitations take both sides of the tape over time, or a return to the private files on the backup host.'));
  clubFeed.replaceChildren(list);
}

function showWebHints(hints){
  var box=document.getElementById('web_hints');
  box.textContent='';
  var keys=Object.keys(hints).sort(function(a,b){return hints[b]-hints[a]||a.localeCompare(b);});
  if(!keys.length)return;
  box.appendChild(el('small',null,'Web requests by likely product · ordinary traffic also counts'));
  keys.forEach(function(k){box.appendChild(el('span',null,k+' · '+hints[k]));});
}

var clubReset=document.getElementById('club_reset');
function switchClubFilter(){
  clubReset.hidden=!clubStage;
  clubSearch.value='';
  clubSearch.placeholder=clubStage?'IP or protocol':'Search 48 posts by name, text or IP';
  clubFeed.scrollTop=0;
  clubData={};
  clubFeed.replaceChildren(el('p','empty','Loading…'));
  setNum('club_totals','Checking the board…');
  document.querySelectorAll('.innstep').forEach(function(b){b.setAttribute('aria-pressed',String(b.dataset.stage===clubStage));});
  loadClub();
}
clubReset.onclick=function(){clubStage='';switchClubFilter();};
var clubRoute='all',clubModes=document.querySelectorAll('#club_modes button');
clubModes.forEach(function(b){
  b.onclick=function(){
    clubRoute=b.dataset.route;
    clubModes.forEach(function(other){other.setAttribute('aria-pressed',String(other===b));});
    switchClubFilter();
  };
});
function renderJourney(data){
  var steps=[['first','First reveal'],['next','Kept going'],['invited','Invited'],['opened','Opened'],['posted','Posted'],['returned','Came back']];
  var cards=document.createDocumentFragment(),web=data.web||{},term=data.console||{};
  function count(key){
    return (clubRoute==='console'?0:web[key]||0)+(clubRoute==='web'?0:term[key]||0);
  }
  var peak=Math.max(1,...steps.map(function(s){return count(s[0]);}));
  steps.forEach(function(s){
    var n=count(s[0]),tile=el('button','innstep'),bar=el('i');
    tile.type='button';
    tile.dataset.stage=s[0];
    tile.setAttribute('aria-pressed',String(s[0]===clubStage));
    tile.setAttribute('aria-controls','club_feed');
    tile.title='Show recent visits · '+s[1];
    tile.onclick=function(){clubStage=clubStage===s[0]?'':s[0];switchClubFilter();};
    bar.style.width=(100*n/peak)+'%';
    tile.append(el('span',null,s[1]),el('strong',null,n.toLocaleString()),bar);
    cards.appendChild(tile);
  });
  var grid=document.getElementById('club_steps');
  var focus=grid.contains(document.activeElement)?document.activeElement.dataset.stage:'';
  grid.replaceChildren(cards);
  if(focus)grid.querySelector('[data-stage="'+focus+'"]').focus({preventScroll:true});
  var label=clubRoute==='console'?'':(data.trail||0)+' ordered sets · '+(data.return||0)+' other sets · ';
  if(clubRoute!=='web')label+=(data.terminal||0)+' terminal · ';
  setNum('club_invites',label+count('opened')+' opened the board');
}
function visitTime(ms){
  if(ms<1000)return ms+'ms';
  var seconds=Math.round(ms/1000);
  return seconds<60?seconds+'s':Math.floor(seconds/60)+'m '+seconds%60+'s';
}
function visitHistory(visits){
  var wrap=el('div','visitlist');
  visits.slice(-8).reverse().forEach(function(v){
    var row=el('div','visitrow');
    row.append(el('time',null,v.start.slice(5,10)+' '+hms(v.start)),el('strong',null,v.burst&&v.kind==='unknown'?'Rapid input':VERDICTLBL[v.kind]||v.kind));
    if(v.change)row.appendChild(el('span','shift',v.change));
    row.appendChild(el('div',null,quantity(v.actions,'action')+' · '+visitTime(v.active_ms)+' active est. · '+visitTime(v.span_ms)+' between first and last action'));
    wrap.appendChild(row);
  });
  wrap.appendChild(el('small',null,'Newest '+Math.min(8,visits.length)+' · UTC. Commands, reveals and board actions only. Each gap adds up to 10s. Gaps over 30s count as idle. A change in pace cannot identify a person.'));
  return wrap;
}
