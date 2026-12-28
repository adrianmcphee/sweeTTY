var clubData={},clubTimer=0,clubSeq=0;
var clubSearch=document.getElementById('club_search'),clubFeed=document.getElementById('club_feed');
clubSearch.oninput=function(){clubFeed.scrollTop=0;renderClub();};
function loadClub(){
  var seq=++clubSeq;
  fetch('/dashboard/fanclub',{credentials:'same-origin'}).then(function(r){
    if(!r.ok)throw Error();
    return r.json();
  }).then(function(data){
    if(seq!==clubSeq)return;
    clubData=data;
    setNum('club_invites','Invitations · '+data.trail+' ordered sets · '+data.return+' other sets · '+data.terminal+' terminal · '+data.opened+' opened the board');
    setNum('club_totals',quantity(data.topics,'topic')+' · '+data.replies+' '+(data.replies===1?'reply':'replies')+' · '+quantity(data.votes,'vote'));
    renderClub();
  }).catch(function(){if(seq===clubSeq)setNum('club_totals','Unable to refresh the board.');});
}
function renderClub(){
  var q=clubSearch.value.toLowerCase().trim(),recent=clubData.recent||[];
  var list=document.createDocumentFragment();
  recent.forEach(function(a){
    if(q&&[a.ip,a.name,a.kind,a.room,a.title,a.text].join(' ').toLowerCase().indexOf(q)<0)return;
    var post=el('article','clubpost'),meta=el('div','clubmeta'),ip=el('button','jtopen',a.ip);
    ip.onclick=function(){openIP(a.ip);};
    meta.append(el('strong',null,a.name||'Anonymous'),el('span',null,(a.protocol?a.protocol.toUpperCase()+' · ':'')+a.kind+(a.room?' · '+a.room:'')),ip,el('time',null,a.time.slice(5,10)+' '+hms(a.time)));
    if(a.recorded){
      var play=el('button','jtplay fbtn','▶ Replay');
      play.onclick=function(){playCast(a.session);};
      meta.appendChild(play);
    }
    post.append(meta,el('b',null,(a.kind==='Vote'?'Voted for ':'')+a.title));
    if(a.text)post.appendChild(el('p',null,a.text));
    list.appendChild(post);
  });
  if(!list.childElementCount)list.appendChild(el('p','empty',recent.length?'No matching activity in the latest 48 entries.':'No posts or votes yet. Invitations take both sides of the tape over time, or a return to the private files on the backup host.'));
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
