// The only source of card content is the catalog embedded in the dashboard.
// Nothing from a log line is interpreted as a DOM fragment, URL or selector.
var prints=[],bSides=[],byToken=new Map(),byDigest=new Map();
document.querySelectorAll('template.jtprint').forEach(function(t){
  var card={step:Number(t.dataset.step),name:t.dataset.name,face:t.content,
    answer:t.content.querySelector('h1').textContent,photo:t.content.querySelector('img').getAttribute('src')};
  if(!prints[card.step-1])prints[card.step-1]=card;else bSides[card.step-1]=card;
  t.dataset.paths.split(' ').forEach(function(path){byToken.set('web-backup:'+path,card);});
  byDigest.set(t.dataset.digest,card);
  var invited=card.face.cloneNode(true);
  invited.querySelector('footer').before(el('span','jtnext','Old message board ›'));
  byDigest.set(t.dataset.invited,{face:invited});
});

var selectedStep=0,previewIndex=0;
var booth=document.getElementById('booth'),album=document.getElementById('album');
var flipCard=document.getElementById('flip_card'),back=false;
flipCard.onclick=function(){back=!back;previewCard(previewIndex);};
function previewCard(i){
  if(!booth.open)back=false;
  previewIndex=(i+prints.length)%prints.length;
  var card=back?bSides[previewIndex]:prints[previewIndex];
  flipCard.setAttribute('aria-pressed',String(back));
  flipCard.title='Show the alternate joke for this step';
  document.getElementById('print').replaceChildren(card.face.cloneNode(true));
  document.getElementById('booth_sources').title='Sources for this step, both editions';
  if(!booth.open)booth.showModal();
}
document.getElementById('booth_close').onclick=function(){booth.close();};
document.getElementById('booth_prev').onclick=function(){previewCard(previewIndex-1);};
document.getElementById('booth_next').onclick=function(){previewCard(previewIndex+1);};
booth.addEventListener('keydown',function(e){
  if(e.key==='ArrowRight')previewCard(previewIndex+1);
  if(e.key==='ArrowLeft')previewCard(previewIndex-1);
});
booth.onclick=function(e){if(e.target===booth)booth.close();};
function filterCards(step){
  selectedStep=step;
  htSearch.value='';
  switchHits('sources');
}
document.getElementById('booth_sources').onclick=function(){
  booth.close();showView('honeytokens');filterCards(previewIndex+1);
};
document.getElementById('full_sets').onclick=function(){filterCards(selectedStep===5?0:5);};
document.getElementById('clear_step').onclick=function(){selectedStep=0;switchHits(htMode);};
prints.forEach(function(c,i){
  var tile=el('button','print-tile'),img=el('img'),label=el('span');
  tile.onclick=function(){previewCard(i);};
  img.alt='';img.src=c.photo;img.loading='lazy';
  label.append(el('strong',null,'0'+c.step+' · '+c.name),el('small'));
  tile.append(img,label);album.appendChild(tile);
});
function updateAlbum(d){
  var plus=d.sources_capped?'+':'';
  album.querySelectorAll('.print-tile').forEach(function(tile,i){
    var n=(d.step_sources||[])[i]||0;
    tile.querySelector('small').textContent=n+plus+(n===1&&!plus?' IP':' IPs');
    tile.title='Preview '+prints[i].name+' without adding a hit';
  });
  setNum('full_sets','Full sets · '+(d.complete_sources||0)+plus);
  document.getElementById('full_sets').setAttribute('aria-pressed',String(selectedStep===5));
  var clear=document.getElementById('clear_step');
  clear.hidden=!selectedStep;
  if(selectedStep)clear.textContent=(selectedStep===5?'All four cards':prints[selectedStep-1].name)+' ×';
}
function matchesStep(r){
  if(!selectedStep)return true;
  if(selectedStep===5)return countSteps(r)===4;
  return !!(r.steps&&r.steps[selectedStep-1]);
}
function countSteps(r){return (r.steps||[]).filter(Boolean).length;}

// A cast may contain arbitrary text. Only an exact match for a complete
// catalog body can light up the card tab. Everything else stays text.
var matched=document.getElementById('matched'),cardToggle=document.getElementById('card_toggle'),matchEpoch=0;
function showMatched(show){
  matched.hidden=!show;termEl.hidden=show;
  cardToggle.textContent=show?'Transcript':'View card';
}
function clearMatch(){
  matchEpoch++;showMatched(false);matched.replaceChildren();cardToggle.hidden=true;
}
cardToggle.onclick=function(){showMatched(matched.hidden);};
function matchCard(frame){
  if(!window.crypto||!crypto.subtle||frame.length>81920)return;
  var cut=frame.indexOf('\r\n\r\n');
  if(cut<0||!frame.startsWith('<!doctype html>',cut+4))return;
  var epoch=matchEpoch;
  crypto.subtle.digest('SHA-256',new TextEncoder().encode(frame.slice(cut+4))).then(function(hash){
    if(epoch!==matchEpoch)return;
    var hex=Array.from(new Uint8Array(hash),function(v){return v.toString(16).padStart(2,'0');}).join('');
    var card=byDigest.get(hex);
    if(!card)return;
    matched.replaceChildren(card.face.cloneNode(true));cardToggle.hidden=false;showMatched(true);
  }).catch(function(){/* Transcript stays available. */});
}
