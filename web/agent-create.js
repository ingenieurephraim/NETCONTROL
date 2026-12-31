(()=>{'use strict';
const form=document.getElementById('agent-create-form');
if(!form)return;
form.addEventListener('submit',async event=>{
  event.preventDefault();
  event.stopImmediatePropagation();
  const output=document.getElementById('agent-create-result');
  const button=form.querySelector('button[type="submit"]');
  const name=document.getElementById('agent-create-name')?.value.trim()||'';
  const site=document.getElementById('agent-create-site')?.value.trim()||'';
  const api=(sessionStorage.getItem('nc_api')||'').replace(/\/$/,'');
  const token=sessionStorage.getItem('nc_token')||'';
  const show=(message,kind='')=>{if(output){output.textContent=message;output.className='agent-footnote '+kind}};
  if(!name||!site){show('Veuillez remplir le nom de l’agent et le nom du site.','error');return}
  if(!api){show('Connexion API absente. Ouvrez les paramètres et reconnectez-vous.','error');return}
  if(button)button.disabled=true;
  show('Demande envoyée au serveur NETCONTROL…');
  try{
    const headers={'Accept':'application/json','Content-Type':'application/json'};
    if(token)headers.Authorization='Bearer '+token;
    const response=await fetch(api+'/admin/agents',{method:'POST',headers,credentials:'include',body:JSON.stringify({name,site_name:site})});
    const raw=await response.text();
    let data={};try{data=raw?JSON.parse(raw):{}}catch{}
    if(!response.ok){const detail=data&&data.detail;throw new Error(typeof detail==='string'?detail:'Erreur serveur HTTP '+response.status)}
    if(!data.id||!data.agent_secret)throw new Error('Le serveur a répondu sans identifiant ou secret. Contactez le support avant de recommencer.');
    show('Agent créé : '+(data.name||name)+' · ID '+data.id+' · SECRET À COPIER MAINTENANT : '+data.agent_secret+' · Ce secret ne sera plus affiché. Conservez-le uniquement sur votre PC.','success');
    form.reset();
    const siteInput=document.getElementById('agent-create-site');if(siteInput)siteInput.value='Site principal';
    const feedback=document.getElementById('agents-feedback');if(feedback)feedback.textContent='Agent créé. Actualisez la supervision pour afficher la liste.';
  }catch(error){show('Création impossible : '+(error?.message||String(error)),'error')}
  finally{if(button)button.disabled=false}
},true);
})();