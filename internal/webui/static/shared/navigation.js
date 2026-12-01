'use strict';
// Shared vertical section navigation. Selection stays owned by each feature.
window.SectionNavigation=(()=>{
 const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
 function html(id,label,items,attribute='data-section'){
  return `<nav class="subpage-nav" data-subpage-nav aria-label="${esc(label)}"><button type="button" class="subpage-toggle" aria-expanded="false" aria-controls="${id}-tabs"><span data-subpage-current></span><span aria-hidden="true">⌄</span></button><div id="${id}-tabs" class="section-tabs vertical-tabs" role="tablist" aria-orientation="vertical" aria-label="${esc(label)}">${items.map(([value,name,note])=>`<button type="button" role="tab" id="${id}-tab-${value}" ${attribute}="${value}" data-subpage-button="${value}" aria-controls="${id}-content" aria-selected="false" tabindex="-1"><span>${esc(name)}</span>${note?`<small>${esc(note)}</small>`:''}</button>`).join('')}</div></nav>`;
 }
 function bind(nav){
  const toggle=nav.querySelector('.subpage-toggle'),buttons=[...nav.querySelectorAll('[data-subpage-button]')];
  const close=()=>{nav.classList.remove('expanded');toggle.setAttribute('aria-expanded','false')};
  toggle.onclick=()=>{const open=nav.classList.toggle('expanded');toggle.setAttribute('aria-expanded',String(open))};
  nav.addEventListener('click',e=>{if(e.target.closest('[data-subpage-button]')){close();if(toggle.getClientRects().length)toggle.focus()}});
  nav.addEventListener('keydown',e=>{
   if(e.key==='Escape'){close();toggle.focus();return}
   const index=buttons.indexOf(e.target);if(index<0||!['ArrowUp','ArrowDown','Home','End'].includes(e.key))return;
   e.preventDefault();const next=e.key==='Home'?0:e.key==='End'?buttons.length-1:(index+(e.key==='ArrowDown'?1:-1)+buttons.length)%buttons.length;
   buttons[next].focus();buttons[next].click();
  });
  return value=>{for(const button of buttons){const active=button.dataset.subpageButton===value;button.classList.toggle('selected',active);button.setAttribute('aria-selected',String(active));button.tabIndex=active?0:-1;if(active){nav.querySelector('[data-subpage-current]').textContent=button.querySelector('span').textContent;const panel=document.getElementById(button.getAttribute('aria-controls'));panel?.setAttribute('aria-labelledby',button.id)}}};
 }
 return {html,bind};
})();
