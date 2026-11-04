'use strict';
(() => {
 const paths={
  overview:'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
  processes:'M9 3h6v5H9zM2 16h6v5H2zM16 16h6v5h-6zM12 8v4M5 16v-4h14v4',
  resources:'M5 3h9l5 5v13H5zM14 3v6h5M8 13h8M8 17h6',
  sockets:'M3 7h17M16 3l4 4-4 4M21 17H4M8 13l-4 4 4 4',
  threads:'M7 4H4v16h3M17 4h3v16h-3M9 8h6M9 12h6M9 16h6',
  memory:'M5 6h14v12H5zM9 6v12M15 6v12M8 3v3M16 3v3M8 18v3M16 18v3M2 10h3M19 14h3',
  execution:'M5 4v16l14-8z',
  forensic:'M5 3h10l4 4v6M5 3v18h7M9 8h5M9 12h4M17 14a3 3 0 1 0 0 6 3 3 0 0 0 0-6M19 19l3 3',
  pending:'M4 4h16v16H4zM8 11l4 4 4-4M12 6v9',
  catalog:'M3 6h7l2 3h9v11H3zM3 6V4h7l2 2',
  issues:'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18M12 7v6M12 16v1',
  evidence:'M8 3H5v6l-2 3 2 3v6h3M16 3h3v6l2 3-2 3v6h-3',
  search:'M10 3a7 7 0 1 0 0 14 7 7 0 0 0 0-14M15 15l6 6',
  plus:'M12 4v16M4 12h16',
  download:'M12 3v12M7 10l5 5 5-5M4 16v5h16v-5',
  close:'M6 6l12 12M6 18 18 6',
  terminal:'M3 4h18v16H3zM7 8l4 4-4 4M13 16h4'
 };
 const icon=name=>`<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${paths[name]}"></path></svg>`;
 document.querySelectorAll('nav [data-view]').forEach(a=>{const i=a.querySelector('.nav-icon');if(i){i.innerHTML=icon(a.dataset.view);i.setAttribute('aria-hidden','true');}});
 document.querySelector('.brand-mark').innerHTML=icon('terminal');
 document.querySelector('.case-icon').innerHTML=icon('resources');
 document.querySelector('.search-symbol').innerHTML=icon('search');
 document.querySelector('#input-button').innerHTML=`<span class="icon">${icon('plus')}</span>입력 파일`;
 document.querySelector('#download-result').innerHTML=`<span class="icon">${icon('download')}</span>내보내기`;
 document.querySelectorAll('.icon-button').forEach(b=>b.innerHTML=`<span class="icon">${icon('close')}</span>`);
})();
