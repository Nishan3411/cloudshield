// Before the first paint, so that the page never flashes in the wrong theme.
try{var t=JSON.parse(localStorage.getItem('cs-theme'))}catch(e){}document.documentElement.dataset.theme=t||(matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light')
