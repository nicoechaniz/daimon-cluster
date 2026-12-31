"use strict";
(() => {
  const returning=document.getElementById("login-return");
  if(returning){ returning.submit();return; }
  const action=document.getElementById("passkey-action"),status=document.getElementById("passkey-status");
  const client=window.DaimonHomeAccess.createClient();
  const unlink=document.querySelector('form[action="/google/unlink"]');
  if(unlink && status) unlink.addEventListener("submit",async event => {
    if(!client.supported()) return; // Existing fresh approved-code proof remains usable.
    event.preventDefault();
    const button=unlink.querySelector("button");button.disabled=true;
    status.textContent="Confirmá con tu huella para desvincular Google…";
    try {await client.login();unlink.submit();}
    catch {status.textContent="No se completó la confirmación. Google sigue vinculado.";button.disabled=false;}
  });
  for(const form of document.querySelectorAll('form[action="/access/operator-recovery"]')) if(status)
    form.addEventListener("submit",async event => {
      if(!client.supported()) return; // A sign-in under 15 minutes still approves without a new ceremony.
      event.preventDefault();
      const button=form.querySelector("button");button.disabled=true;
      status.textContent="Confirmá con tu huella para aprobar…";
      try {await client.login();form.submit();}
      catch {status.textContent="No se completó la confirmación. El ingreso todavía no se aprobó.";button.disabled=false;}
    });
  if(!action || !status) return;
  if(action.dataset.mode==="register"){
    const next=document.getElementById("login-continue");
    action.addEventListener("click",async () => {
      action.disabled=true;status.textContent="Seguí la indicación de tu teléfono…";
      try {await client.register();status.textContent="Listo: la próxima vez entrás con tu huella.";if(next) location.assign(next.href); else action.hidden=true;}
      catch {status.textContent="No se guardó. Podés reintentar ahora o la próxima vez que entres.";action.disabled=false;}
    });
    if(!client.supported()){action.disabled=true;status.textContent="Abrí esta página en el navegador de tu teléfono para guardar la huella.";}
    return;
  }
  async function login(){
    action.disabled=true;status.textContent="Seguí la indicación de tu teléfono…";
    try {await client.login();location.assign(action.dataset.loginReturn || "/");}
    catch {status.textContent="No se completó el ingreso. Podés reintentar o recuperar el acceso con tu propio daimon.";action.disabled=false;}
  }
  action.addEventListener("click",login);
  if(client.supported()) {if(action.dataset.autoLogin==="true") void login();}
  else {action.disabled=true;status.textContent="Abrí esta página en el navegador de tu teléfono para usar la huella.";}
})();
