// Cleaned dashboard JS (repaired)
const CHAIN_TOPIC = '/dashboard/cerradura.chain';
const TOPICS = [CHAIN_TOPIC, '/dashboard/cerradura','/fingerprint/cerradura','/resultado/cerradura','/verificacion/cerradura'];
const STATE = { active: {}, history: [] };

const now = ()=>Math.floor(Date.now()/1000);
const timeFmt = ts => ts ? new Date(ts*1000).toLocaleString() : '-';
const elapsed = (s,e)=>{ const d=(e||now())-s; const h=Math.floor(d/3600), m=Math.floor((d%3600)/60), sec=d%60; return (h? h+'h ':'')+(m? m+'m ':'')+sec+'s'; };

const mqttClient = { client: null };

function showEvent(msg, details){
  const em=document.getElementById('event-message');
  const det=document.getElementById('event-details');
  if(em) em.textContent = msg;
  if(det) det.textContent = details ? Object.entries(details).map(([k,v])=>`${k}: ${v}`).join(' | ') : '';
  console.log(msg, details||'');
}

function renderActive(){
  const t=document.getElementById('active-body'); if(!t) return; t.innerHTML='';
  Object.keys(STATE.active).forEach(id=>{
    const it=STATE.active[id];
    const tr=document.createElement('tr');
    const tdN=document.createElement('td'); tdN.textContent=(it.name? `${it.name} (${id})`: id);
    const tdS=document.createElement('td'); tdS.textContent=timeFmt(it.startTs);
    const tdE=document.createElement('td'); tdE.textContent = it.endTs? elapsed(it.startTs,it.endTs) : (it.inUse? elapsed(it.startTs,null) : '-');
    const tdSt=document.createElement('td'); tdSt.textContent=it.inUse? 'Exoesqueleto en uso':'Libre'; tdSt.className = it.inUse? 'status-inuse':'status-free';
    [tdN,tdS,tdE,tdSt].forEach(x=>tr.appendChild(x));
    t.appendChild(tr);
  });
}

function renderHistory(){
  const t=document.getElementById('history-body'); if(!t) return; t.innerHTML='';
  STATE.history.forEach(h=>{
    const tr=document.createElement('tr');
    const tdTime=document.createElement('td'); tdTime.textContent=timeFmt(h.timestamp);
    const tdName=document.createElement('td'); tdName.textContent=h.name||'-';
    const tdId=document.createElement('td'); tdId.textContent=h.id;
    const tdAct=document.createElement('td'); tdAct.textContent=h.action;
    const tdDur=document.createElement('td'); tdDur.textContent=h.duration||'-';
    [tdTime,tdName,tdId,tdAct,tdDur].forEach(x=>tr.appendChild(x));
    t.appendChild(tr);
  });
}

function pushHistory(action,name,id,ts,duration=null){
  STATE.history.unshift({ timestamp: ts, name, id, action, duration });
  if(STATE.history.length>300) STATE.history.length=300;
  renderHistory();
}

function publishCommand(cmd, data={}){
  if(!mqttClient.client) throw new Error('MQTT no conectado');
  const payload = JSON.stringify({ cmd, ...data });
  mqttClient.client.publish('/verificacion/cerradura', payload);
  showEvent('📤 Comando enviado', { cmd, ...data });
}

function handleMessageObject(topic, msg){
  const ev = msg.event || msg.evento || msg.type || '';
  const id = String(msg.id || msg.usuario_id || msg.idFingerprint || 'unknown');
  const name = msg.name || msg.usuario_nombre || msg.nombre || '';
  const ts = msg.timestamp || now();

  // Handle enrollment progress updates
  if(msg.enroll_step){
    console.log('📝 Recibido enroll_step:', msg.enroll_step);
    if(window.advanceEnrollmentStep){
      window.advanceEnrollmentStep(msg.enroll_step);
    }
    return;
  }

  // Handle enrollment result
  if(msg.event === 'enroll_result'){
    console.log('📋 Resultado de enrolamiento:', msg);
    // Handle explicit success/partial_success first
    if(msg.status === 'success'){
      showEvent('✅ Enrolamiento completado', {usuario: msg.nombre || name, id: msg.id, tipo: msg.tipo_credencial || 'NUEVO'});
      if(window.completeEnrollment) window.completeEnrollment(msg);
    } else if(msg.status === 'partial_success'){
      showEvent('⚠️ Enrolamiento parcial', {usuario: msg.nombre || name, id: msg.id, error: msg.error});
      if(window.completeEnrollment) window.completeEnrollment(msg);
    } else if(msg.stage){
      // If backend provided a stage but no explicit status, trust stage
      if(msg.stage === 'blockchain'){
        showEvent('⚠️ Enrolamiento - blockchain registrado', {usuario: msg.nombre || name, id: msg.id});
        if(window.completeEnrollment) window.completeEnrollment({ ...msg, status: 'partial_success' });
      } else if(msg.stage === 'credential'){
        showEvent('✅ Enrolamiento - credencial emitida', {usuario: msg.nombre || name, id: msg.id});
        if(window.completeEnrollment) window.completeEnrollment({ ...msg, status: 'success' });
      } else {
        // Unknown stage — ignore to avoid false errors
        console.log('enroll_result con stage desconocido, ignorando:', msg.stage);
      }
    } else if(msg.status === 'error' || msg.status === 'failed'){
      showEvent('❌ Error en enrolamiento', {usuario: msg.nombre || name, id: msg.id, error: msg.error});
      if(window.failEnrollment) window.failEnrollment(msg);
    } else {
      // Unknown result format — log but do not treat as failure to avoid modal replacement
      console.warn('enroll_result sin status ni stage recibido — ignorando para evitar reemplazo de modal', msg);
    }
    return;
  }

  // Handle deletion progress updates
  if(msg.delete_step){
    console.log('📝 Recibido delete_step:', msg.delete_step);
    if(window.advanceDeletionStep){
      window.advanceDeletionStep(msg.delete_step);
    }
    return;
  }

  // Handle deletion result
  if(msg.event === 'delete_result'){
    console.log('📋 Resultado de eliminación:', msg);
    if(msg.status === 'success'){
      showEvent('✅ Eliminación completada', {id: msg.id});
      if(window.completeDeletion) window.completeDeletion(msg);
    } else {
      showEvent('❌ Error en eliminación', {id: msg.id, error: msg.error});
      if(window.failDeletion) window.failDeletion(msg);
    }
    return;
  }

  if (msg.evento==='candado_abierto' || ev==='candado_abierto' || ev==='exo_released'){
    const uid=String(msg.usuario_id||id);
    const uname=msg.usuario_nombre||name;
    const uts=msg.timestamp||msg.timestamp_apertura||ts;
    STATE.active = {}; STATE.active[uid] = { name: uname, startTs: uts, inUse:true };
    showEvent('Exoesqueleto liberado',{name:uname,id:uid,hora:timeFmt(uts)});
    if(topic === CHAIN_TOPIC) pushHistory('Exoesqueleto liberado', uname, uid, uts);
    renderActive();
    return;
  }

  if (msg.evento==='candado_cerrado' || ev==='candado_cerrado' || ev==='exo_secured'){
    const uid=String(msg.usuario_id||id);
    const uname=msg.usuario_nombre||name;
    const end = msg.timestamp_cierre||msg.timestamp||now();
    if(STATE.active[uid] && STATE.active[uid].inUse){ STATE.active[uid].inUse=false; STATE.active[uid].endTs=end; }
    showEvent('Exoesqueleto asegurado',{name:uname,id:uid,hora:timeFmt(end)});
    if(topic === CHAIN_TOPIC) pushHistory('Exoesqueleto asegurado', uname, uid, end, STATE.active[uid]? elapsed(STATE.active[uid].startTs, end):null);
    renderActive();
    return;
  }

  if (msg.status==='found'){
    const current = Object.keys(STATE.active).find(k=>STATE.active[k]&&STATE.active[k].inUse);
    if(!current){ STATE.active={}; STATE.active[id]={name, startTs:ts, inUse:true}; showEvent('🔓 Exoesqueleto liberado (via verify_result)',{name,id}); if(topic===CHAIN_TOPIC) pushHistory('Exoesqueleto liberado',name,id,ts); }
    else if (current===id){ const el=elapsed(STATE.active[id].startTs,ts); STATE.active[id].inUse=false; STATE.active[id].endTs=ts; showEvent('🔒 Exoesqueleto asegurado (via verify_result)',{name,id,duracion:el}); if(topic===CHAIN_TOPIC) pushHistory('Exoesqueleto asegurado',name,id,ts,el); }
    else { const curr=STATE.active[current]; showEvent('❌ ERROR: Exoesqueleto ocupado',{por:`${curr.name||''} (${current})`}); if(topic===CHAIN_TOPIC) pushHistory('ERROR: Exoesqueleto ocupado',name,id,ts,`En uso por: ${curr.name||''} (${current})`); }
    renderActive();
    return;
  } else if (msg.status==='notfound'){ showEvent('🚫 Huella no reconocida',{raw:JSON.stringify(msg)}); renderActive(); return; }

  showEvent('Evento recibido', msg);
}

function connectMqtt(url){
  try{ if(mqttClient.client) mqttClient.client.end(); }catch(e){}
  mqttClient.client = mqtt.connect(url);

  mqttClient.client.on('connect', ()=>{
    showEvent('Conectado al broker', { broker: url });
    TOPICS.forEach(t=>mqttClient.client.subscribe(t));
    try{ mqttClient.client.publish('/dashboard/cerradura', JSON.stringify({ event:'dashboard_ready', timestamp: now() })); }catch(e){}
    try{ mqttClient.client.publish('/verificacion/cerradura', JSON.stringify({ cmd:'ping', from:'dashboard' })); }catch(e){}
  });

  mqttClient.client.on('message', (topic, message, packet)=>{
    try{
      if(packet && packet.retain){ console.log('Ignored retained message on', topic); return; }
      const txt = message.toString();
      let obj = null;
      try{ obj = JSON.parse(txt); }catch(e){ obj = { raw: txt }; }
      handleMessageObject(topic, obj);
    }catch(e){ console.warn('Error handling message', e); }
  });

  mqttClient.client.on('error', err=> showEvent('Error MQTT',{error:err&&err.message?err.message:String(err)}));
}

function showModal(title, content, onConfirm){
  const modal=document.getElementById('modal'); if(!modal){ console.warn('showModal: modal element not found'); return; }
  document.getElementById('modal-title').textContent = title;
  document.getElementById('modal-body').innerHTML = content;
  modal.style.display = 'flex';
  const confirm = document.getElementById('modal-confirm');
  const cancel = document.getElementById('modal-cancel');
  function close(){ modal.style.display='none'; confirm.onclick=null; cancel.onclick=null; }
  cancel.onclick = ()=> close();
  confirm.onclick = ()=>{ try{ if(onConfirm) onConfirm(); } finally{ close(); } };
}

function closeModal(){ 
  const m=document.getElementById('modal'); 
  if(m) m.style.display='none'; 
}

function showConfirmationModal(title, message) {
  // Crear un nuevo modal simple que se auto-cierra
  let confirmModal = document.getElementById('confirmation-modal');
  
  // Si existe, eliminar
  if(confirmModal) {
    confirmModal.remove();
  }
  
  // Crear modal nuevo desde cero
  confirmModal = document.createElement('div');
  confirmModal.id = 'confirmation-modal';
  confirmModal.style.cssText = `
    position: fixed;
    top: 0;
    left: 0;
    width: 100%;
    height: 100%;
    background: rgba(0,0,0,0.5);
    display: flex;
    align-items: center;
    justify-content: center;
    z-index: 10000;
  `;
  
  const content = document.createElement('div');
  content.style.cssText = `
    background: white;
    border-radius: 8px;
    padding: 30px;
    text-align: center;
    min-width: 300px;
    box-shadow: 0 4px 6px rgba(0,0,0,0.1);
  `;
  content.id = 'confirmation-content';
  
  const titleEl = document.createElement('h2');
  titleEl.textContent = title;
  titleEl.id = 'confirmation-title';
  titleEl.style.cssText = 'margin: 0 0 16px 0; color: #333;';
  
  const msgEl = document.createElement('div');
  msgEl.innerHTML = message;
  msgEl.id = 'confirmation-message';
  msgEl.style.cssText = 'margin: 0; color: #666; font-size: 1.1em;';
  
  content.appendChild(titleEl);
  content.appendChild(msgEl);
  confirmModal.appendChild(content);
  document.body.appendChild(confirmModal);

  // Cerrar al hacer clic fuera del contenido
  confirmModal.addEventListener('click', (e) => {
    if(e.target === confirmModal) {
      closeConfirmationModal();
    }
  });

  // Añadir un botón de cerrar dentro del modal para acceso inmediato
  const innerCloseBtn = document.createElement('button');
  innerCloseBtn.textContent = 'Cerrar';
  innerCloseBtn.className = 'confirm-inner-close';
  innerCloseBtn.style.cssText = 'position:absolute; top:12px; right:12px; padding:6px 10px; background:#333; color:#fff; border:none; border-radius:6px; cursor:pointer;';
  innerCloseBtn.addEventListener('click', (ev) => { ev.stopPropagation(); closeConfirmationModal(); });
  // Asegurar que el content tenga position:relative para ubicar el botón
  content.style.position = 'relative';
  content.appendChild(innerCloseBtn);
  
  // Guardar referencia para actualizar después
  window._currentConfirmModal = confirmModal;
  window._confirmModalTimer = null;
  
  return confirmModal;
}

function updateConfirmationModal(title, content, autoCloseIn = 0) {
  const modal = window._currentConfirmModal;
  if(!modal) return;
  
  // Cancelar timer anterior si existe
  if(window._confirmModalTimer) {
    clearTimeout(window._confirmModalTimer);
    window._confirmModalTimer = null;
  }
  
  const titleEl = document.getElementById('confirmation-title');
  const contentEl = document.getElementById('confirmation-content');
  
  if(titleEl) titleEl.textContent = title;
  if(contentEl) {
    // Limpiar y agregar nuevo contenido
    contentEl.innerHTML = '';
    
    const titleH2 = document.createElement('h2');
    titleH2.id = 'confirmation-title';
    titleH2.textContent = title;
    titleH2.style.cssText = 'margin: 0 0 16px 0; color: #333;';
    
    const msgP = document.createElement('div');
    msgP.id = 'confirmation-message';
    msgP.innerHTML = content;
    msgP.style.cssText = 'margin: 0; color: #666;';
    
    contentEl.appendChild(titleH2);
    contentEl.appendChild(msgP);
    // Agregar botón de cerrar para que el usuario pueda salir del modal
    const closeBtn = document.createElement('button');
    closeBtn.textContent = 'Cerrar';
    closeBtn.style.cssText = 'margin-top:16px; padding:8px 12px; background:#333; color:#fff; border:none; border-radius:6px; cursor:pointer;';
    closeBtn.addEventListener('click', () => closeConfirmationModal());
    contentEl.appendChild(closeBtn);
  }
  
  // Auto-cerrar si se especifica
  if(autoCloseIn > 0) {
    window._confirmModalTimer = setTimeout(() => {
      if(window._currentConfirmModal && window._currentConfirmModal.parentNode) {
        window._currentConfirmModal.remove();
        window._currentConfirmModal = null;
      }
    }, autoCloseIn);
  }
}

function closeConfirmationModal() {
  if(window._confirmModalTimer) {
    clearTimeout(window._confirmModalTimer);
    window._confirmModalTimer = null;
  }
  if(window._currentConfirmModal && window._currentConfirmModal.parentNode) {
    window._currentConfirmModal.remove();
    window._currentConfirmModal = null;
  }
}

function showEnrollmentProgress(data) {
  // Iniciar progreso de enrollment - Paso 1: Esperando huella
  const progressContent = `
    <div style="display:grid; gap:14px;">
      <div id="step1" style="padding:14px 16px; background:linear-gradient(135deg, rgba(196, 30, 58, 0.1), rgba(139, 0, 0, 0.1)); border-radius:8px; border-left:4px solid #c41e3a; transition:all 0.3s ease; box-shadow:0 2px 8px rgba(196, 30, 58, 0.1); display:flex; align-items:center; gap:12px;">
        <span id="step1-icon" style="font-size:1.3em;">⏳</span> <div style="flex:1;"><b>Paso 1:</b> Esperando huella digital</div>
      </div>
      <div id="step2" style="padding:14px 16px; background:#f5f5f5; border-radius:8px; border-left:4px solid #333333; opacity:0.5; transition:all 0.3s ease; display:flex; align-items:center; gap:12px;">
        <span id="step2-icon" style="font-size:1.3em;">⏳</span> <div style="flex:1;"><b>Paso 2:</b> Registrando en blockchain</div>
      </div>
      <div id="step3" style="padding:14px 16px; background:#f5f5f5; border-radius:8px; border-left:4px solid #333333; opacity:0.5; transition:all 0.3s ease; display:flex; align-items:center; gap:12px;">
        <span id="step3-icon" style="font-size:1.3em;">⏳</span> <div style="flex:1;"><b>Paso 3:</b> Credencial generada</div>
      </div>
      <button id="btn-cancel-enrollment" style="padding:12px 16px; background:linear-gradient(135deg, #8b0000, #600000); color:white; border:none; border-radius:6px; cursor:pointer; font-weight:600; margin-top:8px; transition:all 0.3s ease; box-shadow:0 2px 8px rgba(139, 0, 0, 0.3);">
        ❌ Cancelar enrolamiento
      </button>
    </div>
  `;
  
  showConfirmationModal('🔐 Progreso del Registro de Usuario', progressContent);
  // Ocultar el botón interno de cerrar para este modal (dejamos sólo el botón de cancelar)
  setTimeout(()=>{
    const inner = document.querySelector('#confirmation-modal .confirm-inner-close');
    if(inner) inner.style.display = 'none';
  }, 50);
  
  // Agregar evento al botón de cancelar
  setTimeout(() => {
    const btnCancel = document.getElementById('btn-cancel-enrollment');
    if(btnCancel) {
      btnCancel.addEventListener('click', () => {
        if(window._enrollmentTimeout) {
          clearTimeout(window._enrollmentTimeout);
          window._enrollmentTimeout = null;
        }
        if(window._enrollCompleteTimer) {
          clearTimeout(window._enrollCompleteTimer);
          window._enrollCompleteTimer = null;
        }
        closeConfirmationModal();
        alert('⚠️ Enrolamiento cancelado');
      });
      btnCancel.addEventListener('mouseenter', (e) => {
        e.target.style.transform = 'translateY(-2px)';
      });
      btnCancel.addEventListener('mouseleave', (e) => {
        e.target.style.transform = 'translateY(0)';
      });
    }
  }, 100);
  
  // Guardar estado del enrollment
  window._enrollmentState = {
    step: 0,
    usuario: data.nombre,
    id: data.id || null
  };
  
  // Función para avanzar los pasos
  window.advanceEnrollmentStep = (step) => {
    console.log('✅ Marcando paso', step, 'como completado');
    
    // Marcar el paso como completado (background dorado, checkmark)
    const markStepComplete = (stepNum) => {
      const el = document.getElementById(`step${stepNum}`);
      const iconEl = document.getElementById(`step${stepNum}-icon`);
      if(el) {
        el.style.background = 'linear-gradient(135deg, rgba(212, 165, 116, 0.15), rgba(196, 152, 77, 0.15))';
        el.style.borderLeftColor = '#d4a574';
        el.style.boxShadow = '0 4px 12px rgba(212, 165, 116, 0.2)';
      }
      if(iconEl) iconEl.textContent = '✅';
    };
    
    // Marcar el paso como activo (rojo, reloj)
    const markStepActive = (stepNum) => {
      const el = document.getElementById(`step${stepNum}`);
      const iconEl = document.getElementById(`step${stepNum}-icon`);
      if(el) {
        el.style.opacity = '1';
        el.style.background = 'linear-gradient(135deg, rgba(196, 30, 58, 0.1), rgba(139, 0, 0, 0.1))';
        el.style.borderLeftColor = '#c41e3a';
        el.style.boxShadow = '0 2px 8px rgba(196, 30, 58, 0.2)';
      }
      if(iconEl) iconEl.textContent = '⏳';
    };
    
    if(step === 1) {
      // entering earlier steps -> ensure no pending auto-close
      if(window._enrollCompleteTimer){ clearTimeout(window._enrollCompleteTimer); window._enrollCompleteTimer = null; }
      markStepComplete(1);
      markStepActive(2);
    } else if(step === 2) {
      if(window._enrollCompleteTimer){ clearTimeout(window._enrollCompleteTimer); window._enrollCompleteTimer = null; }
      markStepComplete(2);
      markStepActive(3);
    } else if(step === 3) {
      // Mark step 3 complete visually. Auto-close timer will be started
      // only when we receive a final credential result (completeEnrollment).
      markStepComplete(3);
    }
    
    window._enrollmentState.step = step;
  };
  
  // Función para completar enrolamiento (llamada desde el backend)
  window.completeEnrollment = (result) => {
    console.log('✅ Enrolamiento recibido:', result);
    if(window._enrollmentTimeout) {
      clearTimeout(window._enrollmentTimeout);
      window._enrollmentTimeout = null;
    }
    
    // Determinar qué paso marcar basado en el stage del mensaje
    if(result && result.stage === 'blockchain') {
      // Huella fue detectada y usuario registrado en blockchain -> pasos 1 y 2 completados
      console.log('📍 Blockchain stage: marcando pasos 1 y 2');
      try {
        if(window.advanceEnrollmentStep) {
          window.advanceEnrollmentStep(1);
          window.advanceEnrollmentStep(2);
        }
      } catch(e) { console.warn('Error marking steps 1 & 2:', e); }
    } 
    else if(result && result.stage === 'credential') {
      // Credencial completada -> todos los pasos completados
      console.log('📍 Credential stage: marcando pasos 1, 2 y 3');
      try {
        if(window.advanceEnrollmentStep) {
          window.advanceEnrollmentStep(1);
          window.advanceEnrollmentStep(2);
          window.advanceEnrollmentStep(3);
        }
      } catch(e) { console.warn('Error marking all steps:', e); }
      // Start auto-close timer: wait 8s after credential confirmation
      try{
        if(window._enrollCompleteTimer) { clearTimeout(window._enrollCompleteTimer); window._enrollCompleteTimer = null; }
      }catch(e){}
      window._enrollCompleteTimer = setTimeout(()=>{
        try{
          const st = window._enrollmentState || {};
          const pid = st.id || null;
          const pname = st.usuario || null;
          try{ publishCommand('enroll_completed', { id: pid, nombre: pname }); }catch(e){ console.warn('publish enroll_completed failed', e); }
          try{ showEvent('📣 Enrolamiento completado', { id: pid, nombre: pname }); }catch(e){}
        }catch(e){ console.warn('Error during enroll completion announce', e); }
        try{ closeConfirmationModal(); }catch(e){}
        window._enrollCompleteTimer = null;
      }, 8000);
    }
    else {
      // Sin stage explícito: asumir que es un resultado final de huella
      console.log('📍 Sin stage: marcando paso 1 (huella detectada)');
      try {
        if(window.advanceEnrollmentStep) {
          window.advanceEnrollmentStep(1);
        }
      } catch(e) { console.warn('Error marking step 1:', e); }
    }
  };
  
  // Función para manejar error de enrolamiento
  window.failEnrollment = (result) => {
    console.error('❌ Error en enrolamiento:', result);
    if(window._enrollmentTimeout) {
      clearTimeout(window._enrollmentTimeout);
      window._enrollmentTimeout = null;
    }
    // Marcar paso 1 o 2 con error
    if(window._enrollmentState.step === 0) {
      document.getElementById('step1').style.background = 'linear-gradient(135deg, rgba(139, 0, 0, 0.15), rgba(75, 0, 0, 0.15))';
      document.getElementById('step1').style.borderLeftColor = '#8b0000';
      document.getElementById('step1').style.boxShadow = '0 4px 12px rgba(139, 0, 0, 0.2)';
      document.getElementById('step1-icon').textContent = '❌';
    } else if(window._enrollmentState.step === 1) {
      document.getElementById('step2').style.background = 'linear-gradient(135deg, rgba(139, 0, 0, 0.15), rgba(75, 0, 0, 0.15))';
      document.getElementById('step2').style.borderLeftColor = '#8b0000';
      document.getElementById('step2').style.boxShadow = '0 4px 12px rgba(139, 0, 0, 0.2)';
      document.getElementById('step2-icon').textContent = '❌';
    }
    // Mostrar error en el modal y dejar abierto para cierre manual
    try{
      // If enrollment modal is open, show inline error and mark failing step instead
      if(window._enrollmentState){
        const errMsg = (result && (result.error || result.message)) ? (result.error || result.message) : 'Error desconocido';
        const statusEl = document.getElementById('enroll-status');
        if(statusEl){ statusEl.innerHTML = `<span style="color:#8b0000">❌ ${errMsg}</span>`; statusEl.style.display = 'block'; }
        // Mark appropriate step as failed visually
        const curStep = (window._enrollmentState && typeof window._enrollmentState.step === 'number') ? window._enrollmentState.step : 0;
        if(curStep < 1){
          const s1 = document.getElementById('step1'); const s1i = document.getElementById('step1-icon');
          if(s1) { s1.style.background = 'linear-gradient(135deg, rgba(139, 0, 0, 0.15), rgba(75, 0, 0, 0.15))'; s1.style.borderLeftColor = '#8b0000'; s1.style.boxShadow = '0 4px 12px rgba(139,0,0,0.2)'; }
          if(s1i) s1i.textContent = '❌';
        } else {
          const s2 = document.getElementById('step2'); const s2i = document.getElementById('step2-icon');
          if(s2) { s2.style.background = 'linear-gradient(135deg, rgba(139, 0, 0, 0.15), rgba(75, 0, 0, 0.15))'; s2.style.borderLeftColor = '#8b0000'; s2.style.boxShadow = '0 4px 12px rgba(139,0,0,0.2)'; }
          if(s2i) s2i.textContent = '❌';
        }
      } else {
        updateConfirmationModal('❌ Error en el enrolamiento', `<div style="color:#8b0000; padding:8px;">${(result.error || 'Error desconocido')}</div>`);
      }
    }catch(e){
      alert('❌ Error en el enrolamiento: ' + (result && (result.error || result.message) ? (result.error || result.message) : 'Error desconocido'));
    }
  };
  
  // Enviar comando al backend (sin bloquear la UI)
  try{
    publishCommand('enroll', { 
      id: data.id, 
      nombre: data.nombre, 
      area: data.area, 
      puesto: data.puesto, 
      con_credencial: data.con_credencial 
    });
  }catch(e){
    console.warn('publishCommand error (ignorado):', e);
  }
  
  // Fallback: si no hay respuesta en 120 segundos, mostrar error
  const enrollmentTimeout = setTimeout(() => {
    if(window._enrollmentState && window._enrollmentState.step < 2) {
      console.warn('⏱️ Timeout de enrollment: el backend tardó demasiado');
      try{
        updateConfirmationModal('⚠️ Timeout de enrolamiento', '<div>El enrolamiento tomó demasiado tiempo. Verifique la conexión del ESP32 y el blockchain. El modal permanecerá abierto para revisión.</div>');
      }catch(e){
        alert('⚠️ Timeout: El enrolamiento tomó demasiado tiempo. Verifique la conexión.');
      }
      // No cerrar automáticamente; el usuario puede cancelar manualmente.
    }
  }, 120000);
  
  // Guardar el ID del timeout para poder cancelarlo cuando se complete exitosamente
  window._enrollmentTimeout = enrollmentTimeout;
}

function closeModal(){ const m=document.getElementById('modal'); if(m) m.style.display='none'; }

function showFormModal(title, fields, onConfirm){
  const html = ['<form id="_modal_form">'];
  fields.forEach(f=>{
    const req = f.required? 'required' : '';
    const attr = f.type==='number' ? `min="${f.min||1}" max="${f.max||99999}"` : '';
    html.push(`<label style="display:block;margin:6px 0"><div style="font-weight:600">${f.label}</div><input name="${f.name}" type="${f.type||'text'}" ${attr} ${req} style="width:100%" value="${f.default||''}"></label>`);
  });
  html.push('</form>');
  showModal(title, html.join(''), ()=>{
    const form = document.getElementById('_modal_form'); if(!form) return;
    const data = {};
    fields.forEach(f=>{
      const val = form.elements[f.name] && form.elements[f.name].value;
      if(val===undefined) return;
      if(f.type==='number'){
        const n = parseInt(val);
        if(!isNaN(n)) data[f.name]=n;
      } else {
        if(val !== '') data[f.name]=val;
      }
    });
    onConfirm && onConfirm(data);
  });
}

function showDeletionProgress(data) {
  // Iniciar progreso de eliminación - 3 pasos
  const progressContent = `
    <div style="display:grid; gap:14px;">
      <div id="delete-step1" style="padding:14px 16px; background:linear-gradient(135deg, rgba(196, 30, 58, 0.1), rgba(139, 0, 0, 0.1)); border-radius:8px; border-left:4px solid #c41e3a; transition:all 0.3s ease; box-shadow:0 2px 8px rgba(196, 30, 58, 0.1); display:flex; align-items:center; gap:12px;">
        <span id="delete-step1-icon" style="font-size:1.3em;">⏳</span> <div style="flex:1;"><b>Paso 1:</b> Eliminando huella del ESP32</div>
      </div>
      <div id="delete-step2" style="padding:14px 16px; background:#f5f5f5; border-radius:8px; border-left:4px solid #333333; opacity:0.5; transition:all 0.3s ease; display:flex; align-items:center; gap:12px;">
        <span id="delete-step2-icon" style="font-size:1.3em;">⏳</span> <div style="flex:1;"><b>Paso 2:</b> Eliminando del blockchain</div>
      </div>
      <div id="delete-step3" style="padding:14px 16px; background:#f5f5f5; border-radius:8px; border-left:4px solid #333333; opacity:0.5; transition:all 0.3s ease; display:flex; align-items:center; gap:12px;">
        <span id="delete-step3-icon" style="font-size:1.3em;">⏳</span> <div style="flex:1;"><b>Paso 3:</b> Limpiando archivos locales</div>
      </div>
      <button id="btn-cancel-deletion" style="padding:12px 16px; background:linear-gradient(135deg, #8b0000, #600000); color:white; border:none; border-radius:6px; cursor:pointer; font-weight:600; margin-top:8px; transition:all 0.3s ease; box-shadow:0 2px 8px rgba(139, 0, 0, 0.3);">
        ❌ Cancelar eliminación
      </button>
    </div>
  `;
  
  showConfirmationModal('🗑️ Progreso de Eliminación de Usuario', progressContent);
  
  // Agregar evento al botón de cancelar
  setTimeout(() => {
    const btnCancel = document.getElementById('btn-cancel-deletion');
    if(btnCancel) {
      btnCancel.addEventListener('click', () => {
        if(window._deletionTimeout) {
          clearTimeout(window._deletionTimeout);
          window._deletionTimeout = null;
        }
        closeConfirmationModal();
        alert('⚠️ Eliminación cancelada');
      });
      btnCancel.addEventListener('mouseenter', (e) => {
        e.target.style.transform = 'translateY(-2px)';
      });
      btnCancel.addEventListener('mouseleave', (e) => {
        e.target.style.transform = 'translateY(0)';
      });
    }
  }, 100);
  
  // Guardar estado de la eliminación
  window._deletionState = {
    step: 0,
    userId: data.id
  };
  
  // Función para avanzar los pasos
  window.advanceDeletionStep = (step) => {
    console.log('Avanzando paso de eliminación', step);
    if(step === 1) {
      document.getElementById('delete-step1').style.background = 'linear-gradient(135deg, rgba(212, 165, 116, 0.15), rgba(196, 152, 77, 0.15))';
      document.getElementById('delete-step1').style.borderLeftColor = '#d4a574';
      document.getElementById('delete-step1').style.boxShadow = '0 4px 12px rgba(212, 165, 116, 0.2)';
      document.getElementById('delete-step1-icon').textContent = '✅';
      document.getElementById('delete-step2').style.opacity = '1';
      document.getElementById('delete-step2').style.background = 'linear-gradient(135deg, rgba(196, 30, 58, 0.1), rgba(139, 0, 0, 0.1))';
      document.getElementById('delete-step2').style.borderLeftColor = '#c41e3a';
      document.getElementById('delete-step2').style.boxShadow = '0 2px 8px rgba(196, 30, 58, 0.2)';
      document.getElementById('delete-step2-icon').textContent = '⏳';
    } else if(step === 2) {
      document.getElementById('delete-step2').style.background = 'linear-gradient(135deg, rgba(212, 165, 116, 0.15), rgba(196, 152, 77, 0.15))';
      document.getElementById('delete-step2').style.borderLeftColor = '#d4a574';
      document.getElementById('delete-step2').style.boxShadow = '0 4px 12px rgba(212, 165, 116, 0.2)';
      document.getElementById('delete-step2-icon').textContent = '✅';
      document.getElementById('delete-step3').style.opacity = '1';
      document.getElementById('delete-step3').style.background = 'linear-gradient(135deg, rgba(196, 30, 58, 0.1), rgba(139, 0, 0, 0.1))';
      document.getElementById('delete-step3').style.borderLeftColor = '#c41e3a';
      document.getElementById('delete-step3').style.boxShadow = '0 2px 8px rgba(196, 30, 58, 0.2)';
      document.getElementById('delete-step3-icon').textContent = '⏳';
    } else if(step === 3) {
      // Cancelar timeout porque se completó exitosamente
      if(window._deletionTimeout) {
        clearTimeout(window._deletionTimeout);
        window._deletionTimeout = null;
      }
      document.getElementById('delete-step3').style.background = 'linear-gradient(135deg, rgba(76, 175, 80, 0.15), rgba(56, 142, 60, 0.15))';
      document.getElementById('delete-step3').style.borderLeftColor = '#4caf50';
      document.getElementById('delete-step3').style.boxShadow = '0 4px 12px rgba(76, 175, 80, 0.2)';
      document.getElementById('delete-step3-icon').textContent = '✅';
      // Auto-cerrar en 2 segundos cuando termine
      setTimeout(() => closeConfirmationModal(), 7000);
    }
    window._deletionState.step = step;
  };
  
  // Función para completar eliminación
  window.completeDeletion = (result) => {
    console.log('✅ Eliminación completada:', result);
    if(window._deletionTimeout) {
      clearTimeout(window._deletionTimeout);
      window._deletionTimeout = null;
    }
  };
  
  // Función para manejar error de eliminación
  window.failDeletion = (result) => {
    console.error('❌ Error en eliminación:', result);
    if(window._deletionTimeout) {
      clearTimeout(window._deletionTimeout);
      window._deletionTimeout = null;
    }
    // Marcar con error el paso donde falló
    if(window._deletionState.step === 0) {
      document.getElementById('delete-step1').style.background = 'linear-gradient(135deg, rgba(139, 0, 0, 0.15), rgba(75, 0, 0, 0.15))';
      document.getElementById('delete-step1').style.borderLeftColor = '#8b0000';
      document.getElementById('delete-step1').style.boxShadow = '0 4px 12px rgba(139, 0, 0, 0.2)';
      document.getElementById('delete-step1-icon').textContent = '❌';
    } else if(window._deletionState.step === 1) {
      document.getElementById('delete-step2').style.background = 'linear-gradient(135deg, rgba(139, 0, 0, 0.15), rgba(75, 0, 0, 0.15))';
      document.getElementById('delete-step2').style.borderLeftColor = '#8b0000';
      document.getElementById('delete-step2').style.boxShadow = '0 4px 12px rgba(139, 0, 0, 0.2)';
      document.getElementById('delete-step2-icon').textContent = '❌';
    } else if(window._deletionState.step === 2) {
      document.getElementById('delete-step3').style.background = '#ffcdd2';
      document.getElementById('delete-step3').style.borderLeftColor = '#f44336';
      document.getElementById('delete-step3-icon').textContent = '❌';
    }
    // Mostrar error en el modal y dejar abierto para cierre manual
    try{
      updateConfirmationModal('❌ Error en la eliminación', `<div style="color:#8b0000; padding:8px;">${(result.error || 'Error desconocido')}</div>`);
    }catch(e){
      alert('❌ Error en la eliminación: ' + (result.error || 'Error desconocido'));
    }
  };
  
  // Enviar comando al backend
  try{
    publishCommand('delete', { id: data.id });
  }catch(e){
    console.warn('publishCommand error (ignorado):', e);
  }
  
  // Fallback: si no hay respuesta en 120 segundos, mostrar error
  const deletionTimeout = setTimeout(() => {
    if(window._deletionState && window._deletionState.step < 3) {
      console.warn('⏱️ Timeout de eliminación: el backend tardó demasiado');
      try{
        updateConfirmationModal('⚠️ Timeout de eliminación', '<div>La eliminación tomó demasiado tiempo. Verifique la conexión del ESP32 y el blockchain. El modal permanecerá abierto para revisión.</div>');
      }catch(e){
        alert('⚠️ Timeout: La eliminación tomó demasiado tiempo. Verifique la conexión.');
      }
      // No cerrar automáticamente; el usuario puede cancelar manualmente.
    }
  }, 120000);
  
  // Guardar el ID del timeout para poder cancelarlo cuando se complete exitosamente
  window._deletionTimeout = deletionTimeout;
}

document.addEventListener('DOMContentLoaded', ()=>{
  const b=document.getElementById('broker'); if(b) b.value = b.value || 'ws://broker.hivemq.com:8000/mqtt';
  STATE.history = [];
  renderHistory();

  const cb=document.getElementById('connectBtn'); if(cb) cb.addEventListener('click', ()=> connectMqtt(document.getElementById('broker').value));

  const downloadBtn = document.getElementById('downloadHistoryBtn');
  const downloadFormat = document.getElementById('downloadFormat');
  if(downloadBtn && downloadFormat){
    downloadBtn.addEventListener('click', ()=>{
      const fmt = (downloadFormat.value||'json').toLowerCase();
      const url = '/api/history/download' + (fmt? ('?format='+encodeURIComponent(fmt)) : '');
      window.open(url, '_blank');
    });
  }

  // -------- Fetch blockchain history on load and refresh periodically --------
  let _chainIntervalId = null;

  async function fetchChainHistory(){
    try{
      console.log('Fetching chain history...');
      const resp = await fetch('/api/history/chain?format=json');
      if(!resp.ok){ console.warn('fetchChainHistory failed', resp.status); return; }
      const arr = await resp.json();
      // Normalize arr to STATE.history shape if needed
      if(Array.isArray(arr)){
        // simple normalization: map known keys
        const mapped = arr.map(e=>{
          // Detect action based on available fields
          let action = 'evento';
          if(e.es_denegado){ 
            action = 'Acceso denegado: ' + (e.razon || 'motivo desconocido');
          } else if(e.timestamp_apertura && e.timestamp_cierre){
            // This is an access event with open/close times
            action = e.credencial_valida ? 'Acceso concedido' : 'Acceso sin credencial';
          } else if(e.event === 'candado_abierto' || e.event === 'exo_released'){
            action = 'Exoesqueleto liberado';
          } else if(e.event === 'candado_cerrado' || e.event === 'exo_secured'){
            action = 'Exoesqueleto asegurado';
          } else if(e.action){
            action = e.action;
          } else if(e.event){
            action = e.event;
          }
          
          return {
            timestamp: e.timestamp || e.timestamp_apertura || e.recorded_at || e.ts || 0,
            name: e.nombre || e.name || e.usuario_nombre || '-',
            id: e.user_id === 0 ? e.user_id : (e.user_id || e.user || e.id || null),
            action: action,
            duration: e.tiempo_abierto || e.duration || e.tiempo || null
          };
        });
        STATE.history = mapped.sort((a,b)=> (b.timestamp||0) - (a.timestamp||0));
        renderHistory();
        console.log('Chain history loaded:', STATE.history.length, 'events');
      }
    }catch(e){ console.warn('fetchChainHistory error', e); }
  }

  function startChainAutoRefresh(){
    stopChainAutoRefresh();
    _chainIntervalId = setInterval(fetchChainHistory, 10000); // refresh every 10 seconds
    // fetch immediately
    fetchChainHistory();
  }

  function stopChainAutoRefresh(){ if(_chainIntervalId){ clearInterval(_chainIntervalId); _chainIntervalId = null; } }

  // Auto-start chain history fetching
  startChainAutoRefresh();


  // Upload functionality removed per user request

  async function handleMenuAction(action){
    console.log('handleMenuAction called with action=', action);
    if(!action) return;
    try{
      if(action === 'enroll'){
        console.log('handleMenuAction: enrolling - default to sin credencial');
        
        // Por defecto: SIN credencial (nombre, área, puesto)
        const enrollForm = `<form id="_enroll_form" style="display:grid; gap:12px;">
          <div>
            <label style="display:block; font-weight:600; margin-bottom:4px;">Nombre completo *</label>
            <input name="nombre" type="text" required style="width:100%; padding:8px; border:1px solid #ccc; border-radius:4px; box-sizing:border-box;">
          </div>
          <div>
            <label style="display:block; font-weight:600; margin-bottom:4px;">Área *</label>
            <input name="area" type="text" required style="width:100%; padding:8px; border:1px solid #ccc; border-radius:4px; box-sizing:border-box;">
          </div>
          <div>
            <label style="display:block; font-weight:600; margin-bottom:4px;">Puesto *</label>
            <input name="puesto" type="text" required style="width:100%; padding:8px; border:1px solid #ccc; border-radius:4px; box-sizing:border-box;">
          </div>
          <div>
            <label style="display:block; font-weight:600; margin-bottom:4px; color:#666;">ID de usuario (1-127) — automático si dejás vacío</label>
            <input name="id" type="number" min="1" max="127" style="width:100%; padding:8px; border:1px solid #ccc; border-radius:4px; box-sizing:border-box;">
          </div>
        </form>`;
        
        showModal('Registrar Nuevo Usuario', enrollForm, async () => {
          const form = document.getElementById('_enroll_form');
          if(!form) return;
          
          const nombre = form.elements['nombre'].value.trim();
          const area = form.elements['area'].value.trim();
          const puesto = form.elements['puesto'].value.trim();
          const userId = form.elements['id'].value ? parseInt(form.elements['id'].value) : null;
          
          if(!nombre || !area || !puesto) {
            alert('❌ Todos los campos (Nombre, Área, Puesto) son obligatorios');
            return;
          }
          
          closeModal();
          showEnrollmentProgress({
            nombre: nombre,
            area: area,
            puesto: puesto,
            id: userId,
            con_credencial: false
          });
        });
      } else if(action === 'delete'){
        showFormModal('Eliminar usuario', [ { name:'id', label:'ID de usuario a eliminar (1-127)', type:'number', required:true, min:1, max:127 } ], (data)=>{ 
          closeModal();
          showDeletionProgress({
            id: data.id
          });
        });

      } else if(action === 'consult'){
        showFormModal('Consultar usuario', [ { name:'id', label:'ID de usuario (1-127)', type:'number', required:true, min:1, max:127 } ], async (data)=>{
          try{ const resp = await fetch('/api/user?id=' + encodeURIComponent(data.id)); if(!resp.ok){ const txt = await resp.text().catch(()=>''); showModal('Error', `<pre>Error consultando usuario:\n${resp.status} ${txt}</pre>`); return; } const j = await resp.json(); const content = [`<div style="line-height:1.4">`, `<b>ID:</b> ${j.device_id || data.id}`, `<br><b>Nombre:</b> ${j.nombre || '-'}`, `<br><b>Área:</b> ${j.area || '-'}`, `<br><b>Puesto:</b> ${j.puesto || '-'}`, `<br><b>Fingerprint:</b> ${j.idFingerprint || '-'}`, `<br><b>Fecha de registro:</b> ${j.fechaRegistro? new Date(j.fechaRegistro*1000).toLocaleString() : '-'}`, `</div>`].join(''); showModal('Información del usuario', content); }catch(e){ showModal('Error', `<pre>${String(e)}</pre>`); }
        });

      } else if(action === 'list-users'){
        try{ const resp = await fetch('/api/users'); if(!resp.ok){ const txt = await resp.text().catch(()=>''); showModal('Error', `<pre>Error listando usuarios:\n${resp.status} ${txt}</pre>`); return; } const arr = await resp.json(); let rows = ['<div style="max-height:60vh; overflow:auto"><table style="width:100%; border-collapse:collapse">', '<thead><tr><th style="text-align:left">ID</th><th style="text-align:left">Nombre</th><th style="text-align:left">Área</th><th style="text-align:left">Puesto</th></tr></thead><tbody>']; arr.forEach(u=>{ rows.push(`<tr><td>${u.user_id || u.id || u.device_id || ''}</td><td>${u.nombre||''}</td><td>${u.area||''}</td><td>${u.puesto||''}</td></tr>`); }); rows.push('</tbody></table></div>'); showModal('Usuarios registrados', rows.join('')); }catch(e){ showModal('Error', `<pre>${String(e)}</pre>`); }

      } else if(action === 'show-credential'){
        showFormModal('Mostrar detalles de credencial', [
          { name:'uid', label:'UID de credencial', type:'text', required:true }
        ], async (data)=>{
          try{
            const resp = await fetch('/api/credentials/show?uid=' + encodeURIComponent(data.uid));
            if(!resp.ok){ const txt = await resp.text().catch(()=>''); showModal('Error', `<pre>Error obteniendo credencial:\n${resp.status} ${txt}</pre>`); return; }
            const j = await resp.json();
            if(!j.success){
              showModal('Error', `<pre>${j.error || 'Unknown error'}</pre>`);
              return;
            }
            const details = j.details || {};
            const content = ['<div style="line-height:1.6; font-family:monospace; max-height:70vh; overflow:auto"><pre>' + JSON.stringify(details, null, 2) + '</pre></div>'].join('');
            showModal('Detalles de Credencial', content);
          }catch(e){ showModal('Error', `<pre>${String(e)}</pre>`); }
        });

      } else if(action === 'list-credentials'){
        try{
          const resp = await fetch('/api/credentials/list');
          if(!resp.ok){ const txt = await resp.text().catch(()=>''); showModal('Error', `<pre>Error listando credenciales:\n${resp.status} ${txt}</pre>`); return; }
          const j = await resp.json();
          if(!j.success){
            showModal('Error', `<pre>${j.error || 'Unknown error'}</pre>`);
            return;
          }
          const credentials = j.credentials || [];
          let html = '<div style="max-height:70vh; overflow:auto"><table style="width:100%; border-collapse:collapse">';
          html += '<thead><tr style="background:#f0f0f0"><th style="text-align:left; padding:8px; border:1px solid #ddd">UID</th><th style="text-align:left; padding:8px; border:1px solid #ddd">Propietario</th><th style="text-align:left; padding:8px; border:1px solid #ddd">Tipo</th><th style="text-align:left; padding:8px; border:1px solid #ddd">Estado</th></tr></thead><tbody>';
          if(Array.isArray(credentials)){
            credentials.forEach(c=>{
              const uid = c.uid || c.id || '-';
              const owner = c.nombre || c.owner || c.propietario || c.owner_name || '-';
              const type = c.type || c.tipo || c.tipo_credencial || '-';
              const status = c.status || c.estado || c.estado_credencial || '-';
              html += `<tr><td style="padding:8px; border:1px solid #ddd">${uid}</td><td style="padding:8px; border:1px solid #ddd">${owner}</td><td style="padding:8px; border:1px solid #ddd">${type}</td><td style="padding:8px; border:1px solid #ddd">${status}</td></tr>`;
            });
          }
          html += '</tbody></table></div>';
          showModal('Listado de Credenciales', html);
        }catch(e){ showModal('Error', `<pre>${String(e)}</pre>`); }

      } else if(action === 'show-qr'){
        showFormModal('Mostrar QR de credencial', [
          { name:'uid', label:'UID de credencial', type:'text', required:true }
        ], async (data)=>{
          try{
            const resp = await fetch('/api/credentials/qr?uid=' + encodeURIComponent(data.uid));
            if(!resp.ok){ const txt = await resp.text().catch(()=>''); showModal('Error', `<pre>Error obteniendo QR:\n${resp.status} ${txt}</pre>`); return; }
            const j = await resp.json();
            if(!j.success){
              showModal('Error', `<pre>${j.error || 'Unknown error'}</pre>`);
              return;
            }
            const b64 = j.image_base64;
            const imageType = j.image_type || 'image/png';
            const html = `<div style="text-align:center; padding:20px;"><img src="data:${imageType};base64,${b64}" style="max-width:400px; max-height:400px; border:2px solid #333; padding:10px; background:white;"/><p style="margin-top:16px; color:#666; font-size:0.9em;">UID: ${j.uid}</p></div>`;
            showModal('Código QR - UID: ' + j.uid, html);
          }catch(e){ showModal('Error', `<pre>${String(e)}</pre>`); }
        });

      } else {
        publishCommand(action);
      }
    }catch(e){ showEvent('❌ Error al ejecutar acción',{error:e.message}); }
  }

  window.handleMenuAction = handleMenuAction;
  document.querySelectorAll('.menu-btn').forEach(btn=>{ btn.addEventListener('click', ()=>{ handleMenuAction(btn.dataset.action); }); });

  // -------- Transaction Costs --------
  let _costsIntervalId = null;
  const STATE_COSTS = { transactions: [], resumen: {} };

  function renderCosts(){
    const t = document.getElementById('costs-body');
    if(!t) return;
    t.innerHTML = '';
    STATE_COSTS.transactions.forEach(tx=>{
      const tr = document.createElement('tr');
      
      // Parse timestamp
      let ts_str = tx.timestamp || '-';
      try {
        if(typeof tx.timestamp === 'number'){
          ts_str = new Date(tx.timestamp * 1000).toLocaleString();
        } else if(typeof tx.timestamp === 'string' && tx.timestamp.includes('T')){
          // ISO format like "2025-12-02T13:03:12.519488"
          ts_str = new Date(tx.timestamp).toLocaleString();
        }
      }catch(e){}
      
      const tdTime = document.createElement('td');
      tdTime.textContent = ts_str;
      
      const tdDesc = document.createElement('td');
      tdDesc.textContent = tx.descripcion || tx.description || '-';
      tdDesc.style.maxWidth = '300px';
      tdDesc.style.overflow = 'hidden';
      tdDesc.style.textOverflow = 'ellipsis';
      
      const tdEth = document.createElement('td');
      tdEth.textContent = (tx.costo_eth || 0).toExponential(2);
      
      const tdUsd = document.createElement('td');
      tdUsd.textContent = '$' + (tx.costo_usd || 0).toFixed(6);
      
      const tdMxn = document.createElement('td');
      tdMxn.textContent = '$' + (tx.costo_mxn || 0).toFixed(4);
      
      const tdTx = document.createElement('td');
      const hash = tx.tx_hash || '-';
      tdTx.textContent = hash.length > 16 ? hash.substring(0, 16) + '...' : hash;
      tdTx.title = hash;
      
      [tdTime, tdDesc, tdEth, tdUsd, tdMxn, tdTx].forEach(x=>tr.appendChild(x));
      t.appendChild(tr);
    });
  }

  function renderCostsSummary(){
    const ethEl = document.getElementById('summary-eth');
    const usdEl = document.getElementById('summary-usd');
    const mxnEl = document.getElementById('summary-mxn');
    
    if(!STATE_COSTS.resumen) return;
    const r = STATE_COSTS.resumen;
    
    if(ethEl) ethEl.textContent = `${((r.total_eth || 0)).toExponential(2)} Ξ`;
    if(usdEl) usdEl.textContent = `$${(r.total_usd || 0).toFixed(2)}`;
    if(mxnEl) mxnEl.textContent = `$${(r.total_mxn || 0).toFixed(2)}`;
  }

  async function fetchCosts(){
    try{
      console.log('Fetching transaction costs...');
      const resp = await fetch('/api/transaction-costs');
      if(!resp.ok){ console.warn('fetchCosts failed', resp.status); return; }
      const data = await resp.json();
      if(data.success){
        STATE_COSTS.transactions = (data.transacciones || []).sort((a,b)=>{
          const ta = new Date(a.timestamp).getTime();
          const tb = new Date(b.timestamp).getTime();
          return tb - ta;
        });
        STATE_COSTS.resumen = data.resumen || {};
        renderCosts();
        renderCostsSummary();
        console.log('Costs loaded:', STATE_COSTS.transactions.length, 'transactions');
      }
    }catch(e){ console.warn('fetchCosts error', e); }
  }

  function startCostsAutoRefresh(){
    stopCostsAutoRefresh();
    _costsIntervalId = setInterval(fetchCosts, 3000); // refresh every 3 seconds
    fetchCosts();
  }

  function stopCostsAutoRefresh(){ if(_costsIntervalId){ clearInterval(_costsIntervalId); _costsIntervalId = null; } }

  // Auto-start costs refresh (always on, no toggle)
  startCostsAutoRefresh();

  // Descargar costos como CSV
  const downloadCostsBtn = document.getElementById('downloadCostsBtn');
  if(downloadCostsBtn){
    downloadCostsBtn.addEventListener('click', ()=>{
      if(!STATE_COSTS.transactions || STATE_COSTS.transactions.length === 0){
        alert('No hay transacciones para descargar');
        return;
      }
      
      // Crear CSV
      const headers = ['Fecha/Hora', 'Descripción', 'ETH', 'USD', 'MXN', 'TX Hash'];
      const rows = STATE_COSTS.transactions.map(tx=>{
        let ts_str = tx.timestamp || '-';
        try {
          if(typeof tx.timestamp === 'number'){
            ts_str = new Date(tx.timestamp * 1000).toLocaleString();
          } else if(typeof tx.timestamp === 'string' && tx.timestamp.includes('T')){
            ts_str = new Date(tx.timestamp).toLocaleString();
          }
        }catch(e){}
        
        return [
          '"' + ts_str + '"',
          '"' + (tx.descripcion || tx.description || '-').replace(/"/g, '""') + '"',
          (tx.costo_eth || 0).toExponential(2),
          '$' + (tx.costo_usd || 0).toFixed(6),
          '$' + (tx.costo_mxn || 0).toFixed(4),
          '"' + (tx.tx_hash || '-') + '"'
        ].join(',');
      });
      
      const csv = [headers.join(','), ...rows].join('\n');
      
      // Agregar resumen al final
      if(STATE_COSTS.resumen){
        const r = STATE_COSTS.resumen;
        csv.concat('\n\nRESUMEN\n');
        csv.concat('Total de transacciones,' + (r.cantidad_transacciones || 0) + '\n');
        csv.concat('Total ETH,' + ((r.total_eth || 0)).toExponential(2) + '\n');
        csv.concat('Total USD,' + '$' + (r.total_usd || 0).toFixed(6) + '\n');
        csv.concat('Total MXN,' + '$' + (r.total_mxn || 0).toFixed(4) + '\n');
      }
      
      // Descargar
      const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
      const link = document.createElement('a');
      const url = URL.createObjectURL(blob);
      link.setAttribute('href', url);
      link.setAttribute('download', 'costos_transacciones_' + new Date().toISOString().slice(0,10) + '.csv');
      link.style.visibility = 'hidden';
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
    });
  }

  // Initial load

  try{ connectMqtt(document.getElementById('broker').value); }catch(e){ console.warn('auto connect failed',e); }
});
