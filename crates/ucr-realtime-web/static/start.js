import {mountPersonalBridgesPanel} from "/bridges.js";
import {pickSystemContact,readSelectedVcard,smsDraftHref,PhonebookUnavailable} from "/phonebook.js";
import {friendlyCallError,sharePublicInvite} from "/consumer-actions.js";
// Report a missing generated browser bundle instead of hanging at login.
let media;
try {
  media = await import("/endpoint-media/reference_browser_media_installer.js");
} catch (error) {
  const who = document.getElementById("who");
  if (who) who.textContent = "Вход недоступен: браузерный пакет не установлен.";
  const status = document.getElementById("status");
  if (status) status.textContent = "Не загружен браузерный пакет: " +
    (error instanceof Error ? error.message : String(error));
  throw error;
}
const {
  createUcrBrowserProtectedDeviceVault,
  createUcrFirstPartyHttpHost,
  authenticateUcrFirstPartyDevice,
  registerUcrFirstPartyUser,
  recoverUcrFirstPartyDevice,
  createUcrContactCallJourney,
} = media;

const el = (id) => document.getElementById(id);
// Async work belonging to an old login must never repaint or reauthenticate
// the account after explicit Logout, revocation or a Device switch.
class SessionSuperseded extends Error { constructor(){super("Device session changed during authentication");} }
// Integrity failure of THIS endpoint's MLS state. Only such a failure makes a
// Call "compromised" and offers the explicit new-secure-call recovery; an
// ordinary hangup, reject or timeout never shows that button.
class MlsIntegrityError extends Error {}
const COMPROMISED_CALLS_KEY="ucr.compromised-calls.v1";
function compromisedCalls(){
  try{
    const list=JSON.parse(sessionStorage.getItem(COMPROMISED_CALLS_KEY)||"[]");
    return new Set(Array.isArray(list)?list.filter(x=>typeof x==="string"):[]);
  }catch(_){return new Set();}
}
function markCallCompromised(callId){
  if(typeof callId!=="string")return;
  const list=[...compromisedCalls()].filter(x=>x!==callId).slice(-31);
  list.push(callId);
  try{sessionStorage.setItem(COMPROMISED_CALLS_KEY,JSON.stringify(list));}catch(_){}
}
// Externalized from start.html: the server CSP intentionally forbids inline scripts.
const KEY="petrellink.language.v1";
  const allowed=["ru","en"];
  const query=new URLSearchParams(location.search).get("lang");
  let lang=query && allowed.includes(query) ? query : null;
  if(!lang){try{lang=localStorage.getItem(KEY)}catch(_){}}
  if(!allowed.includes(lang))lang="ru";
  document.documentElement.lang=lang;
  const translations={
    "Общайтесь с близкими":"Stay close, wherever you are",
    "Защищённые аудио- и видеозвонки. Создайте профиль, пригласите знакомого и нажмите «Позвонить».":"Secure audio and video calls. Create a profile, invite someone and call.",
    "Начать общение":"Get started",
    "Первое устройство будет зарегистрировано автоматически.":"Your first device will be registered automatically.",
    "Ваш профиль готов":"Your profile is ready",
    "Добавьте контакт для первого звонка.":"Add a contact to make your first call.",
    "Создать профиль":"Create profile",
    "Вы на связи":"You're connected",
    "Кому позвонить?":"Who would you like to call?",
    "Позвонить":"Audio call",
    "Пригласить друга":"Invite someone",
    "Скопировать ссылку":"Copy invitation link",
    "Настройки контакта":"Contact options",
    "По вашему запросу контакты не найдены.":"No matching contacts.",
    "Контактов пока нет. Пригласите друга с помощью кнопки выше.":"No contacts yet. Invite someone using the button above.",
    "Звонок":"Call",
    "Соединение":"Connecting",
    "Подробнее о соединении":"Connection details",
    "Состояние соединения":"Connection status",
    "Выбрать контакт":"Choose contact",
    "Импорт контакта (.vcf)":"Import contact (.vcf)",
    "Добавить знакомого по приглашению":"Add someone using an invitation",
    "Скопировать приглашение":"Copy invitation",
    "Поделиться приглашением":"Share invitation",
    "Контакты":"Contacts",
    "Добавить":"Add contact",
    "Входящие звонки":"Incoming calls",
    "Текущий вызов":"Current call",
    "Настройки безопасности и восстановление доступа":"Security settings and account recovery",
    "Экран видеозвонка":"Video call",
    "1. Моё устройство":"1. My device",
    "2. Контакт и вызов":"2. Contact",
    "3. Принятие вызова":"3. Accepted",
    "4. Камера и видео":"4. Video",
    "Состояние защиты":"Security status",
    "Отменить / завершить":"End call",
    "Повторить проверку входа":"Retry sign-in",
    "Копировать код":"Copy recovery code",
    "Выйти":"Sign out",
    "Аудиозвонок":"Audio call",
    "Видеозвонок":"Video call",
    "Удалить":"Remove",
    "Отозвать устройство":"Revoke device",
    "Принять":"Answer",
    "Отклонить":"Decline",
    "Контактов пока нет. Пригласите знакомого по ссылке или добавьте его код.":"No contacts yet. Invite someone or add their contact code.",
    "Нет подтверждённых входящих вызовов.":"No verified incoming calls.",
    "Нет активного вызова.":"No active call.",
    "Выберите контакт и нажмите «Видеозвонок».":"Select a contact and choose Video call.",
    "Зарегистрируйте первое доверенное устройство.":"Register your first trusted device.",
    "Вызов завершён. Выберите контакт для нового звонка.":"Call ended. Select a contact to call again.",
    "Новый защищённый звонок":"New secure call",
    "Старый звонок ещё не завершён":"The previous call has not ended yet",
    "Смена устройства во время восстановления":"Device changed during recovery",
    "Восстановленный Call создан, но пользовательская сессия изменилась":"Recovery call created, but your session changed",
    "Создан новый независимый вызов. Ожидаем принятия и новых MLS-ключей.":"A new independent call was created. Waiting for acceptance and fresh MLS keys.",
    "Защищённый канал этого звонка повреждён. Начните новый защищённый звонок.":"This call's secure channel is damaged. Start a new secure call.",
    "Вызов принят. Проверяем криптографический допуск и открываем видеоэкран…":"Call answered. Verifying encrypted-media admission…",
    "Аудиовызов принят. Проверяем криптографический допуск и открываем экран аудиосвязи…":"Audio call answered. Verifying encrypted-media admission…",
    "Видеовызов отправлен. Ожидается принятие вторым участником; камера пока выключена.":"Video call sent. Waiting for the other person; camera is off.",
    "Аудиовызов отправлен. Ожидается принятие вторым участником; микрофон пока выключен.":"Audio call sent. Waiting for the other person; microphone is off.",
    "Соединяем с собеседником…":"Connecting…",
    "Вызов создан. Ожидается реальное принятие другим участником.":"Call created. Waiting for the other person to answer.",
    "Профиль активен. Пригласите знакомого или выберите контакт для звонка.":"Your profile is active. Invite someone or choose a contact to call.",
    "Приглашение скопировано.":"Invitation copied.",
    "Проверяем защищённый вход…":"Checking secure sign-in…",
    "Моё устройство":"My device",
    "Язык интерфейса":"Interface language",
    "Имя":"Name",
    "Код контакта из приглашения":"Contact code from invitation",
    "Войти с доверенного устройства":"Sign in with trusted device",
    "Привязать это устройство":"Link this device",
    "Заменить код восстановления":"Replace recovery code",
    "Диагностика входа и авторизации":"Sign-in and authorization diagnostics",
    "Создание профиля и восстановление":"Profile creation and recovery",
    "Второе устройство и восстановление":"Second device and recovery",
    "Управление устройствами":"Manage devices",
    "Скопировать отчёт":"Copy report",
    "Сохранить JSON":"Save JSON",
    "До подтверждения учётной записи и Device камера и микрофон не включаются.":"Camera and microphone remain off until account and device verification.",
    "Сначала зарегистрируйте устройство. Экран с камерой откроется автоматически после принятия вызова собеседником.":"Register your device first. The camera screen opens after your contact answers.",
    "Проверка готовности браузерного медиашлюза…":"Checking browser media readiness…",
    "Приглашение получено. Укажите, как зовут человека, и нажмите «Добавить». Проверьте его личность через доверенный канал.":"Invitation received. Enter a name and select Add. Verify their identity through a trusted channel.",
    "В этом браузерном варианте входящие проверяются только при открытом приложении. Фоновые мобильные уведомления ещё требуют отдельного провайдера.":"Incoming calls are checked while this page is open. Mobile push notifications are not available yet."
  };
  function localize(value){
    return lang==="en" && typeof value==="string" ? (translations[value] ?? value) : value;
  }
  function applyLanguage(next){
    lang=next;
    const english=next==="en";
    document.documentElement.lang=next;
    // Never replace nested markup, recovery secrets or user-entered values.
    document.querySelectorAll("h1,h2,summary,button,.call-steps span,#pl-onboard p,section > p,section > small,#pl-invite-help,#incoming li,#contacts > li[data-pl-original-text],#video-guide,#status").forEach(el=>{
      if(el.children.length)return;
      if(!el.dataset.plOriginalText)el.dataset.plOriginalText=el.textContent.trim();
      const source=el.dataset.plOriginalText;
      if(translations[source])el.textContent=english?translations[source]:source;
    });
    document.querySelectorAll("[placeholder],[aria-label]").forEach(el=>{
      for(const attribute of ["placeholder","aria-label"]){
        const original="data-pl-original-"+attribute;
        const source=el.getAttribute(original)??el.getAttribute(attribute);
        if(!source||!translations[source])continue;
        el.setAttribute(original,source);
        el.setAttribute(attribute,english?translations[source]:source);
      }
    });
    const label=document.querySelector('label[for="pl-language"]');
    if(label?.firstChild?.nodeType===3)label.firstChild.textContent=english?"Language ":"Язык ";
  }
  function initializeLanguagePicker(){
    const select=document.getElementById("pl-language");
    if(!select)return;
    select.value=lang;
    applyLanguage(lang);
    select.addEventListener("change",()=>{
      const next=select.value;
      if(!allowed.includes(next))return;
      try{localStorage.setItem(KEY,next)}catch(_){}
      applyLanguage(next);
      // Re-render the current canonical Call view; never translate peer IDs.
      showActive();
      // Dynamic call state and administrative diagnostics retain canonical terms.
    });
  }
  // The module awaits a dynamic media import above. DOMContentLoaded may have
  // fired before this code executes; initialize immediately in that case.
  if(document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded",initializeLanguagePicker,{once:true});
  } else {
    initializeLanguagePicker();
  }
const signup=document.getElementById("signup");
 const slot=document.getElementById("pl-signup-slot");
 if(signup&&slot)slot.appendChild(signup);
 const recovery=document.getElementById("recovery-output");
 if(recovery){document.getElementById("pl-onboard").after(recovery);}
 const field=document.getElementById("contact-peer");
 const code=new URLSearchParams(location.search).get("contact");
 if(field&&code&&/^[A-Za-z0-9_.:@-]{1,128}$/.test(code)){
   field.value=code;
   field.setAttribute("data-invited-contact","true");
   document.getElementById("pl-invite-help").hidden=false;
   document.getElementById("pl-add-by-invite").open=true;
 }

const status = el("status");
const vault = createUcrBrowserProtectedDeviceVault();
// r6 field dump 2026-12-10 (phone switched Wi-Fi -> mobile behind a VPN):
// the /start recovery logged begin_media "started" and then nothing - one
// request on a connection that died with the old network never settled,
// and because refresh() awaits beginMedia() (and beginMedia() returns early
// while mlsPreparation is set) the page could never retry. Every canonical
// first-party request is bounded; a timeout is an ordinary retryable
// failure of that step (all MLS steps are journaled/idempotent and CAS-
// fenced by the server). Requests that bring their own signal (long-polls)
// keep it. Nothing about authorization, keys or MLS changes.
const UCR_FIRST_PARTY_REQUEST_TIMEOUT_MS=15000;
function ucrBoundedFetch(input,init){
  if(init&&init.signal)return fetch(input,init);
  if(typeof AbortSignal==="undefined"||typeof AbortSignal.timeout!=="function")return fetch(input,init);
  return fetch(input,{...(init||{}),signal:AbortSignal.timeout(UCR_FIRST_PARTY_REQUEST_TIMEOUT_MS)});
}
const host = createUcrFirstPartyHttpHost(vault, {origin:location.origin,fetchImpl:ucrBoundedFetch});
const calls = createUcrContactCallJourney(host,vault);
let active = null, busy = false, navigating = false, refreshing = false, timer = null;
let knownContacts = [];
// Native Contact Picker is not available on most desktop browsers.
const phonePickerSupported=typeof navigator.contacts?.select==="function";
if(!phonePickerSupported){
 el("pl-pick-phone-contact").hidden=true;
 el("pl-phonebook-help").textContent="На этом устройстве можно пригласить друга ссылкой или выбрать файл одного контакта (.vcf).";
}
let selectedPhone = null,selectedPhoneScope=null;
function resetPhonebook(){
 selectedPhone=null;selectedPhoneScope=null;
 el("pl-phonebook-result").hidden=true;el("pl-phonebook-result").textContent="";
 el("pl-sms-invite").hidden=true;el("pl-vcard-file").value="";
}
function acceptPhoneContact(person) {
 if(!person||!accountScope||!plOwnIdentity)return;
 selectedPhone=person;selectedPhoneScope=accountScope;
 el("pl-phonebook-result").textContent="Выбран "+person.displayName+". Для защищённого звонка необходимо обменяться приглашениями.";
 el("pl-phonebook-result").hidden=false;
 el("contact-name").value=person.displayName;
 el("pl-sms-invite").hidden=!person.phone;
 el("pl-add-by-invite").open=true;
}
el("pl-pick-phone-contact").addEventListener("click",async()=>{
 const scope=accountScope,gen=uiAuthGeneration;
 if(!scope||!plOwnIdentity){message("Сначала создайте профиль.");return;}
 try{
  const person=await pickSystemContact();
  if(scope===accountScope&&gen===uiAuthGeneration&&person)acceptPhoneContact(person);
 }catch(e){
  if(scope!==accountScope||gen!==uiAuthGeneration)return;
  if(e instanceof PhonebookUnavailable){message("Выбор контакта недоступен. Используйте .vcf.");el("pl-vcard-file").click();}
  else if(e?.name!=="AbortError")message("Не удалось выбрать контакт.");
 }
});
el("pl-open-vcard").addEventListener("click",()=>{
 if(!accountScope||!plOwnIdentity){message("Сначала создайте профиль.");return;}
 el("pl-vcard-file").click();
});
el("pl-vcard-file").addEventListener("change",async event=>{
 const input=event.currentTarget,scope=accountScope,gen=uiAuthGeneration;
 try{const file=input.files?.[0];if(!file||!scope||!plOwnIdentity)return;
  const person=await readSelectedVcard(file);
  if(scope===accountScope&&gen===uiAuthGeneration)acceptPhoneContact(person);
 }catch(e){if(scope===accountScope&&gen===uiAuthGeneration)message(e?.message||"Ошибка чтения контакта.");}
 finally{input.value="";}
});
el("pl-sms-invite").addEventListener("click",()=>{
 if(!accountScope||!plOwnIdentity||selectedPhoneScope!==accountScope||!selectedPhone?.phone)return;
 try{
  const href=smsDraftHref(selectedPhone.phone,plInviteUrl(),location.origin);
  const link=document.createElement("a");link.href=href;link.rel="noreferrer";link.click();
 }catch(e){message(e?.message||"Ошибка приглашения.");}
});
el("pl-contacts-filter").addEventListener("input",()=>renderContacts(knownContacts));
let accountScope = null;
// Fence delayed authenticated reads across logout, revoke and same-Identity re-login.
let uiAuthGeneration = 0;
const idempotency = new Map();
const HINT_KEY = "ucr.first-party.last-device.v1";
const ACTIVE_CALL_HINT_KEY = "ucr.first-party.active-call.v1";
const authDiagnostics=[];
let plOwnIdentity=null;
const plBridges=mountPersonalBridgesPanel(document.getElementById("pl-personal-bridges"),{unifiedSection:document.getElementById("pl-unified-conversations")});
function plSetSignedIn(identity){
  const nextIdentity=identity||null;
  if(plOwnIdentity!==nextIdentity){
    resetPhonebook();
    // A manual invite is an account-scoped contact locator. Never show the
    // previous account's link after logout, revocation, or account switching.
    const manual=document.getElementById("pl-invite-manual");
    const field=document.getElementById("pl-invite-manual-url");
    if(manual)manual.hidden=true;
    if(field)field.value="";
  }
  plOwnIdentity=nextIdentity;
  const logged=Boolean(plOwnIdentity);
  document.body?.classList?.toggle("pl-signed-in",logged);
  el("pl-new-user").hidden=logged;
  el("pl-user-cabinet").hidden=!logged;
  el("pl-contacts").hidden=!logged;
  if(!logged){el("pl-incoming").hidden=true;el("pl-current-call").hidden=true;}
  if(logged){
    el("pl-friendly-identity").dataset.plOriginalText="Профиль активен. Пригласите знакомого или выберите контакт для звонка.";
    el("pl-friendly-identity").textContent=localize("Профиль активен. Пригласите знакомого или выберите контакт для звонка.");
    const invited=el("contact-peer").dataset.invitedContact==="true";
    if(invited) {
      el("pl-invite-help").hidden=false;
      el("pl-add-by-invite").open=true;
      // The invite is only a locator, not authority to authenticate its sender.
      el("pl-contacts").scrollIntoView({behavior:"smooth",block:"start"});
      el("contact-name").focus({preventScroll:true});
    }
  }
}
// One fail-closed UI reset for logout, revoked sessions and cross-tab account changes.
// It clears previously authenticated contact, Device, Call and recovery views.
function plClearAuthenticatedView(preserveRecoveryCode=false){
  // A received contact invitation is an untrusted locator, not auth state.
  // Keep it only through the FIRST anonymous onboarding failure; never carry
  // it across logout, revoked Device, or an authenticated account switch.
  const inviteField=el("contact-peer");
  const pendingInvite=!accountScope && !plOwnIdentity &&
    inviteField.dataset.invitedContact==="true" &&
    /^[A-Za-z0-9_.:@-]{1,128}$/.test(inviteField.value)
      ? inviteField.value : null;
  uiAuthGeneration++;
  clearInterval(timer);
  stopIncomingCallWake();
  accountScope=null;
  active=null;
  knownContacts=[];
  resetPhonebook();
  el("pl-contacts-filter").value="";
  idempotency.clear();
  renderContacts([]);
  plBridges.setUcrContacts?.([]);
  renderIncoming([]);
  el("devices").replaceChildren();
  showActive();
  plBridges.reset();
  plSetSignedIn(null);
  el("who").textContent="Нет подтверждённой сессии.";
  el("new-contact").reset();
  if(pendingInvite!==null) inviteField.value=pendingInvite;
  else delete inviteField.dataset.invitedContact;
  el("pl-invite-help").hidden=true;
  // An account signup/recovery may have committed before session issuance.
  // Never destroy the one-time rotated recovery code on a failed first login.
  if(!preserveRecoveryCode){
    el("recovery-output").hidden=true;
    el("recovery-code").value="";
  }
}
function plInviteUrl(){
  if(!plOwnIdentity)return null;
  const url=new URL("/start",location.origin);
  url.searchParams.set("contact",plOwnIdentity);
  return url.href;
}
// An invitation is a public contact locator, not a Device credential or Join
// grant. Keep these user-gesture actions independent of background auth refreshes
// and the call navigation lock: the generic run() gate silently drops clicks.
function plShowInviteForManualCopy(url) {
  let container=el("pl-invite-manual");
  if(!container){
    container=document.createElement("div");
    container.id="pl-invite-manual";
    container.setAttribute("role","group");
    container.setAttribute("aria-label","Ссылка для приглашения");
    const hint=document.createElement("p");
    hint.textContent="Браузер не разрешил автоматическое копирование. Скопируйте ссылку из поля ниже.";
    const field=document.createElement("input");
    field.type="text";field.id="pl-invite-manual-url";field.readOnly=true;
    field.setAttribute("aria-label","Ссылка приглашения для ручного копирования");
    field.style.width="100%";
    container.append(hint,field);
    el("pl-user-cabinet").append(container);
  }
  const field=el("pl-invite-manual-url");
  field.value=url;
  container.hidden=false;
  field.focus();
  field.select();
  message("Выделена ссылка приглашения. Нажмите Ctrl+C, чтобы скопировать её.");
}
// Invitation locators are account-scoped even across OS share-sheet and
// clipboard promises. A logout/account switch must not resurrect a prior link.
function plInviteStillCurrent(url,owner,scope){
  return Boolean(scope&&accountScope===scope&&plOwnIdentity===owner&&plInviteUrl()===url);
}
async function plCopyInvite() {
  const url=plInviteUrl(),owner=plOwnIdentity,scope=accountScope;
  if(!url||!scope){message("Сначала подтвердите профиль, чтобы пригласить контакт.");return;}
  try{
    if(!plInviteStillCurrent(url,owner,scope))return;
    if(!navigator.clipboard?.writeText)throw Error("Clipboard API is unavailable");
    await navigator.clipboard.writeText(url);
    if(plInviteStillCurrent(url,owner,scope))
      message("Приглашение скопировано. Попросите знакомого сверить код с вами.");
  }catch(_){if(plInviteStillCurrent(url,owner,scope))plShowInviteForManualCopy(url);}
}
async function plShareInvite() {
  const url=plInviteUrl(),owner=plOwnIdentity,scope=accountScope;
  if(!url||!scope){message("Сначала подтвердите профиль, чтобы пригласить контакт.");return;}
  try {
    const result=await sharePublicInvite({
      url,origin:location.origin,navigatorLike:navigator,
      copyFallback:async safe=>{
        if(!plInviteStillCurrent(url,owner,scope))return;
        if(!navigator.clipboard?.writeText)throw Error("clipboard unavailable");
        await navigator.clipboard.writeText(safe);
      },
    });
    if(!plInviteStillCurrent(url,owner,scope))return;
    if(result==="shared"||result==="cancelled")return;
    if(result==="copied"){message("Приглашение скопировано.");return;}
  }catch(_){}
  if(plInviteStillCurrent(url,owner,scope))plShowInviteForManualCopy(url);
}
el("pl-copy-invite").addEventListener("click",()=>{void plCopyInvite();});
el("pl-share-invite").addEventListener("click",()=>{void plShareInvite();});
function authHttpCode(error){
  const match=String(error instanceof Error?error.message:"").match(/HTTP (401|403|404|409|429|500|502|503)/);
  return match?Number(match[1]):null;
}
function authFailureCategory(error){
  const code=authHttpCode(error);
  if(code===401)return "HTTP_401_AUTHORITY_REJECTED";
  if(code===403)return "HTTP_403_ACCESS_DENIED";
  if(code===409)return "HTTP_409_STATE_CONFLICT";
  if(code===503)return "HTTP_503_AUTHORITY_UNAVAILABLE";
  const raw=String(error instanceof Error?error.message:error||"");
  if(/wasm|module|import/i.test(raw))return "MEDIA_MODULE_LOAD_FAILURE";
  if(/lock unavailable/i.test(raw))return "MLS_LOCK_UNAVAILABLE";
  if(error&&(error.name==="TimeoutError"||error.name==="AbortError"))return "REQUEST_TIMEOUT";
  if(/media fenced|epoch conflicts|Commit not canonically/i.test(raw))return "MLS_EPOCH_CONFLICT";
  if(/snapshot is missing/i.test(raw))return "MLS_SNAPSHOT_MISSING";
  if(/canonical Call changed during signed Join/i.test(raw))return "JOIN_REVISION_CHANGED";
  if(/recipient has not accepted/i.test(raw))return "CALL_NOT_ACCEPTED";
  return code?"HTTP_"+code:"CLIENT_OR_NETWORK_ERROR";
}
const SESSION_STAGES=new Set([
  "resume_session","device_reauthentication","device_scope_verification",
  "list_devices","list_contacts","incoming_calls","inspect_call",
  "initialization","periodic_refresh","visibility_refresh",
  "mls_prepare","mls_publish_group","mls_publish_offer","mls_commit",
  "mls_welcome","join_grant","begin_media","mls_prestage"
]);
const MLS_PHASES=new Set(["prepare","wait_group","published_group","wait_offer","published_offer",
  "committed","wait_welcome","ready","cancelled","failed","lock_unavailable","prestage","lock_wait"]);
const CALL_STATES=new Set(["inviting","ringing","active","reconnecting","terminated"]);
const CALL_ROLES=new Set(["caller","callee"]);
let sessionCallInfo={callState:null,role:null,mlsPhase:null,grantPresent:false};
function rememberCallInfo(partial){
  if(!partial)return;
  if(partial.callState&&CALL_STATES.has(partial.callState))sessionCallInfo.callState=partial.callState;
  if(partial.role&&CALL_ROLES.has(partial.role))sessionCallInfo.role=partial.role;
  if(partial.mlsPhase&&MLS_PHASES.has(partial.mlsPhase))sessionCallInfo.mlsPhase=partial.mlsPhase;
  if(typeof partial.grantPresent==="boolean")sessionCallInfo.grantPresent=partial.grantPresent;
}
function callRoleOf(snapshot){
  if(!snapshot||!snapshot.call)return null;
  if(snapshot.identity===snapshot.call.callerIdentityId)return "caller";
  if(snapshot.identity===snapshot.call.calleeIdentityId)return "callee";
  return null;
}
function authDiagnostic(stage,outcome,error,extra){
  if(!SESSION_STAGES.has(stage))return;
  const event={timestamp:new Date().toISOString(),stage,outcome,
    reason:error?authFailureCategory(error):null,httpStatus:error?authHttpCode(error):null};
  if(extra){
    if(extra.callState&&CALL_STATES.has(extra.callState))event.callState=extra.callState;
    if(extra.role&&CALL_ROLES.has(extra.role))event.role=extra.role;
    if(extra.mlsPhase&&MLS_PHASES.has(extra.mlsPhase))event.mlsPhase=extra.mlsPhase;
    if(typeof extra.grantPresent==="boolean")event.grantPresent=extra.grantPresent;
    rememberCallInfo(extra);
  }
  authDiagnostics.push(event);
  if(authDiagnostics.length>60)authDiagnostics.shift();
  authRenderDiagnostics();
}
function readPersistedMediaDiagnostics(){
  try{
    const raw=JSON.parse(sessionStorage.getItem("ucrSessionMediaDiagnostics")||"null");
    if(!raw||typeof raw!=="object")return null;
    const ice=raw.ice&&typeof raw.ice==="object"?{
      connectionState:typeof raw.ice.connectionState==="string"?raw.ice.connectionState:null,
      iceConnectionState:typeof raw.ice.iceConnectionState==="string"?raw.ice.iceConnectionState:null,
      iceGatheringState:typeof raw.ice.iceGatheringState==="string"?raw.ice.iceGatheringState:null,
      sdpComplete:raw.ice.sdpComplete===true,
      iceServerKinds:typeof raw.ice.iceServerKinds==="string"?raw.ice.iceServerKinds:null,
      localCandidateType:typeof raw.ice.localCandidateType==="string"?raw.ice.localCandidateType:null,
      remoteCandidateType:typeof raw.ice.remoteCandidateType==="string"?raw.ice.remoteCandidateType:null
    }:null;
    return {schema:raw.schema==="ucr-local-diagnostics-v1"?"ucr-local-diagnostics-v1":null,
      grantPresent:raw.grantPresent===true,webrtc:typeof raw.webrtc==="string"?raw.webrtc:null,
      lastLiveWebrtc:typeof raw.lastLiveWebrtc==="string"?raw.lastLiveWebrtc:null,
      capturedAt:typeof raw.capturedAt==="string"?raw.capturedAt:null,
      endedAt:typeof raw.endedAt==="string"?raw.endedAt:null,ice};
  }catch{return null;}
}
function authRenderDiagnostics(){
  const panel=el("auth-diagnostics-report");
  if(!panel)return;
  panel.textContent=JSON.stringify({
    schema:"ucr-session-diagnostics-v2",authSchema:"ucr-auth-diagnostics-v1",
    generatedAt:new Date().toISOString(),
    call:{state:sessionCallInfo.callState,role:sessionCallInfo.role,
      mlsPhase:sessionCallInfo.mlsPhase,grantPresent:sessionCallInfo.grantPresent===true},
    media:readPersistedMediaDiagnostics(),events:authDiagnostics
  },null,2);
}
function mlsHint(error){
  const code=authHttpCode(error),category=authFailureCategory(error);
  if(code===403)return "Криптографический допуск отклонён (403). Повторяем с актуальной ревизией звонка…";
  if(category==="MEDIA_MODULE_LOAD_FAILURE")return "Не загрузился модуль защищённой медиа. Повторяем попытку…";
  if(category==="MLS_LOCK_UNAVAILABLE")return "Недоступна блокировка MLS в этом браузере. Оставьте звонок в одной вкладке.";
  if(category==="MLS_EPOCH_CONFLICT")return "Конфликт эпохи MLS. Завершите звонок и начните новый, не переиспользуя старую группу.";
  if(category==="MLS_SNAPSHOT_MISSING")return "Локальный снимок MLS недоступен. Повторяем подготовку…";
  if(category==="CLIENT_OR_NETWORK_ERROR")return "Сеть или клиент прервали подготовку медиа. Звонок не сброшен, повторяем…";
  return "Ошибка криптографического допуска. Повторяем без сброса вызова…";
}
el("auth-diagnostics-copy").addEventListener("click",async()=>{
  try{await navigator.clipboard.writeText(el("auth-diagnostics-report").textContent);}
  catch{message("Буфер обмена недоступен. Используйте «Сохранить JSON».");}
});
el("auth-diagnostics-save").addEventListener("click",()=>{
  const blob=new Blob([el("auth-diagnostics-report").textContent],{type:"application/json"});
  const url=URL.createObjectURL(blob);const link=document.createElement("a");
  link.href=url;link.download="ucr-auth-diagnostics.json";link.click();
  setTimeout(()=>URL.revokeObjectURL(url),1000);
});
authRenderDiagnostics();
// Diagnostics are local to the authenticated Device scope; neither a
// locator nor an archived report provides Call or media authority.
async function localCallDiagnosticKeys(){
  const scope=accountScope;
  if(!scope)return [];
  const digest=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(scope));
  if(scope!==accountScope)return [];
  const prefix="ucr.call-diagnostics.v1:"+Array.from(new Uint8Array(digest),x=>x.toString(16).padStart(2,"0")).join("")+":";
  return Object.keys(localStorage).filter(key=>key.startsWith(prefix));
}
el("call-history-open").addEventListener("click",async()=>{
  const scope=accountScope,select=el("call-history-select");
  select.replaceChildren();
  try{
    const keys=await localCallDiagnosticKeys();
    if(scope!==accountScope)return;
    const entries=keys.flatMap(key=>{
      try{const item=JSON.parse(localStorage.getItem(key));return item?.schema==="ucr-call-history-v1"?[{key,item}]:[];}catch{return [];}
    }).sort((a,b)=>String(b.item.updatedAt).localeCompare(String(a.item.updatedAt)));
    for(const {key,item} of entries){
      const option=document.createElement("option");
      option.value=key;option.textContent=new Date(item.startedAt).toLocaleString()+" — "+item.attempts.length+" медиасессий";
      select.append(option);
    }
    message(entries.length?"Выберите звонок для выгрузки диагностики.":"Сохранённых звонков нет.");
  }catch{message("Локальная история недоступна.");}
});
el("call-history-save").addEventListener("click",async()=>{
  const scope=accountScope,key=el("call-history-select").value;
  try{
    const keys=await localCallDiagnosticKeys();
    if(scope!==accountScope||!keys.includes(key))return;
    const raw=localStorage.getItem(key);
    if(!raw)return;
    const url=URL.createObjectURL(new Blob([raw],{type:"application/json"}));
    const link=document.createElement("a");link.href=url;link.download="ucr-call-history.json";link.click();
    setTimeout(()=>URL.revokeObjectURL(url),1000);
  }catch{message("Не удалось выгрузить историю.");}
});
el("call-history-clear").addEventListener("click",async()=>{
  if(!window.confirm("Удалить сохранённую диагностику звонков этого устройства?"))return;
  const scope=accountScope;
  try{
    const keys=await localCallDiagnosticKeys();
    if(scope!==accountScope)return;
    for(const key of keys)localStorage.removeItem(key);
    el("call-history-select").replaceChildren();
    message("Локальная история диагностики удалена.");
  }catch{message("Не удалось удалить историю.");}
});
async function authTrace(stage,operation){
  try{const result=await operation();authDiagnostic(stage,"ok");return result;}
  catch(error){authDiagnostic(stage,"failed",error);throw error;}
}

// A convenience hint only: never a login credential, authorization grant,
// private Device signer, recovery code or second Identity database.
function rememberBinding(binding) {
  const publicHint={
    tenantId:binding.tenantId,namespaceId:binding.namespaceId,
    participantId:binding.participantId,deviceId:binding.deviceId,
  };
  try {localStorage.setItem(HINT_KEY,JSON.stringify(publicHint));} catch {}
}
function forgetBinding() {
  try {localStorage.removeItem(HINT_KEY);} catch {}
}
function lastBinding() {
  try {
    const hint=JSON.parse(localStorage.getItem(HINT_KEY)??"null");
    if(!hint||typeof hint!=="object"||
        !["tenantId","participantId","deviceId"].every(
          key=>typeof hint[key]==="string"&&hint[key].length>0&&hint[key].length<=120) ||
        !(hint.namespaceId===null||
          (typeof hint.namespaceId==="string"&&hint.namespaceId.length>0))){
      return null;
    }
    return hint;
  } catch {return null;}
}
// Keep the public identity fields visible for an existing trusted Device.
// The localStorage hint cannot authorize anything without the IndexedDB signer
// and fresh server challenge. This never registers or trusts a new Device.
{
  const saved = lastBinding();
  if (saved) {
    el("login-tenant").value = saved.tenantId;
    el("login-namespace").value = saved.namespaceId ?? "";
    el("login-identity").value = saved.participantId;
    el("login-device").value = saved.deviceId;
  }
}
async function restoreSession() {
  // Logout/revoke must fence an in-flight cookie check before it can
  // silently reauthenticate and issue a new browser session.
  const generation=uiAuthGeneration;
  try {
    const resumed=await authTrace("resume_session",()=>host.resumeAuthenticatedDevice());
    if(generation!==uiAuthGeneration)throw new SessionSuperseded();
    return resumed;
  } catch(error) {
    if(generation!==uiAuthGeneration)throw new SessionSuperseded();
    // Only an expired/absent cookie (401) authorizes a fresh possession proof.
    // A transient network/5xx failure, rate limit or 403 must not silently
    // issue another session or turn a failed status check into a login attempt.
    if(authHttpCode(error)!==401)throw error;
    try {
      const retried=await authTrace("resume_session",()=>host.resumeAuthenticatedDevice());
      if(generation!==uiAuthGeneration)throw new SessionSuperseded();
      return retried;
    } catch(retryError) {
      if(generation!==uiAuthGeneration)throw new SessionSuperseded();
      if(authHttpCode(retryError)!==401)throw retryError;
    }
    const hint=lastBinding();
    if(!hint){
      authDiagnostic("device_reauthentication","unavailable");
      // A missing public binding cannot authorize a replacement identity.
      // Preserve the existing protected signer and require explicit re-login.
      throw new Error("HTTP 401: session expired; no saved Device binding. Enter your existing Tenant, Identity and Device IDs to sign in with the original protected key. If that key is unavailable, use account recovery.");
    }
    // Only a real protected, previously registered signer may re-login.
    // If the server revoked this Device, do not turn the hint into trust.
    const verified=await authTrace("device_reauthentication",()=>authenticateUcrFirstPartyDevice(
      vault,{origin:location.origin},hint));
    if(generation!==uiAuthGeneration)throw new SessionSuperseded();
    if(principalScope(verified)!==principalScope(hint)){
      authDiagnostic("device_scope_verification","failed");
      forgetBinding();
      throw Error("восстановленная учётная запись или Device не совпадает");
    }
    return verified;
  }
}


function clearRetryKey(call) {
  // A terminal Call is not a retry of a previous button press. A fresh
  // click must start a new canonical Call with a new idempotency key.
  const contact = knownContacts.find(c => c.peerIdentityId === call.calleeIdentityId);
  if (contact) idempotency.delete(contact.id + ":" + call.media);
}
function principalScope(user) {
  return JSON.stringify([user.tenantId,user.namespaceId,user.participantId,user.deviceId]);
}

// Session storage is only a same-tab locator, never a Call or Identity owner.
// Every restored Call must be inspected under a fresh canonical Device session.
function rememberActiveCall(call,identity,{acceptPending=false}={}) {
  if (!accountScope || ![call.callerIdentityId,call.calleeIdentityId].includes(identity) ||
      typeof call.callId !== "string" || !/^[A-Za-z0-9_.:@-]{1,128}$/.test(call.callId)) return;
  // A recipient may lose the HTTP response AFTER the Call owner commits
  // acceptance. Persist only the untrusted Call locator before signaling;
  // no pending hint authorizes Join, microphone, or media.
  if(acceptPending && (call.calleeIdentityId!==identity ||
      !["inviting","ringing"].includes(call.state)))return;
  try {sessionStorage.setItem(ACTIVE_CALL_HINT_KEY,JSON.stringify({
    scope:accountScope,callId:call.callId,
    ...(acceptPending?{acceptPending:true,acceptPendingAt:Date.now()}:{}),
  }));} catch {}
}
function activeCallLocator() {
  try {return sessionStorage.getItem(ACTIVE_CALL_HINT_KEY);} catch {return null;}
}
// This same-tab locator is not a Call authority. Persist only the user's
// stop intent so a reload after an ambiguous Hangup response cannot silently
// re-enter media before the canonical Call owner confirms termination.
function rememberStopIntent(callId) {
  const locator = activeCallLocator();
  if (locator === null) return null;
  try {
    const hint = JSON.parse(locator);
    if (hint?.scope !== accountScope || hint?.callId !== callId) return locator;
    const stopped = JSON.stringify({...hint,stopRequested:true});
    sessionStorage.setItem(ACTIVE_CALL_HINT_KEY,stopped);
    return stopped;
  } catch {return locator;}
}
function forgetActiveCall(expectedLocator) {
  try {
    // A stale inspection must not delete a newer Call's locator.
    if (expectedLocator === undefined ||
        sessionStorage.getItem(ACTIVE_CALL_HINT_KEY) === expectedLocator) {
      sessionStorage.removeItem(ACTIVE_CALL_HINT_KEY);
    }
  } catch {}
}
async function restoreActiveCall(user) {
  // Snapshot the exact locator: the Call owner, not sessionStorage, supplies state.
  const locator = activeCallLocator();
  if (locator === null) return;
  let hint;
  try {hint=JSON.parse(locator);}
  catch {forgetActiveCall(locator);return;}
  const scope=principalScope(user);
  const generation=uiAuthGeneration;
  if (!hint || typeof hint!=="object" || hint.scope!==scope ||
      accountScope!==scope || typeof hint.callId!=="string" ||
      !/^[A-Za-z0-9_.:@-]{1,128}$/.test(hint.callId)) {
    forgetActiveCall(locator);return;
  }
  try {
    const call=await calls.inspect(hint.callId);
    // Inspect checks current canonical participant, Device and Call membership.
    // A delayed response cannot restore a Call after account/Device switch.
    if (accountScope!==scope || generation!==uiAuthGeneration) {
      forgetActiveCall(locator);return;
    }
    // A new Call (or a newer locator) wins over this in-flight inspection.
    if (active || activeCallLocator()!==locator) return;
    if (call.state==="terminated") {
      forgetActiveCall(locator);
      void discardCallerPrestage(scope,call).catch(error=>
        authDiagnostic("mls_prestage","failed",error,{mlsPhase:"prestage"}));
      return;
    }
    if(hint.acceptPending===true){
      // A prior Accept HTTP response was ambiguous. Only the canonical
      // Call owner may confirm ACTIVE. While still ringing, keep the hint
      // briefly for a late commit; then release it so the user can retry.
      if(call.calleeIdentityId!==user.participantId){
        forgetActiveCall(locator);return;
      }
      if(call.state!=="active"&&call.state!=="reconnecting"){
        const age=Date.now()-hint.acceptPendingAt;
        if(!Number.isFinite(age)||age<0||age>15000)forgetActiveCall(locator);
        return;
      }
      // Acceptance is verified, not inferred. Retire the pending marker.
      rememberActiveCall(call,user.participantId);
    }
    active={call,identity:user.participantId,terminating:hint.stopRequested===true};
    showActive();
  } catch(error) {
    // A stale denial must not delete a newer Call's locator.
    if ([403,404].includes(authHttpCode(error))) forgetActiveCall(locator);
    throw error;
  }
}

function message(value) { status.dataset.plOriginalText=value; status.textContent = localize(value); }
function setCallStage(step, guide) {
  for (const [index, name] of ["device","contact","accepted","media"].entries()) {
    const element = el("stage-" + name);
    if (index === step) element.setAttribute("aria-current","step");
    else element.removeAttribute("aria-current");
  }
  el("video-guide").dataset.plOriginalText=guide;
  el("video-guide").textContent = localize(guide);
}
function showRecovery(code) {
  const element = el("recovery-output");
  element.hidden = false;
  el("recovery-code").value = code;
  // A one-time recovery code must be visible immediately, even when signup
  // was initiated from the consumer CTA outside the collapsed advanced panel.
  const recoveryPanel=el("pl-advanced");
  recoveryPanel.open=true;
  element.scrollIntoView?.({block:"nearest",behavior:"auto"});
  message("Новый одноразовый код создан. Сохраните его отдельно: повторно он не показывается.");
}
async function updateDevices() {
  const scope=accountScope, generation=uiAuthGeneration;
  const records = await host.listDevices();
  if(!scope || scope!==accountScope || generation!==uiAuthGeneration)return;
  const list = el("devices");
  list.replaceChildren();
  for (const record of records) {
    const li=document.createElement("li");
    const name=document.createElement("strong");
    name.textContent=record.deviceId;
    const state=document.createElement("div");
    state.className="identity";state.textContent=record.state;
    li.append(name,state);
    if(record.state==="active"){
      const actions=document.createElement("div");
      actions.className="actions";
      actions.append(btn("Отозвать устройство",async()=>{
        if(!window.confirm("Отзыв устройства необратим. Подтвердить?"))return;
        const own=record.deviceId===(await host.resumeAuthenticatedDevice()).deviceId;
        await host.revokeDevice(record.deviceId);
        if(own){
          forgetBinding();forgetActiveCall();
          plClearAuthenticatedView();
          message("Это устройство отозвано. Повторный вход с ним невозможен.");
        }else{await updateDevices();}
      },"secondary"));
      li.append(actions);
    }
    list.append(li);
  }
}

function textNode(value) {return document.createTextNode(value);}
function btn(text, callback, style = "") {
  const button = document.createElement("button");
  button.type = "button";
  button.dataset.plOriginalText = text;
  button.textContent = localize(text);
  if (style) button.className = style;
  button.addEventListener("click", () => void run(callback));
  return button;
}
// Shared fail-closed handling for explicit actions, restored Calls and
// background inspection. Never treat network or ordinary auth errors as MLS
// corruption, and never create a replacement Call without user consent.
function handleMlsIntegrityError(error) {
  if (!(error instanceof MlsIntegrityError) || !active) return false;
  markCallCompromised(active.call.callId);
  message("Защищённый канал этого звонка повреждён. Начните новый защищённый звонок.");
  showActive();
  return true;
}
async function run(action) {
  // Logout invalidates local authority synchronously but the HttpOnly cookie
  // is removed by an asynchronous canonical server request. Do not allow a
  // new signup/login/Call to race that request and have its fresh cookie
  // invalidated by the previous logout response.
  if (logoutInFlight) {
    message("Завершается выход из профиля. Повторите действие после подтверждения.");
    return;
  }
  if (busy || navigating) {
    // The lock remains authoritative; never start a duplicate call or login.
    // But user actions must not vanish without acknowledgement.
    message(navigating
      ? "Открывается защищённая конференция. Действие сейчас недоступно."
      : "Предыдущее действие ещё выполняется. Повторите после его завершения.");
    return;
  }
  const startedScope=accountScope,startedGeneration=uiAuthGeneration;
  busy = true;
  try {await action();}
  catch(error) {
    // A late request must never present the previous account's result after
    // Logout/Device switch. It is neither a current UI error nor new authority.
    if (error instanceof SessionSuperseded ||
        (startedScope!==null &&
        (accountScope!==startedScope || uiAuthGeneration!==startedGeneration))) return;
    if (handleMlsIntegrityError(error)) return;
    message("Действие не подтверждено: " + (error instanceof Error ? error.message : String(error)));}
  finally {busy = false;}
}
function renderContacts(contacts) {
  knownContacts = contacts.slice();
  const filter=el("pl-contacts-filter").value.trim().toLocaleLowerCase();
  const list = el("contacts");
  list.replaceChildren();
  const shown=contacts.filter(c=>!filter||c.displayName.toLocaleLowerCase().includes(filter))
    .sort((a,b)=>a.displayName.localeCompare(b.displayName,lang));
  for (const contact of shown) {
    const li = document.createElement("li");
    li.className="pl-contact-card";
    const heading=document.createElement("div");
    heading.className="pl-contact-heading";
    const avatar=document.createElement("span");
    avatar.className="pl-contact-avatar";
    avatar.setAttribute("aria-hidden","true");
    avatar.textContent=contact.displayName.trim().slice(0,1).toLocaleUpperCase();
    const title = document.createElement("strong");
    title.append(textNode(contact.displayName));
    heading.append(avatar,title);
    const actions = document.createElement("div");
    actions.className = "actions";
    const audio=btn("Аудиозвонок", () => dial(contact,"audio").catch(e=>{throw Error(friendlyCallError(e));}));
    const video=btn("Видеозвонок", () => dial(contact,"video").catch(e=>{throw Error(friendlyCallError(e));}));
    audio.setAttribute("aria-label","Аудиозвонок: "+contact.displayName);
    video.setAttribute("aria-label","Видеозвонок: "+contact.displayName);
    actions.append(audio,video);
    const tools=document.createElement("details");
    tools.className="pl-contact-tools";
    const summary=document.createElement("summary");
    summary.textContent="Настройки контакта";
    const more=document.createElement("div");
    more.className="actions";
    more.append(
      btn("Переименовать", async () => {
        const value=window.prompt("Имя контакта",contact.displayName);
        if(value===null)return;
        const name=value.trim();
        if(!name||name.length>128)throw Error("Введите имя до 128 символов.");
        await calls.renameContact(contact.id,name);
        await updateContacts();
      },"secondary"),
      btn("Удалить", async () => {
        if(!window.confirm("Удалить контакт «"+contact.displayName+"»?"))return;
        await calls.removeContact(contact.id);
        await updateContacts();
      },"secondary"),
    );
    tools.append(summary,more);
    li.append(heading,actions,tools);
    list.append(li);
  }
  if (!contacts.length) {
    const li = document.createElement("li");
    li.dataset.plOriginalText = "Контактов пока нет. Пригласите друга с помощью кнопки выше.";
    li.textContent = localize(li.dataset.plOriginalText);
    list.append(li);
  } else if (!shown.length) {
    const li=document.createElement("li");
    li.dataset.plOriginalText="По вашему запросу контакты не найдены.";
    li.textContent=localize(li.dataset.plOriginalText);
    list.append(li);
  }
}
async function updateContacts() {
  const scope=accountScope, generation=uiAuthGeneration;
  const contacts=await calls.contacts();
  if(!scope || scope!==accountScope || generation!==uiAuthGeneration)return;
  renderContacts(contacts);
  plBridges.setUcrContacts?.(knownContacts);
}
function nameFor(identity) {
  return knownContacts.find(c => c.peerIdentityId === identity)?.displayName ?? identity;
}
function friendlyCallState(value){
  return ({
    inviting:"Вызываем собеседника…",
    ringing:"Идёт вызов…",
    active:"Звонок принят",
    reconnecting:"Восстанавливаем соединение…",
    terminated:"Звонок завершён",
  })[value]||"Проверяем звонок…";
}
function showActive() {
  const state = el("call-state");
  const hasCall=Boolean(active&&active.call.state!=="terminated");
  // A terminated, compromised MLS Call has a user-triggered recovery action.
  // Keep its panel available without treating the terminated Call as active.
  const canRecover=Boolean(active &&
    active.call.state==="terminated" &&
    active.identity===active.call.callerIdentityId &&
    compromisedCalls().has(active.call.callId));
  el("pl-current-call").hidden=!(hasCall||canRecover);
  const callPanel=document.querySelector?.(".call-stage");
  if(callPanel)callPanel.hidden=!hasCall;
  if (!active) {
    state.textContent = localize("Нет активного вызова.");
    el("cancel").hidden = true;
    setCallStage(accountScope ? 1 : 0, accountScope ? "Выберите контакт и нажмите «Видеозвонок»." : "Зарегистрируйте первое доверенное устройство.");
    return;
  }
  const remote = active.call.callerIdentityId === active.identity
    ? active.call.calleeIdentityId : active.call.callerIdentityId;
  state.textContent = nameFor(remote) + " — " + friendlyCallState(active.call.state)
    + " (" + (active.call.media === "video" ? "видео" : "аудио") + ")";
  el("cancel").hidden = active.call.state === "terminated";
  if (canRecover) {
    // A compromised MLS Group is never reused. Re-entry creates an entirely
    // new canonical Call (hence a different derived endpoint-owned Group).
    // The ordinary accepted-Call path below then performs Device-owned
    // KeyPackage, Commit, Welcome and signed Join automatically.
    state.append(" ",btn("Новый защищённый звонок",async()=>{
      const previous=active?.call;
      if(!previous || previous.state!=="terminated" ||
         previous.callerIdentityId!==active.identity ||
         activeCallLocator()!==null)throw Error("Старый звонок ещё не завершён");
      const scope=accountScope,generation=uiAuthGeneration;
      const user=await restoreSession();
      if(!scope || scope!==accountScope || generation!==uiAuthGeneration ||
         principalScope(user)!==scope ||
         user.participantId!==previous.callerIdentityId)
        throw Error("Смена устройства во время восстановления");
      const key="recover:"+previous.callId;
      const attempt=idempotency.get(key)??crypto.randomUUID();
      idempotency.set(key,attempt);
      const fresh=await calls.restartCompromisedCall(previous.callId,attempt);
      if(accountScope!==scope || generation!==uiAuthGeneration ||
         !active || active.call.callId!==previous.callId)
        throw Error("Восстановленный Call создан, но пользовательская сессия изменилась");
      active={call:fresh,identity:user.participantId};
      rememberActiveCall(fresh,user.participantId);
      showActive();
      message("Создан новый независимый вызов. Ожидаем принятия и новых MLS-ключей.");
    },"secondary"));
  }
  if (active.call.state === "active") setCallStage(3, active.call.media === "video" ? "Вызов принят. Проверяем криптографический допуск и открываем видеоэкран…" : "Аудиовызов принят. Проверяем криптографический допуск и открываем экран аудиосвязи…");
  else if (active.call.state === "terminated") setCallStage(1, "Вызов завершён. Выберите контакт для нового звонка.");
  else setCallStage(2, active.call.media === "video" ? "Видеовызов отправлен. Ожидается принятие вторым участником; камера пока выключена." : "Аудиовызов отправлен. Ожидается принятие вторым участником; микрофон пока выключен.");
}
// The first-party /start page is the only owner of PRE-Join MLS creation.
// The existing canonical BFF authorizes every mutation; the browser keeps
// OpenMLS private state in the SAME encrypted IndexedDB store as client.html.
// A Join is never requested until both authenticated endpoints have converged.
const MLS_DB="ucr-endpoint-state-v1",MLS_DB_VERSION=2;
const MLS_SNAPSHOTS="sealed-snapshots",MLS_WRAPPING="wrapping-key-vault";
const MLS_AAD="UCR-ENDPOINT-WRAPPING-KEY-V1\0";
const MLS_MAX_SNAPSHOT=4*1024*1024;
let mlsPreparation=null,mlsModulePromise=null;
function mlsStateKey(user,descriptor){
  const key="ucr-e2ee-state:fp-v1:"+JSON.stringify([
    user.tenantId,user.namespaceId,descriptor.mediaCallId,
    user.participantId,user.deviceId
  ]);
  if(key.length>512)throw Error("Endpoint MLS storage scope too large");
  return key;
}
function mlsDb(){
  return new Promise((resolve,reject)=>{
    const req=indexedDB.open(MLS_DB,MLS_DB_VERSION);
    let settled=false;
    req.onupgradeneeded=()=>{
      if(settled){try{req.transaction?.abort();}catch{}return;}
      if(!req.result.objectStoreNames.contains(MLS_SNAPSHOTS))
        req.result.createObjectStore(MLS_SNAPSHOTS);
      if(!req.result.objectStoreNames.contains(MLS_WRAPPING))
        req.result.createObjectStore(MLS_WRAPPING);
    };
    req.onsuccess=()=>{if(settled){req.result.close();return;}settled=true;resolve(req.result);};
    req.onerror=()=>{if(!settled){settled=true;reject(req.error||Error("MLS IndexedDB open failed"));}};
    req.onblocked=()=>{if(!settled){settled=true;reject(Error("MLS IndexedDB upgrade blocked"));}};
  });
}
async function mlsRecord(store,key,write,record,insertOnly=false){
  const db=await mlsDb();
  try{
    return await new Promise((resolve,reject)=>{
      const tx=db.transaction(store,write?"readwrite":"readonly");
      const object=tx.objectStore(store);
      const req=write?(insertOnly?object.add(record,key):object.put(record,key)):object.get(key);
      let result;
      req.onsuccess=()=>{result=req.result;};
      req.onerror=()=>reject(req.error||Error("MLS IndexedDB request failed"));
      tx.oncomplete=()=>resolve(write?undefined:result??null);
      tx.onerror=()=>reject(req.error||tx.error||Error("MLS IndexedDB transaction failed"));
      tx.onabort=()=>reject(req.error||tx.error||Error("MLS IndexedDB transaction aborted"));
    });
  }finally{db.close();}
}
// Delete records atomically across the snapshot and wrapping-key stores.
async function mlsDelete(entries){
  const db=await mlsDb();
  try{
    await new Promise((resolve,reject)=>{
      const tx=db.transaction([MLS_SNAPSHOTS,MLS_WRAPPING],"readwrite");
      for(const [store,key] of entries)tx.objectStore(store).delete(key);
      tx.oncomplete=()=>resolve();
      tx.onerror=()=>reject(tx.error||Error("MLS IndexedDB delete failed"));
      tx.onabort=()=>reject(tx.error||Error("MLS IndexedDB delete aborted"));
    });
  }finally{db.close();}
}
// Keys only: never load (up to 4 MiB) sealed snapshots to find markers.
async function mlsSnapshotKeys(){
  const db=await mlsDb();
  try{
    return await new Promise((resolve,reject)=>{
      const req=db.transaction(MLS_SNAPSHOTS,"readonly").objectStore(MLS_SNAPSHOTS).getAllKeys();
      req.onsuccess=()=>resolve(req.result.filter(key=>typeof key==="string"));
      req.onerror=()=>reject(req.error||Error("MLS IndexedDB key scan failed"));
    });
  }finally{db.close();}
}
function mlsBytes(bytes){
  const value=bytes instanceof Uint8Array?bytes:new Uint8Array(bytes);
  if(!value.length||value.length>MLS_MAX_SNAPSHOT)throw new MlsIntegrityError("Invalid sealed MLS snapshot");
  return value;
}
async function mlsSnapshot(key){
  const record=await mlsRecord(MLS_SNAPSHOTS,key,false);
  return record===null?null:mlsBytes(record).slice();
}
async function mlsSave(key,bytes,first=false){
  await mlsRecord(MLS_SNAPSHOTS,key,true,Array.from(mlsBytes(bytes)),first);
}
// A write-ahead transition record uses the existing sealed-snapshots store.
// No private MLS key is stored in plaintext: the next-epoch snapshot is sealed
// by the same Device-held wrapping key and never sent to the BFF.
async function mlsTransition(key,record){
  const journalKey=key+":pending-commit-v1";
  if(record===undefined)return mlsRecord(MLS_SNAPSHOTS,journalKey,false);
  if(record===null)return mlsRecord(MLS_SNAPSHOTS,journalKey,true,null);
  return mlsRecord(MLS_SNAPSHOTS,journalKey,true,record);
}
function checkedMlsTransition(journal,descriptor){
  if(!journal||journal.version!==1||journal.groupId!==descriptor.groupId||
     !Number.isSafeInteger(journal.epoch)||journal.epoch!==1||
     !Number.isSafeInteger(journal.groupRevision)||journal.groupRevision!==0||
     typeof journal.ref!=="string"||!journal.ref||
     typeof journal.baseRef!=="string"||!journal.baseRef||
     typeof journal.eventId!=="string"||!journal.eventId||
     typeof journal.recipientDeviceId!=="string"||
     typeof journal.recipientSignerKeyId!=="string"||
     typeof journal.recipientKeyPackageBase64Url!=="string"||
     typeof journal.recipientSignatureBase64Url!=="string"||
     !Array.isArray(journal.commit)||!Array.isArray(journal.welcome)||
     !Array.isArray(journal.sealed))
    throw new MlsIntegrityError("Corrupt pending MLS Commit journal");
  const bounded=(value,max)=>{
    if(value.length===0||value.length>max||
       value.some(byte=>!Number.isInteger(byte)||byte<0||byte>255))
      throw new MlsIntegrityError("Invalid pending MLS Commit journal bytes");
    return new Uint8Array(value);
  };
  return {
    ...journal,commit:bounded(journal.commit,8192),
    welcome:bounded(journal.welcome,8192),
    sealed:bounded(journal.sealed,MLS_MAX_SNAPSHOT)
  };
}
function mlsWrappingRecord(record){
  if(!record||record.version!==1||record.kek?.type!=="secret"||
     record.kek.extractable!==false||record.kek.algorithm?.name!=="AES-GCM")
    throw new MlsIntegrityError("Invalid MLS wrapping-key record");
  const iv=new Uint8Array(record.iv),wrapped=new Uint8Array(record.wrapped);
  if(iv.length!==12||wrapped.length<=32)throw new MlsIntegrityError("Invalid MLS wrapping-key ciphertext");
  return {...record,iv,wrapped};
}
async function mlsWrappingKey(key,{requireExisting=false}={}){
  let record=await mlsRecord(MLS_WRAPPING,key,false);
  if(record===null){
    if(requireExisting)throw Error("Existing MLS snapshot has no wrapping key");
    const kek=await crypto.subtle.generateKey({name:"AES-GCM",length:256},false,["encrypt","decrypt"]);
    const candidate=crypto.getRandomValues(new Uint8Array(32));
    const iv=crypto.getRandomValues(new Uint8Array(12));
    try{
      const wrapped=new Uint8Array(await crypto.subtle.encrypt({
        name:"AES-GCM",iv,additionalData:new TextEncoder().encode(MLS_AAD+key)
      },kek,candidate));
      try{
        await mlsRecord(MLS_WRAPPING,key,true,{
          version:1,kek,iv:Array.from(iv),wrapped:Array.from(wrapped)
        },true);
        return candidate.slice();
      }catch(error){
        if(error?.name!=="ConstraintError")throw error;
      }
    }finally{candidate.fill(0);}
    record=await mlsRecord(MLS_WRAPPING,key,false);
    if(record===null)throw Error("Concurrent MLS key creation lost committed winner");
  }
  const saved=mlsWrappingRecord(record);
  const result=new Uint8Array(await crypto.subtle.decrypt({
    name:"AES-GCM",iv:saved.iv,additionalData:new TextEncoder().encode(MLS_AAD+key)
  },saved.kek,saved.wrapped));
  if(result.length!==32||result.every(byte=>byte===0))
    throw new MlsIntegrityError("Invalid recovered MLS wrapping key");
  return result;
}
// Revision-addressed E2EE assets: the gateway puts an import map (module
// remapping + SRI) and this JSON description into the no-store entry page.
// Absent (development without built assets): the no-store logical URLs.
function revisionedAsset(route){
  try{
    const node=document.getElementById("ucr-asset-revision");
    const asset=node?JSON.parse(node.textContent||"null")?.assets?.[route]:null;
    if(!asset||typeof asset.url!=="string"||!asset.url.startsWith("/r/")||
       !/^sha256-[A-Za-z0-9+/]{43}=$/.test(String(asset.integrity)))return null;
    return {url:asset.url,integrity:asset.integrity};
  }catch(_){return null;}
}
// The WASM binary is fetched with SRI from its immutable revision URL.
function endpointWasmSource(){
  const wasm=revisionedAsset("/endpoint-wasm/ucr_endpoint_wasm_bg.wasm");
  return wasm?{module_or_path:fetch(wasm.url,{
    integrity:wasm.integrity,credentials:"same-origin",
  })}:undefined;
}
async function mlsWasm(){
  if(!mlsModulePromise)mlsModulePromise=(async()=>{
    const module=await import("/endpoint-wasm/ucr_endpoint_wasm.js");
    if(typeof module.default!=="function"||
       typeof module.EndpointMlsState!=="function"||
       typeof module.endpoint_wasm_contract_version!=="function")
      throw Error("Endpoint-owned OpenMLS WASM package unavailable");
    await module.default(endpointWasmSource());
    if(module.endpoint_wasm_contract_version()!=="ucr.endpoint-wasm.v1")
      throw Error("Endpoint-owned OpenMLS WASM contract unavailable");
    return module;
  })().catch(error=>{mlsModulePromise=null;throw error;});
  return mlsModulePromise;
}
// Public, deterministic media identifiers of an accepted Direct Call; the
// canonical owner is media_runtime_ids() in ucr-runtime first_party_media.rs
// (shared test vectors keep both in step). Used ONLY to address local state.
async function firstPartyMediaRuntimeDigest(tenantId,namespaceId,callId){
  const encoder=new TextEncoder(),parts=[];
  const prefixed=bytes=>{
    const length=new Uint8Array(8);
    new DataView(length.buffer).setBigUint64(0,BigInt(bytes.length));
    parts.push(length,bytes);
  };
  parts.push(encoder.encode("ucr-first-party-direct-call-media-runtime.v1\u0000"));
  prefixed(encoder.encode(tenantId));
  if(namespaceId){parts.push(Uint8Array.of(1));prefixed(encoder.encode(namespaceId));}
  else parts.push(Uint8Array.of(0));
  prefixed(encoder.encode(callId));
  const all=new Uint8Array(parts.reduce((n,part)=>n+part.length,0));
  let offset=0;
  for(const part of parts){all.set(part,offset);offset+=part.length;}
  const digest=new Uint8Array(await crypto.subtle.digest("SHA-256",all));
  return Array.from(digest,byte=>byte.toString(16).padStart(2,"0")).join("");
}
// Ringing-time local preparation, caller only. While the callee's phone
// rings, mint and seal the caller's epoch-0 MLS Group locally. Nothing is
// sent and no authority is created: publication, KeyPackage offers, add-peer
// and Welcome still require the server's accepted-Call admission. After
// accept, the normal prepare restores this exact sealed Group through its
// existing lost-acknowledgement recovery path, and only when the canonical
// descriptor names the same media Call (otherwise the record is never read).
async function prestageCallerMls(user,callId){
  if(!navigator.locks?.request||!globalThis.crypto?.subtle)return false;
  const digest=await firstPartyMediaRuntimeDigest(user.tenantId,user.namespaceId??null,callId);
  const key=mlsStateKey(user,{mediaCallId:"fp-m-"+digest});
  return navigator.locks.request("ucr-first-party-mls:"+key,{mode:"exclusive"},async()=>{
    if(await mlsSnapshot(key)!==null)return false;
    const module=await mlsWasm();
    const wrapping=await mlsWrappingKey(key);
    let state=null;
    try{
      state=new module.EndpointMlsState(user.tenantId,user.namespaceId??undefined,
        "fp-mg-"+digest,user.deviceId);
      state.create_endpoint_group();
      await mlsSave(key,state.seal_unpublished_group(wrapping),true);
      // Public bookkeeping only (no key material): lets an unanswered Call's
      // Group be found and removed later. See discardPrestagedMls.
      await mlsRecord(MLS_SNAPSHOTS,key+MLS_PRESTAGE_MARK,true,{
        version:1,createdAt:Date.now(),tenantId:user.tenantId,
        namespaceId:user.namespaceId??null,deviceId:user.deviceId,groupId:"fp-mg-"+digest
      });
      return true;
    }finally{
      wrapping.fill(0);
      if(state&&typeof state.free==="function")state.free();
    }
  });
}
// Cleanup of ringing-time Groups. Removes a snapshot ONLY when it opens in
// the separate UNPUBLISHED-Group AAD domain with its own wrapping key and no
// pending Commit journal exists: such a Group was never admitted to any
// Call's media. A published, joined or KeyPackage snapshot (any active or
// past Call's keys) fails that check and is never touched; only its public
// marker is retired. Same cross-tab lock as prestage and prepare.
const MLS_PRESTAGE_MARK=":prestage-v1",MLS_PRESTAGE_MAX_AGE_MS=24*60*60*1000;
async function discardPrestagedMls(key,scope,{wait=true}={}){
  if(!navigator.locks?.request)return "unavailable";
  return navigator.locks.request("ucr-first-party-mls:"+key,
    wait?{mode:"exclusive"}:{mode:"exclusive",ifAvailable:true},async lock=>{
    if(lock===null)return "busy";
    const marker=[MLS_SNAPSHOTS,key+MLS_PRESTAGE_MARK];
    const sealed=await mlsSnapshot(key);
    if(sealed===null){await mlsDelete([marker]);return "absent";}
    if(await mlsTransition(key)!==null){await mlsDelete([marker]);return "kept";}
    const module=await mlsWasm();
    let wrapping=null,state=null;
    try{
      wrapping=await mlsWrappingKey(key,{requireExisting:true});
      state=module.EndpointMlsState.restore_unpublished_group(scope.tenantId,
        scope.namespaceId??undefined,scope.groupId,scope.deviceId,wrapping,sealed);
    }catch{
      await mlsDelete([marker]);
      return "kept";
    }finally{
      if(wrapping)wrapping.fill(0);
      if(state&&typeof state.free==="function")state.free();
    }
    await mlsDelete([[MLS_SNAPSHOTS,key],[MLS_WRAPPING,key],marker]);
    return "deleted";
  });
}
// The caller's Call ended without media (rejected, cancelled or timed out):
// its ringing-time Group can never be used. Terminated Calls only.
async function discardCallerPrestage(scope,call){
  if(!navigator.locks?.request||!globalThis.crypto?.subtle||
     !call||call.state!=="terminated"||typeof scope!=="string")return false;
  const [tenantId,namespaceId,participantId,deviceId]=JSON.parse(scope);
  if(participantId!==call.callerIdentityId)return false;
  const digest=await firstPartyMediaRuntimeDigest(tenantId,namespaceId??null,call.callId);
  const user={tenantId,namespaceId,participantId,deviceId};
  const key=mlsStateKey(user,{mediaCallId:"fp-m-"+digest});
  return await discardPrestagedMls(key,{tenantId,namespaceId,deviceId,
    groupId:"fp-mg-"+digest})==="deleted";
}
// App start: retire ringing-time Groups older than 24 h (e.g. the tab was
// closed while ringing). Never waits for, or races, a live MLS operation.
async function sweepStaleMlsPrestages(now=Date.now()){
  if(!navigator.locks?.request||typeof indexedDB==="undefined")return 0;
  let removed=0;
  for(const markKey of await mlsSnapshotKeys()){
    if(!markKey.endsWith(MLS_PRESTAGE_MARK))continue;
    const key=markKey.slice(0,-MLS_PRESTAGE_MARK.length);
    const mark=await mlsRecord(MLS_SNAPSHOTS,markKey,false);
    const valid=mark&&mark.version===1&&Number.isFinite(mark.createdAt)&&
      ["tenantId","deviceId","groupId"].every(name=>typeof mark[name]==="string");
    if(valid&&now-mark.createdAt<MLS_PRESTAGE_MAX_AGE_MS)continue;
    if(!valid){await mlsDelete([[MLS_SNAPSHOTS,markKey]]);continue;}
    if(await discardPrestagedMls(key,mark,{wait:false})==="deleted")removed++;
  }
  return removed;
}
async function prepareFirstPartyEndpointMls(callId,selectedScope,locator){
  // 403/409 from an MLS step: the Call left ACTIVE, the Device/session
  // changed, or the Call revision moved. Re-inspect the canonical owners
  // once: withdrawal or a Device change throws "cancelled by"; a moved
  // revision re-runs this journaled, idempotent prepare once at the new
  // revision; an unchanged revision fails closed with the server's refusal.
  const seen={revision:null};
  try{
    return await prepareFirstPartyEndpointMlsAt(callId,selectedScope,locator,seen,null);
  }catch(error){
    if(seen.revision===null||
       !/HTTP 40[39]\b/.test(String(error instanceof Error?error.message:error)))throw error;
    return await prepareFirstPartyEndpointMlsAt(callId,selectedScope,locator,seen,error);
  }
}
async function prepareFirstPartyEndpointMlsAt(callId,selectedScope,locator,seen,refusal){
  const selected=active;
  // Synchronous local fence: this page must still own the same selected Call.
  const fence=()=>{
    if(navigating||accountScope!==selectedScope||!active||
       active.terminating||active.call.callId!==callId||
       active.call.state!=="active"||activeCallLocator()!==locator)
      throw Error("MLS preparation cancelled by Call withdrawal");
  };
  // ONE canonical Device+Call inspection establishes the selected scope and
  // the accepted Call revision. Both reads must succeed and match.
  const inspect=async()=>{
    fence();
    const [user,call]=await Promise.all([
      host.resumeAuthenticatedDevice(),calls.inspect(callId)
    ]);
    if(principalScope(user)!==selectedScope)
      throw Error("MLS preparation cancelled by Device change");
    if(call.state!=="active"||call.callId!==callId)
      throw Error("MLS preparation cancelled by canonical Call");
    return {user,call};
  };
  // Every MLS step below is ONE server request that atomically re-validates
  // the durable session, live signer key, body binding, current Device and
  // the accepted Call at EXACTLY live.call.revision (compare-and-swap in
  // first_party_call_join_admission) before reading or mutating anything.
  // Re-running the client inspection before and after each step proved
  // nothing more and cost two to five serial round trips per step. Between
  // steps only the local fence runs; a server refusal is classified below.
  let live=null;
  const check=async()=>{
    fence();
    if(!live){
      live=await inspect();
      if(refusal&&live.call.revision===seen.revision)throw refusal;
      seen.revision=live.call.revision;
    }
    return live;
  };
  const requestOf=()=>({callId,expectedRevision:live.call.revision});
  // Piggyback: ONE canonical read returns the descriptor AND what the next
  // step needs (initiator at epoch 0: verified recipient offers; recipient at
  // epoch >= 1: its own Welcome), fenced by the same server CAS and the same
  // post-response session check as the dedicated reads it replaces.
  // `latest` is the newest server-read descriptor since the last mutation.
  let step=null,latest=null;
  const adopt=next=>{
    const read=next.descriptor;
    if(read.callId!==callId||read.deviceId!==live.user.deviceId||
       read.requiresEndpointOwnedCommit!==true)
      throw Error("Untrusted first-party MLS descriptor");
    step=next;latest=read;
    return read;
  };
  const stepOf=read=>step&&step.descriptor===read?step:null;
  const pullDescriptor=async()=>{
    live=await check();
    const next=await host.describeAcceptedCallMlsStep(live.user,requestOf());
    live=await check();
    return adopt(next);
  };
  let descriptor=await pullDescriptor();
  const creator=descriptor.creatorPrincipalId===live.user.participantId;
  // The peer's KeyPackage, Group or Welcome arrives on their own device.
  // Stay in this already-authorized read and notice it within a few hundred
  // milliseconds. Returning immediately forced the caller to restart the whole
  // MLS prepare on the 800 ms page poll, which is the long "Ждём ключ" stall.
  // The isolated coordinator test has no timer: one probe, same false result.
  // Waiting for the peer is a READ of canonical progress. Each attempt is ONE
  // server request (descriptor plus the next step's data, CAS-fenced by the
  // server); the client Device+Call inspection is not repeated per attempt.
  // A canonical revision wake-up (call/wait, when enabled) ends the sleep early.
  const pollMlsPeer=async(phase,probe)=>{
    if(typeof message==="function"){
      message(phase==="wait_group"
        ?"Звонок принят. Ждём криптогруппу собеседника…"
        :phase==="wait_offer"||phase==="published_group"
          ?"Криптогруппа создана. Ждём ключ собеседника…"
          :"Ключ отправлен. Ждём подтверждение собеседника…");
    }
    const timed=typeof setTimeout==="function";
    // Same bounded rendezvous window as before (~8.6 s of waits).
    const deadline=Date.now()+8600;
    let delay=25;
    for(;;){
      const found=await probe();
      if(found)return found;
      authDiagnostic("mls_prepare","pending",null,{mlsPhase:phase});
      if(!timed||Date.now()>=deadline)break;
      await (typeof mlsPeerWait==="function"
        ?mlsPeerWait(delay):new Promise(resolve=>setTimeout(resolve,delay)));
      delay=Math.min(300,delay+25);
    }
    return null;
  };
  const key=mlsStateKey(live.user,descriptor);
  rememberCallInfo({callState:live.call.state,
    role:callRoleOf({call:live.call,identity:live.user.participantId}),
    mlsPhase:"prepare",grantPresent:false});
  const operation=async()=>{
    const module=await mlsWasm();
    let state=null;
    let sealed=await mlsSnapshot(key);
    let wrapping=null;
    try{
      wrapping=await mlsWrappingKey(key,{requireExisting:sealed!==null});
      descriptor=await pullDescriptor();
      if(creator){
        // Recover the exact already-staged wire after uncertain server ACK,
        // crash, or failed local promotion. Never stage a second random Commit.
        const rawJournal=await mlsTransition(key);
        if(rawJournal!==null){
          const journal=checkedMlsTransition(rawJournal,descriptor);
          if(descriptor.cryptoEpoch===0 &&
             descriptor.groupRevision===journal.groupRevision &&
             descriptor.cryptoStateRef===journal.baseRef){
            live=await check();
            await host.addEndpointMlsPeer(live.user,{
              ...requestOf(),groupRevision:journal.groupRevision,
              eventId:journal.eventId,cryptoEpoch:journal.epoch,
              cryptoStateRef:journal.ref,
              recipientDeviceId:journal.recipientDeviceId,
              recipientSignerKeyId:journal.recipientSignerKeyId,
              recipientKeyPackageBase64Url:journal.recipientKeyPackageBase64Url,
              recipientSignatureBase64Url:journal.recipientSignatureBase64Url,
              commit:journal.commit,welcome:journal.welcome
            });
            live=await check();
          }else if(descriptor.cryptoEpoch!==journal.epoch ||
                   descriptor.cryptoStateRef!==journal.ref){
            throw Error("Canonical MLS epoch conflicts with pending Commit; media fenced");
          }
          const canonical=await host.describeAcceptedCallMls(live.user,requestOf());
          live=await check();
          if(canonical.cryptoEpoch!==journal.epoch||
             canonical.cryptoStateRef!==journal.ref||
             canonical.expectedPeerDeviceId!==journal.recipientDeviceId)
            throw Error("Pending MLS Commit not canonically confirmed; media fenced");
          // Validate sealed new epoch locally before replacing the old snapshot.
          state=module.EndpointMlsState.restore(live.user.tenantId,live.user.namespaceId??undefined,
            descriptor.groupId,live.user.deviceId,wrapping,journal.sealed,
            BigInt(journal.epoch),journal.ref);
          state.authorize_direct_call_roster(journal.recipientDeviceId);
          await mlsSave(key,journal.sealed);
          await mlsTransition(key,null);
          sealed=journal.sealed;
          authDiagnostic("mls_commit","ok",null,{mlsPhase:"committed"});
          return true;
        }
        if(descriptor.cryptoEpoch===null){
          if(sealed===null){
            state=new module.EndpointMlsState(live.user.tenantId,live.user.namespaceId??undefined,
              descriptor.groupId,live.user.deviceId);
            state.create_endpoint_group();
            // Seal the creator's epoch-zero Group in a distinct AAD domain
            // BEFORE publishing. A lost HTTP acknowledgement must not mint
            // another MLS identity or permanently strand the first Group.
            await mlsSave(key,state.seal_unpublished_group(wrapping),true);
          }else{
            state=module.EndpointMlsState.restore_unpublished_group(
              live.user.tenantId,live.user.namespaceId??undefined,descriptor.groupId,
              live.user.deviceId,wrapping,sealed);
          }
          live=await check();
          // The committed acknowledgement carries the canonical descriptor
          // (and any recipient offer): no separate confirmation read.
          const created=await host.publishEndpointMlsGroup(live.user,{
            ...requestOf(),cryptoStateRef:state.crypto_state_ref(),
            descriptor,includeNext:true
          });
          live=await check();
          // Stay in this prepare. Returning here used to wait for the 800 ms
          // page poll before the creator even looked for the recipient key,
          // which is the long "Ждём ключ собеседника" stall.
          authDiagnostic("mls_publish_group","ok",null,{mlsPhase:"published_group"});
          const confirmed=created&&created.descriptor?adopt(created):await pullDescriptor();
          const published=confirmed.cryptoEpoch===0?confirmed:await pollMlsPeer("published_group",async()=>{
            const next=await pullDescriptor();
            return next.cryptoEpoch===0?next:null;
          });
          if(!published)return false;
          descriptor=published;
          // Keep the Group that just published. Rebuilding it from IndexedDB
          // before looking for the recipient key added a disk round trip, and
          // a failed snapshot read aborted a Group that was still in memory.
          const liveEpochZero=!!(state&&descriptor.cryptoEpoch===0&&
            state.crypto_state_ref()===descriptor.cryptoStateRef);
          if(liveEpochZero){
            await mlsSave(key,state.seal_snapshot(wrapping));
          }else{
            sealed=await mlsSnapshot(key);
            if(state&&typeof state.free==="function"){
              const previous=state;
              state=null;
              previous.free();
            }
          }
        }
        if(!state){
          if(sealed===null)throw Error("Initiator's private OpenMLS snapshot is missing");
          if(descriptor.cryptoEpoch===0){
            // An accepted epoch-zero publication may have lost its HTTP reply
            // or crashed before local promotion. Recover the SAME sealed Group,
            // verify the canonical digest, then atomically promote the snapshot.
            let unpublished=false;
            try{
              state=module.EndpointMlsState.restore(live.user.tenantId,live.user.namespaceId??undefined,
                descriptor.groupId,live.user.deviceId,wrapping,sealed,
                0n,descriptor.cryptoStateRef);
            }catch{
              state=module.EndpointMlsState.restore_unpublished_group(
                live.user.tenantId,live.user.namespaceId??undefined,descriptor.groupId,
                live.user.deviceId,wrapping,sealed);
              unpublished=true;
            }
            if(state.crypto_state_ref()!==descriptor.cryptoStateRef)
              throw Error("Published MLS epoch-zero digest differs from local Group");
            if(unpublished){
              await mlsSave(key,state.seal_snapshot(wrapping));
              live=await check();
            }
          }else{
            state=module.EndpointMlsState.restore(live.user.tenantId,live.user.namespaceId??undefined,
              descriptor.groupId,live.user.deviceId,wrapping,sealed,
              BigInt(descriptor.cryptoEpoch),descriptor.cryptoStateRef);
          }
        }
        if(descriptor.cryptoEpoch===0){
          // Offers arrive WITH the descriptor read; polling is one request.
          const ready=read=>read&&read.offers&&read.offers.length?read.offers:null;
          let offers=ready(stepOf(descriptor));
          if(!offers){
            const found=await pollMlsPeer("wait_offer",async()=>{
              const next=await pullDescriptor();
              if(next.cryptoEpoch!==0)
                throw Error("Canonical MLS epoch moved while waiting for the recipient KeyPackage");
              return ready(step);
            });
            if(!found)return false;
            offers=found;
          }
          if(offers.length!==1||offers[0].recipientDeviceId===live.user.deviceId)
            throw Error("Ambiguous authenticated MLS recipient offer");
          const offer=offers[0];
          const packageBytes=Uint8Array.from(atob(
            offer.recipientKeyPackageBase64Url.replace(/-/g,"+").replace(/_/g,"/")+
            "=".repeat((4-offer.recipientKeyPackageBase64Url.length%4)%4)
          ),ch=>ch.charCodeAt(0));
          const commit=state.stage_add_device(offer.recipientDeviceId,packageBytes);
          const epoch=Number(state.pending_epoch()),stateRef=state.pending_state_ref();
          const welcome=state.pending_welcome();
          // Merge locally only to prepare a sealed next-epoch checkpoint.
          // Media remains fenced until the canonical server CAS is verified.
          state.merge_endpoint_transition(BigInt(epoch),stateRef);
          const journal=checkedMlsTransition({
            version:1,groupId:descriptor.groupId,groupRevision:descriptor.groupRevision,
            baseRef:descriptor.cryptoStateRef,eventId:crypto.randomUUID(),epoch,ref:stateRef,
            recipientDeviceId:offer.recipientDeviceId,
            recipientSignerKeyId:offer.recipientSignerKeyId,
            recipientKeyPackageBase64Url:offer.recipientKeyPackageBase64Url,
            recipientSignatureBase64Url:offer.recipientSignatureBase64Url,
            commit:Array.from(commit),welcome:Array.from(welcome),
            sealed:Array.from(state.seal_snapshot(wrapping))
          },descriptor);
          // Durable journal FIRST. If this fails, nothing is sent to server.
          await mlsTransition(key,{...journal,
            commit:Array.from(journal.commit),welcome:Array.from(journal.welcome),
            sealed:Array.from(journal.sealed)});
          live=await check();
          const added=await host.addEndpointMlsPeer(live.user,{
            ...requestOf(),groupRevision:journal.groupRevision,
            eventId:journal.eventId,cryptoEpoch:journal.epoch,cryptoStateRef:journal.ref,
            recipientDeviceId:journal.recipientDeviceId,
            recipientSignerKeyId:journal.recipientSignerKeyId,
            recipientKeyPackageBase64Url:journal.recipientKeyPackageBase64Url,
            recipientSignatureBase64Url:journal.recipientSignatureBase64Url,
            commit:journal.commit,welcome:journal.welcome,descriptor,includeNext:true
          });
          // The committed acknowledgement carries the canonical descriptor.
          const canonical=added&&added.descriptor?adopt(added):
            (latest=await host.describeAcceptedCallMls(live.user,requestOf()));
          live=await check();
          if(canonical.cryptoEpoch!==epoch||canonical.cryptoStateRef!==stateRef||
             canonical.expectedPeerDeviceId!==offer.recipientDeviceId)
            throw Error("Server did not confirm the staged MLS Commit");
          await mlsSave(key,journal.sealed);
          await mlsTransition(key,null);
          live=await check();
          authDiagnostic("mls_commit","ok",null,{mlsPhase:"committed"});
        }
      }else{
        // The durable public offer has a foreign key to the canonical Group:
        // never publish before the initiator's signed epoch-zero creation.
        if(descriptor.cryptoEpoch===null){
          const published=await pollMlsPeer("wait_group",async()=>{
            const next=await pullDescriptor();
            return next.cryptoEpoch===null?null:next;
          });
          if(!published)return false;
          descriptor=published;
        }
        if(sealed===null){
          if(descriptor.cryptoEpoch!==0)
            throw Error("Recipient KeyPackage missing after canonical MLS admission");
          state=new module.EndpointMlsState(live.user.tenantId,live.user.namespaceId??undefined,
            descriptor.groupId,live.user.deviceId);
          await mlsSave(key,state.seal_unjoined_key_package(wrapping),true);
          sealed=await mlsSnapshot(key);
          live=await check();
        }
        if(descriptor.cryptoEpoch===0){
          if(!state)state=module.EndpointMlsState.restore_unjoined_key_package(
            live.user.tenantId,live.user.namespaceId??undefined,descriptor.groupId,
            live.user.deviceId,wrapping,sealed);
          // Idempotent retry of the EXACT SAME signed KeyPackage. A failed
          // first HTTP response must not strand a durable pending offer.
          await host.publishEndpointMlsOffer(live.user,{
            ...requestOf(),keyPackage:new Uint8Array(state.key_package()),descriptor
          });
          live=await check();
          authDiagnostic("mls_publish_offer","ok",null,{mlsPhase:"published_offer"});
          const admitted=await pollMlsPeer("wait_welcome",async()=>{
            const next=await pullDescriptor();
            return next.cryptoEpoch!==null&&next.cryptoEpoch>=1?next:null;
          });
          if(!admitted)return false;
          descriptor=admitted;
        }
        try{
          state=module.EndpointMlsState.restore(live.user.tenantId,live.user.namespaceId??undefined,
            descriptor.groupId,live.user.deviceId,wrapping,sealed,
            BigInt(descriptor.cryptoEpoch),descriptor.cryptoStateRef);
        }catch{
          state=module.EndpointMlsState.restore_unjoined_key_package(
            live.user.tenantId,live.user.namespaceId??undefined,descriptor.groupId,
            live.user.deviceId,wrapping,sealed);
          // The Welcome normally arrived WITH the admitting descriptor read.
          const bootstrap=stepOf(descriptor)?.bootstrap??
            await host.fetchEndpointMlsBootstrap(live.user,{...requestOf(),descriptor});
          live=await check();
          if(bootstrap.groupId!==descriptor.groupId||
             bootstrap.cryptoEpoch!==descriptor.cryptoEpoch||
             bootstrap.cryptoStateRef!==descriptor.cryptoStateRef)
            throw Error("Canonical MLS Welcome does not match accepted Call");
          state.join_from_welcome(bootstrap.welcome,BigInt(bootstrap.welcomeEpoch),
            bootstrap.welcomeStateRef);
          for(const item of bootstrap.commits)
            state.process_commit(item.commit,BigInt(item.cryptoEpoch),item.cryptoStateRef);
          if(Number(state.crypto_epoch())!==descriptor.cryptoEpoch||
             state.crypto_state_ref()!==descriptor.cryptoStateRef)
            throw Error("Recipient OpenMLS epoch differs from canonical admission");
          await mlsSave(key,state.seal_snapshot(wrapping));
          live=await check();
          authDiagnostic("mls_welcome","ok",null,{mlsPhase:"committed"});
        }
      }
      // The newest canonical read after the last mutation of this prepare
      // already states the committed epoch; re-reading it proves nothing new.
      const committed=latest??await host.describeAcceptedCallMls(live.user,requestOf());
      live=await check();
      if(committed.cryptoEpoch===null||committed.cryptoEpoch<1||
         !committed.expectedPeerDeviceId||
         committed.expectedPeerDeviceId===live.user.deviceId||
         committed.groupId!==descriptor.groupId||
         committed.cryptoEpoch!==Number(state.crypto_epoch())||
         committed.cryptoStateRef!==state.crypto_state_ref()){
        authDiagnostic("mls_prepare","pending",null,{mlsPhase:"wait_welcome"});
        return false;
      }
      state.authorize_direct_call_roster(committed.expectedPeerDeviceId);
      authDiagnostic("mls_prepare","ok",null,{mlsPhase:"ready"});
      return true;
    }finally{
      if(wrapping)wrapping.fill(0);
      if(state&&typeof state.free==="function")state.free();
    }
  };
  // Serialize competing same-origin tabs. No second Call, Identity or key
  // authority: this lock only fences local encrypted MLS snapshot updates.
  if(!navigator.locks?.request){
    authDiagnostic("mls_prepare","failed",
      Error("Cross-tab MLS persistence lock unavailable; refusing unsafe Join"),
      {mlsPhase:"lock_unavailable"});
    throw Error("Cross-tab MLS persistence lock unavailable; refusing unsafe Join");
  }
  // Bounded wait for the lock (a holder stuck on a dead connection is itself
  // bounded by the request timeout above); never runs the operation without it.
  const lockOptions={mode:"exclusive"};
  if(typeof AbortSignal!=="undefined"&&typeof AbortSignal.timeout==="function")
    lockOptions.signal=AbortSignal.timeout(UCR_FIRST_PARTY_REQUEST_TIMEOUT_MS+5000);
  let lockGranted=false;
  const lockNote=typeof setTimeout==="function"?setTimeout(()=>{
    if(!lockGranted)authDiagnostic("mls_prepare","pending",null,{mlsPhase:"lock_wait"});
  },1000):null;
  try{
    return await navigator.locks.request("ucr-first-party-mls:"+key,lockOptions,
      (...args)=>{lockGranted=true;if(lockNote!==null)clearTimeout(lockNote);return operation(...args);});
  }finally{if(lockNote!==null)clearTimeout(lockNote);}
}

async function beginMedia(callId) {
  if (navigating) return;
  // A signed Join is valid only for the still-selected accepted Call/Device.
  // A late grant must never navigate away from a newer or ended Call.
  const selected = active;
  if (!selected || selected.terminating || selected.call.callId !== callId ||
      selected.call.state !== "active") return;
  const selectedScope = accountScope;
  const selectedGeneration = uiAuthGeneration;
  const selectedLocator = activeCallLocator();
  const stillSelected = () => {
    if (!active?.call || active.terminating || active.call.callId !== callId) return false;
    return uiAuthGeneration === selectedGeneration && accountScope === selectedScope &&
      active.call.state === "active" && activeCallLocator() === selectedLocator;
  };
  if(selectedLocator){
    try{if(JSON.parse(selectedLocator)?.stopRequested===true)return;}
    catch(_){return;}
  }
  // This coordinator permits Join ONLY after the recipient has accepted
  // and the canonical owner reports ACTIVE. It never creates trust or keys.
  // A real endpoint-owned MLS group and the recipient's independently
  // authenticated KeyPackage/Welcome MUST precede any signed Join.
  if(mlsPreparation)return;
  authDiagnostic("begin_media","started",null,{callState:selected.call.state,
    role:callRoleOf(selected),mlsPhase:"prepare",grantPresent:false});
  const preparation=prepareFirstPartyEndpointMls(callId,selectedScope,selectedLocator);
  mlsPreparation=preparation;
  let mlsReady;
  try{mlsReady=await preparation;}
  catch(error){
    const raw=String(error instanceof Error?error.message:error||"");
    const cancelled=/cancelled by/i.test(raw);
    authDiagnostic("mls_prepare",cancelled?"cancelled":"failed",cancelled?null:error,{
      mlsPhase:cancelled?"cancelled":"failed",callState:selected.call?.state,
      role:callRoleOf(selected),grantPresent:false
    });
    if(cancelled)return;
    throw error;
  }
  finally{if(mlsPreparation===preparation)mlsPreparation=null;}
  if(!stillSelected())return;
  if(!mlsReady){
    let conferenceActive=false;
    try{conferenceActive=sessionStorage.getItem("ucrConferenceMediaActive")==="1";}catch(_){}
    if(conferenceActive){
      message("Защищённый звонок уже открыт на экране конференции.");
      authDiagnostic("begin_media","pending",null,{
        callState:selected.call.state,role:callRoleOf(selected),
        mlsPhase:sessionCallInfo.mlsPhase||"ready",grantPresent:true
      });
      return;
    }
    const phase=sessionCallInfo.mlsPhase;
    if(phase==="wait_group")message("Звонок принят. Ждём криптогруппу собеседника…");
    else if(phase==="wait_offer"||phase==="published_group")message("Криптогруппа создана. Ждём ключ собеседника…");
    else if(phase==="published_offer"||phase==="wait_welcome")message("Ключ отправлен. Ждём подтверждение собеседника…");
    else message("Проверяем криптографический допуск собеседника…");
    // The in-prepare poll already waited. One short continuation catches a
    // KeyPackage that landed in the gap, without waiting out the 800 ms poll.
    if(typeof setTimeout==="function"&&!sessionCallInfo.mlsPollTimer&&!navigating){
      sessionCallInfo.mlsPollTimer=setTimeout(()=>{
        sessionCallInfo.mlsPollTimer=null;
        try{if(sessionStorage.getItem("ucrConferenceMediaActive")==="1")return;}catch(_){return;}
        if(navigating||busy||active?.call?.state!=="active")return;
        void refresh();
      },250);
    }
    return;
  }
  // A slow MLS preflight can outlive Hangup or a Device switch. Revalidate
  // immediately before the irreversible signed Join request.
  if(navigating||!stillSelected())return;
  navigating = true;
  let handoffComplete=false;
  try {
  let grant;
  try{
    grant = await calls.join(callId);
    authDiagnostic("join_grant","ok",null,{grantPresent:true,mlsPhase:"ready"});
  }catch(error){
    authDiagnostic("join_grant","failed",error,{grantPresent:false});
    throw error;
  }
  if (!grant || grant.callId !== callId) throw Error("Call admission mismatch");
  // Periodic inspection may replace the object for the SAME active Call.
  // Fence by canonical Call/Device state, not mutable UI object identity.
  if (!stillSelected()) return;
  setCallStage(3, active?.call.media === "video" ? "Допуск подтверждён. Открывается защищённый видеоэкран…" : "Допуск подтверждён. Открывается защищённый экран аудиосвязи…");
  const next = new URL("/client.html",location.origin);
  // The signed media Join names the derived Group Call. Preserve only the
  // accepted canonical Direct Call id for independently authenticated renewal.
  // Bind the visible choices to this tab's exact accepted call. Another
  // tab or a blocked preference store cannot turn a device back on.
  sessionStorage.setItem("ucrFirstPartyJoinPrefs",JSON.stringify({
    callId,mic:plQuickMic.checked,video:plQuickVideo.checked,relayOnly:plQuickRelay.checked
  }));
  sessionStorage.setItem("ucrFirstPartyDirectCall", callId);
  next.hash = grant.joinFragment.slice(1);
  location.replace(next.href);
  handoffComplete=true;
  clearInterval(timer);
  } finally {
    if(!handoffComplete)navigating=false;
  }
}
// Warm the conference E2EE modules during ringing. They are public assets;
// this is not a Join and does not start media. Revision-addressed URLs are
// immutable, SRI-pinned and reused from the HTTP cache by /client.html.
function prefetchConferenceAssets(){
  const paths=[
    "/endpoint-media/reference_browser_media_installer.js",
    "/endpoint-wasm/ucr_endpoint_wasm.js",
    "/endpoint-wasm/ucr_endpoint_wasm_bg.wasm",
  ];
  for(const route of paths){
    try{
      if(document.head.querySelector('link[data-ucr-preconf="'+route+'"]'))continue;
      const revisioned=revisionedAsset(route);
      const link=document.createElement("link");
      link.rel="preload";
      link.href=revisioned?.url??route;
      link.as=route.endsWith(".wasm")?"fetch":"script";
      link.crossOrigin="anonymous";
      if(revisioned)link.integrity=revisioned.integrity;
      link.dataset.ucrPreconf=route;
      document.head.append(link);
    }catch(_){}
  }
}
async function dial(contact,media) {
  if (active && active.call.state !== "terminated") {
    throw Error("сначала завершите текущий вызов");
  }
  // If a reload's canonical inspection failed transiently, a pending Call
  // may still be ringing. Do not create a second Call before it is resolved.
  if (activeCallLocator() !== null) {
    throw Error("сначала дождитесь проверки или завершите незавершённый вызов");
  }
  const key = contact.id + ":" + media;
  const requestId = idempotency.get(key) ?? crypto.randomUUID();
  idempotency.set(key,requestId);
  message("Соединяем с собеседником…");
  // Public revision-pinned WASM is safe to prepare while the peer is ringing.
  // Do not await it here: Call creation and Device authorization remain owned
  // by the canonical BFF, and this preload cannot request keys or media.
  void mlsWasm().catch(()=>{});
  if(typeof prefetchConferenceAssets==="function")prefetchConferenceAssets();
  // Re-establish device authority before making an irreversible canonical Call.
  // A stale cookie must not create a Call which the UI then fails to display.
  const scope=accountScope, generation=uiAuthGeneration;
  const session = await restoreSession();
  if(!scope || scope!==accountScope || generation!==uiAuthGeneration ||
     principalScope(session)!==scope)throw Error("Device changed before Call creation");
  const call = await calls.start(contact.id,media,requestId);
  // The Call owner may have committed before a concurrent logout/revocation.
  // Never repaint that stale Call under a new or unauthenticated Device.
  if(scope!==accountScope || generation!==uiAuthGeneration)
    throw Error("Device changed during Call creation; inspect the prior Call before retry");
  active = {call,identity:session.participantId};
  rememberActiveCall(call,session.participantId);
  showActive();
  // The calling panel sits ABOVE the contact list. Bring the confirmed new
  // Call into view instead of making a working button appear to do nothing.
  if(typeof document!=="undefined")
    document.querySelector?.("#pl-current-call")?.scrollIntoView?.({behavior:"smooth",block:"start"});
  message("Вызов создан. Ожидается реальное принятие другим участником.");
  watchOutgoingAnswer(call.callId);
  void prestageCallerMls(session,call.callId).catch(error=>
    authDiagnostic("mls_prestage","failed",error,{mlsPhase:"prestage"}));
}
// The caller learns the callee's ACCEPT only by reading the canonical Call.
// The periodic refresh does so every 2.4 s, which alone delayed MLS setup by
// up to 2.4 s after every accepted call. While OUR outgoing Call rings, read
// just that Call (one server-authorized request) every ~300 ms, bounded to
// one minute; any change hands over to the normal fully fenced refresh().
// Errors stop the watch and leave periodic polling as the only path.
async function watchOutgoingAnswer(callId) {
  if (typeof setTimeout !== "function") return;
  const scope = accountScope, generation = uiAuthGeneration;
  const until = Date.now() + 60000;
  const ringing = () => !navigating && scope === accountScope &&
    generation === uiAuthGeneration && active?.call?.callId === callId &&
    ["inviting","ringing"].includes(active.call.state);
  while (ringing() && Date.now() < until) {
    await new Promise(resolve => setTimeout(resolve, 300));
    if (!ringing()) return;
    const known = active.call.state;
    let fresh;
    try { fresh = await calls.inspect(callId); } catch (error) { return; }
    if (!ringing()) return;
    if (fresh?.callId === callId && fresh.state !== known) {
      void refresh().catch(err => authDiagnostic("periodic_refresh","failed",err));
      return;
    }
  }
}
// Incoming alerts reflect only the authenticated Call owner's verified list.
// A tab title remains visible without prompting for browser notification grants.
const ordinaryPageTitle = typeof document === "undefined" ? "PetrelLink" : document.title;
function renderIncoming(items) {
  const incomingPanel=document.querySelector?.("#pl-incoming");
  if(incomingPanel)incomingPanel.hidden=!accountScope||items.length===0;
  if (typeof document !== "undefined") document.title = items.length > 0 && accountScope
    ? "Входящий вызов · PetrelLink" : ordinaryPageTitle;
  const list = el("incoming");
  list.replaceChildren();
  for (const call of items) {
    const li = document.createElement("li");
    const heading = document.createElement("strong");
    heading.textContent = nameFor(call.callerIdentityId);
    const description = document.createElement("div");
    description.className = "identity";
    description.textContent = "Входящий " + (call.media==="video" ? "видеозвонок" : "звонок");
    const actions = document.createElement("div");
    actions.className = "actions";
    actions.append(
      btn("Принять",async () => {
        const scope=accountScope, generation=uiAuthGeneration;
        const locator=activeCallLocator();
        if(!scope)throw Error("Требуется подтверждённая Device-сессия");
        if (active && active.call.state !== "terminated") throw Error("вы уже участвуете в другом вызове");
        if (locator !== null) throw Error("сначала дождитесь проверки незавершённого вызова");
        // An HTTP failure may occur AFTER canonical acceptance. Preserve
        // only an expiring, same-tab locator for a later authorized inspect.
        if(call.calleeIdentityId!==plOwnIdentity)
          throw Error("Входящий Call не принадлежит текущему получателю");
        rememberActiveCall(call,plOwnIdentity,{acceptPending:true});
        // Overlap the public OpenMLS/WASM cold load with canonical acceptance.
        // No microphone, camera, key derivation or MLS roster mutation here.
        void mlsWasm().catch(()=>{});
        if(typeof prefetchConferenceAssets==="function")prefetchConferenceAssets();
        const pendingLocator=activeCallLocator();
        const result = await calls.signal(call.callId,"accept");
        if (!result || result.callId !== call.callId) throw Error("Call acceptance mismatch");
        // The server may have accepted this Call, but an old UI callback may
        // never install it under a new (even same-Device) login generation.
        if(accountScope!==scope || uiAuthGeneration!==generation ||
           activeCallLocator()!==pendingLocator || (active && active.call.state!=="terminated"))return;
        // Acceptance is already committed by the canonical Call owner. Save
        // only its same-tab locator BEFORE an auxiliary Device refresh: if
        // that refresh times out, the accepted Call can be inspected and
        // restored after reauthentication instead of becoming orphaned.
        // This locator grants no media or Call authority by itself.
        if(plOwnIdentity===result.calleeIdentityId && result.state!=="terminated")
          rememberActiveCall(result,plOwnIdentity);
        const acceptedLocator=activeCallLocator();
        const session = await host.resumeAuthenticatedDevice();
        if(principalScope(session)!==scope)throw Error("Device changed during Call acceptance");
        if(accountScope!==scope || uiAuthGeneration!==generation ||
           activeCallLocator()!==acceptedLocator || (active && active.call.state!=="terminated"))return;
        active = {call:result,identity:session.participantId};
        rememberActiveCall(result,session.participantId);
        showActive();
        if(typeof document!=="undefined")
          document.querySelector?.("#pl-current-call")?.scrollIntoView?.({behavior:"smooth",block:"start"});
        if (result.state === "active") {
          try { await beginMedia(result.callId); }
          catch (error) { message(mlsHint(error)); }
        }
      }),
      btn("Отклонить",async () => {
        await calls.signal(call.callId,"reject");
        await refresh();
      },"secondary"),
    );
    li.append(heading,description,actions);
    list.append(li);
  }
  if (!items.length) {
    const li = document.createElement("li");
    li.textContent = localize("Нет подтверждённых входящих вызовов.");
    list.append(li);
  }
}
async function refresh() {
  if (refreshing || navigating) return;
  // A response from an older login generation must not clear or overwrite a
  // newly authenticated Device, even when the server returns a late 401.
  const refreshScope=accountScope, refreshGeneration=uiAuthGeneration;
  refreshing = true;
  try {
    let user;
    try {
      user = await restoreSession();
    } catch (error) {
      if(refreshScope!==accountScope || refreshGeneration!==uiAuthGeneration || navigating)return;
      // Only an authorization/trust failure invalidates the visible identity.
      // Temporary network, rate-limit and 5xx failures keep the periodic
      // retry alive; no new Call/Join can succeed without server admission.
      const code=authHttpCode(error);
      if(!(error instanceof TypeError || [429,500,502,503].includes(code))){
        plClearAuthenticatedView();
      }
      throw error;
    }
    if(refreshScope!==accountScope || refreshGeneration!==uiAuthGeneration || navigating)return;
    if (accountScope !== principalScope(user)) {
      // Another tab may have changed Identity/Device while the UI was open.
      forgetActiveCall();
      plClearAuthenticatedView();
      throw Error("учётная запись сменилась — требуется повторная проверка");
    }
    if (!active) await restoreActiveCall(user);
    const verifiedGeneration=uiAuthGeneration;
    const incoming = await authTrace("incoming_calls",()=>calls.incoming());
    // Never paint a former Identity's incoming Calls after logout or Device switch.
    if (accountScope !== principalScope(user) ||
        uiAuthGeneration!==verifiedGeneration || navigating) return;
    renderIncoming(incoming);
    if (active) {
      // Snapshot the exact Call and Device generation before the async read.
      // A concurrent dial, accept, hangup, logout or replacement locator
      // must not be overwritten by a late response for the previous Call.
      const inspected = active;
      const inspectedCall = inspected.call;
      const inspectedScope = accountScope;
      const inspectedLocator = activeCallLocator();
      const fresh = await authTrace("inspect_call",()=>calls.inspect(inspectedCall.callId));
      if (accountScope !== inspectedScope || active !== inspected ||
          active.call !== inspectedCall ||
          activeCallLocator() !== inspectedLocator || navigating) return;
      if (fresh.callId !== inspectedCall.callId) throw Error("Call inspection mismatch");
      active = {...inspected,call:fresh};
      rememberCallInfo({callState:fresh.state,role:callRoleOf(active),grantPresent:false});
      showActive();
      if (fresh.state === "active") {
        try { await beginMedia(fresh.callId); }
        catch (error) { message(mlsHint(error)); }
      }
      if (fresh.state === "terminated") {
        forgetActiveCall(inspectedLocator);
        if (active.identity === fresh.callerIdentityId) clearRetryKey(fresh);
        void discardCallerPrestage(inspectedScope,fresh).catch(error=>
          authDiagnostic("mls_prestage","failed",error,{mlsPhase:"prestage"}));
        message("Вызов завершён сервером. Старая сессия больше не используется.");
      }
    }
  } finally {refreshing = false;}
}
async function initialize() {
  authDiagnostic("initialization","started");
  clearInterval(timer);
  message("Проверяем защищённый вход…");
  const user = await restoreSession();
  rememberBinding(user);
  void sweepStaleMlsPrestages().catch(error=>
    authDiagnostic("mls_prestage","failed",error,{mlsPhase:"prestage"}));
  const currentScope = principalScope(user);
  if (accountScope !== currentScope) {
    if (accountScope !== null) forgetActiveCall();
    // Switching user or Device must never reuse another identity's selected
    // Call, cached UI state, or in-flight idempotency keys.
    uiAuthGeneration++;
    accountScope = currentScope;
    knownContacts = [];
    idempotency.clear();
    active = null;
    showActive();
    renderIncoming([]);
    renderContacts([]);
    plBridges.setUcrContacts?.([]);
  }
  // All remaining async reads belong to this exact authenticated Device.
  // Explicit Logout or a later login invalidates their UI side effects.
  const verifiedGeneration=uiAuthGeneration;
  const requireCurrent=()=>{
    if(accountScope!==currentScope || uiAuthGeneration!==verifiedGeneration)
      throw new SessionSuperseded();
  };
  // A successful canonical Device sign-in is independent of auxiliary
  // contacts/devices reads. Do not leave a registered user on the signup screen.
  el("who").textContent = "Устройство подтверждено";
  plSetSignedIn(user.participantId);
  void plBridges.setVerifiedSession(user, verifiedGeneration);
  const optionalErrors=[];
  try {await authTrace("list_contacts",()=>updateContacts());}
  catch(error) {
    requireCurrent();
    optionalErrors.push("контакты");renderContacts([]);plBridges.setUcrContacts?.([]);
  }
  requireCurrent();
  try {await authTrace("list_devices",()=>updateDevices());}
  catch(error) {
    requireCurrent();
    optionalErrors.push("устройства");el("devices").replaceChildren();
  }
  requireCurrent();
  if(optionalErrors.length)message("Вы вошли. Временно не удалось загрузить: "+
    optionalErrors.join(", ")+". Повторите проверку входа.");
  // Successful device reauthentication is independent from Call state.
  // A malformed/stale canonical Call must not invalidate a trusted Device.
  message("Доверенное устройство подтверждено. Проверяем состояние вызовов…");
  try {
    await refresh();
    requireCurrent();
    message("Устройство подтверждено. Входящие звонки проверяются.");
  } catch (error) {
    requireCurrent();
    if (!handleMlsIntegrityError(error)) {
      message("Устройство подтверждено; проверка вызовов завершилась ошибкой: " +
        (error instanceof Error ? error.message : String(error)));
    }
  }
  // The single visibility listener is attached at module scope. Attaching
  // one per initialize() caused duplicate refreshes after reconnect/re-login.
  let pollTick = 0, pollFailures = 0, activeCallFastPollSince = 0;
  // Keep ordinary incoming polling at ~2.4 seconds. After canonical ACCEPT,
  // however, each participant advances the same endpoint-owned MLS handshake
  // through several sequential inspect/prepare steps. Waiting 2.5 seconds
  // between steps accounts for much of the observed 30-second call setup.
  // Briefly inspect the ACTIVE Call at 800 ms while media is not yet open.
  // This is only a scheduling optimization: it neither creates grants nor
  // changes signed Join, trusted Device, consent, MLS or E2EE authority.
  timer = setInterval(() => {
    // Poll while the page is hidden, too: a remote peer must be able to ring
    // without the recipient watching the foreground tab. Browser suspension
    // still requires a separate platform push delivery mechanism.
    if (busy || navigating) return;
    const activePending = active?.call?.state === "active" &&
      sessionStorage.getItem("ucrConferenceMediaActive") !== "1";
    if (activePending && !activeCallFastPollSince)
      activeCallFastPollSince = Date.now();
    if (!activePending) activeCallFastPollSince = 0;
    const fast = activePending && pollFailures === 0 &&
      Date.now() - activeCallFastPollSince < 20000;
    pollTick += 1;
    // Normal foreground 3*800=2400 ms; hidden 12*800=9600 ms.
    // An ACTIVE Call gets a bounded short window of fast inspection, even
    // when its tab is hidden. Errors immediately restore backoff.
    const every = fast ? 1 :
      Math.min(24, (document.hidden ? 12 : 3) * (1 << Math.min(pollFailures, 3)));
    if (pollTick % every !== 0) return;
    void refresh().then(() => { pollFailures = 0; }, err => {
      pollFailures += 1;
      authDiagnostic("periodic_refresh","failed",err);
      if (handleMlsIntegrityError(err)) return;
      // Retain the authenticated device and keep polling rather than requiring
      // fresh registration. Do not bypass server-side Call authority.
      message("Устройство авторизовано; ошибка проверки вызовов: " +
        (err instanceof Error ? err.message : String(err)));
    });
  },800);
  startIncomingCallWake();
}
// Item C6: incoming-call / rendezvous wake-up (server flag
// UCR_FIRST_PARTY_CALL_WAIT, default on, `=0` opts out). The long-poll
// response carries no Call data; it only triggers the same authorized
// refresh() the periodic poller runs and ends an MLS rendezvous sleep early.
// The periodic polling above always keeps running, so it is the automatic
// fallback: 404 (opted out) or a malformed answer stops the wake-up for this
// page; three failures in a row pause it for CALL_WAIT_RETRY_MS, then it
// re-probes. No third-party push service.
let incomingWakeGeneration = 0, incomingWakeController = null;
const CALL_WAIT_RETRY_MS = 60000;
// A pending MLS rendezvous sleep; a canonical revision change ends it early.
let mlsPeerWake = null;
function mlsPeerWait(ms) {
  return new Promise(resolve => {
    const done = () => {
      clearTimeout(timeout);
      if (mlsPeerWake === done) mlsPeerWake = null;
      resolve();
    };
    const timeout = setTimeout(done, ms);
    mlsPeerWake = done;
  });
}
function stopIncomingCallWake() {
  // A previous Device's outstanding 15-second wait is actual server work,
  // even if its delayed result cannot repaint the UI. Cancel it promptly
  // on logout, account switch, pagehide or new authenticated initialization.
  ++incomingWakeGeneration;
  if(incomingWakeController)incomingWakeController.abort();
  incomingWakeController=null;
}
function startIncomingCallWake() {
  stopIncomingCallWake();
  if(!accountScope)return;
  const generation = incomingWakeGeneration;
  const authGeneration = uiAuthGeneration;
  const controller = new AbortController();
  incomingWakeController=controller;
  void (async () => {
    let since = null, failures = 0;
    try {
    while (!controller.signal.aborted && generation === incomingWakeGeneration &&
           authGeneration === uiAuthGeneration && accountScope) {
      let response;
      try {
        response = await fetch("/v1/first-party/call/wait" + (since === null ? "" : "/" + since),
          {method:"GET",credentials:"same-origin",cache:"no-store",redirect:"error",
           signal:controller.signal});
      } catch (error) {
        if(controller.signal.aborted)return;
        response = null;
      }
      if (generation !== incomingWakeGeneration || authGeneration !== uiAuthGeneration) return;
      if (response && response.status === 404) return;
      if (!response || !response.ok) {
        failures += 1;
        const pause = failures >= 3 ? CALL_WAIT_RETRY_MS : 2500 * failures;
        if (failures >= 3) failures = 0;
        await new Promise(resolve => setTimeout(resolve, pause));
        continue;
      }
      failures = 0;
      let result;
      try { result = await response.json(); } catch (error) { return; }
      if (!result || typeof result.revision !== "string" || !/^[0-9]{1,20}$/.test(result.revision)) return;
      const changed = since !== null && result.changed === true;
      since = result.revision;
      if (changed && mlsPeerWake) mlsPeerWake();
      if (changed && !busy && !navigating) {
        void refresh().catch(err => {
          if(generation===incomingWakeGeneration &&
             authGeneration===uiAuthGeneration && accountScope)
            authDiagnostic("periodic_refresh","failed",err);
        });
      }
    }
    } finally {
      if(incomingWakeController===controller)incomingWakeController=null;
    }
  })();
}
el("device-login").addEventListener("submit", event => {
  event.preventDefault();
  void run(async () => {
    const binding = {
      tenantId:el("login-tenant").value.trim(),
      namespaceId:el("login-namespace").value.trim() || null,
      participantId:el("login-identity").value.trim(),
      deviceId:el("login-device").value.trim(),
    };
    message("Проверка владения существующим защищённым Device…");
    const verified = await authTrace("device_reauthentication",()=>authenticateUcrFirstPartyDevice(vault,{
      origin:location.origin,
    },binding));
    if (principalScope(verified)!==principalScope(binding)) {
      throw Error("сервер вернул другую Identity или Device");
    }
    rememberBinding(verified);
    await initialize();
  });
});
// A manual retry must be visible immediately, even when another action is busy.
// The existing init lock prevents duplicate requests; explain this next to the button.
el("retry").addEventListener("click",() => {
  const control = el("retry");
  control.textContent = busy ? "Проверка уже выполняется…" : "Проверяем вход…";
  control.disabled = true;
  message(busy ? "Проверка входа уже выполняется. Дождитесь результата." : "Повторная проверка защищённого устройства…");
  if (busy || navigating) {
    control.disabled = false;
    control.textContent = "Повторить проверку входа";
    return;
  }
  void run(initialize).finally(() => {
    control.disabled = false;
    control.textContent = "Повторить проверку входа";
  });
});
el("new-contact").addEventListener("submit", event => {
  event.preventDefault();
  void run(async () => {
    const name = el("contact-name").value.trim();
    const peer = el("contact-peer").value.trim();
    if(!accountScope || !plOwnIdentity)throw Error("Сначала войдите в свой профиль.");
    if(peer===plOwnIdentity)throw Error("Нельзя добавить собственный профиль.");
    if(knownContacts.some(contact=>contact.peerIdentityId===peer)){
      throw Error("Этот человек уже добавлен в контакты.");
    }
    await calls.addContact(name,peer);
    resetPhonebook();
    el("pl-add-by-invite").open=false;
    el("new-contact").reset();
    delete el("contact-peer").dataset.invitedContact;
    el("pl-invite-help").hidden=true;
    // Never retain the unverified invitation locator in a shareable URL.
    if(new URLSearchParams(location.search).has("contact")){
      const clean=new URL(location.href);
      clean.searchParams.delete("contact");
      history.replaceState(null,"",clean.href);
    }
    await updateContacts();
    message("Контакт добавлен. Теперь выберите аудио- или видеозвонок.");
  });
});
// Mark termination before the network request: an in-flight refresh or signed
// Join must never publish media after the user has requested hangup/cancel.
async function terminateActiveCall() {
  if (!active || active.terminationInFlight || active.call.state === "terminated") return;
  const selected = active;
  const callId = selected.call.callId;
  const scope = accountScope;
  const state = selected.call.state;
  const action = state === "active" || state === "reconnecting" ? "hangup" : "cancel";
  // A transport failure leaves the server outcome unknown. Preserve the
  // stop intent across retries and periodic Call inspection; never resume
  // signed Join or media merely because a network request failed.
  selected.terminating = true;
  const locator = rememberStopIntent(callId);
  selected.terminationInFlight = true;
  try {
    const result = await calls.signal(callId,action);
    if (!result || result.callId !== callId) throw Error("Call termination mismatch");
    // An old response must not replace a newer Call or mutate another Device.
    if (accountScope !== scope || !active || active.call.callId !== callId ||
        activeCallLocator() !== locator) return;
    active = {...active,call:result,
      terminating:result.state !== "terminated",terminationInFlight:false};
    if (result.state === "terminated") {
      forgetActiveCall(locator);
      if (active.identity === result.callerIdentityId) clearRetryKey(result);
      void discardCallerPrestage(scope,result).catch(error=>
        authDiagnostic("mls_prestage","failed",error,{mlsPhase:"prestage"}));
    }
    showActive();
    message(result.state === "terminated"
      ? "Завершение вызова подтверждено каноническим сервером."
      : "Завершение ещё не подтверждено. Медиа заблокировано; повторите действие.");
  } finally {
    // Clear only the in-flight lock. A failed/ambiguous response MUST NOT
    // clear the user's stop fence; the button remains available for retry.
    if (accountScope === scope && active && active.call.callId === callId &&
        activeCallLocator() === locator) active.terminationInFlight = false;
  }
}
// Hangup must bypass the ordinary UI busy lock: accepting an incoming Call
// holds that lock while its signed Join is still in flight. A user click must
// fence that Join immediately rather than being silently discarded.
el("cancel").addEventListener("click", () => {
  void terminateActiveCall().catch(error => {
    message("Действие не подтверждено: " +
      (error instanceof Error ? error.message : String(error)));
  });
});

el("signup").addEventListener("click",()=>void run(async()=>{
  message("Создаём защищённый профиль…");
  const result=await registerUcrFirstPartyUser(vault,{origin:location.origin});
  showRecovery(result.recoveryCode);
  el("login-tenant").value=result.binding.tenantId;
  el("login-identity").value=result.binding.participantId;
  el("login-device").value=result.binding.deviceId;
  rememberBinding(result.binding);
  await initialize();
}));
el("recover-form").addEventListener("submit",event=>{
  event.preventDefault();
  void run(async()=>{
    const result=await recoverUcrFirstPartyDevice(vault,{origin:location.origin},
      el("recover-identity").value.trim(),el("recover-code").value.trim());
    el("recover-code").value="";
    showRecovery(result.recoveryCode);
    el("login-tenant").value=result.binding.tenantId;
    el("login-identity").value=result.binding.participantId;
    el("login-device").value=result.binding.deviceId;
    rememberBinding(result.binding);
    await initialize();
  });
});
// A recovery code is a secret: show a manual fallback only in its existing
// secure form field; never put it in a URL, log, diagnostic, or popup.
el("copy-recovery").addEventListener("click",()=>{
  void (async()=>{
    const field=el("recovery-code");
    if(!field.value){message("Сначала создайте или обновите код восстановления.");return;}
    try{
      if(typeof navigator.clipboard?.writeText!=="function")throw Error("clipboard unavailable");
      await navigator.clipboard.writeText(field.value);
      message("Код скопирован. Сохраните его в защищённом месте.");
    }catch(_){
      field.focus();field.select();
      message("Буфер обмена заблокирован. Код выделен: нажмите Ctrl+C или используйте «Копировать».");
    }
  })();
});
el("rotate-recovery").addEventListener("click",()=>void run(async()=>{
  const code=await host.rotateRecoveryCode();
  showRecovery(code);
}));
// Logout is a security action, not a regular UI mutation. A slow dial,
// incoming acceptance, or MLS preflight may hold the ordinary busy lock;
// never discard the user's Logout click while that work is pending.
let logoutInFlight=false;
el("logout").addEventListener("click",()=>{
  if(logoutInFlight)return;
  logoutInFlight=true;
  // Synchronously fence all old Call/Join continuations BEFORE any await.
  forgetBinding();
  forgetActiveCall();
  plClearAuthenticatedView();
  const logoutGeneration=uiAuthGeneration;
  void (async()=>{
    try{
      await host.logout();
      if(uiAuthGeneration===logoutGeneration&&!accountScope){
        el("who").textContent="Вы вышли из учётной записи.";
        message("Серверная сессия закрыта. Приватный ключ остаётся на устройстве для повторного входа.");
      }
    }catch(error){
      // HttpOnly cookies cannot be cleared by client JavaScript. Never claim
      // that server Logout succeeded after an ambiguous network failure, or
      // let an old Logout repaint a newer account/session.
      if(uiAuthGeneration===logoutGeneration&&!accountScope)
        message("Локальный доступ закрыт, но выход на сервере не подтверждён: "+
          (error instanceof Error?error.message:String(error)));
    }finally{logoutInFlight=false;}
  })();
});

// Mobile tabs become hidden during permission prompts and app switching.
// Catch up immediately on foreground instead of waiting for the next interval.
// One global foreground listener for every login generation. The canonical
// refresh lock coalesces concurrent wake/interval work; stale errors never
// modify the next account's UI.
document.addEventListener("visibilitychange",()=>{
  if(document.hidden || !accountScope || navigating || busy)return;
  const scope=accountScope,generation=uiAuthGeneration;
  void refresh().catch(error=>{
    if(scope!==accountScope || generation!==uiAuthGeneration)return;
    authDiagnostic("visibility_refresh","failed",error);
    if(!handleMlsIntegrityError(error))
      message("Не удалось обновить состояние звонков. Повторите проверку входа.");
  });
});
// A back/forward-cache restore does not re-execute this module. Reestablish
// both canonical authenticated polling paths once, with a fresh Device check.
window.addEventListener("pagehide", () => {
  clearInterval(timer);
  timer=null;
  stopIncomingCallWake();
});
window.addEventListener("pageshow", event => {
  if(!event.persisted || !accountScope || navigating || busy || logoutInFlight || timer)return;
  busy=true;
  void initialize().catch(error => {
    if(error instanceof SessionSuperseded)return;
    authDiagnostic("bfcache_restore","failed",error);
    message("После возврата на страницу проверка входящих звонков не удалась. Повторите проверку входа.");
  }).finally(()=>{busy=false;});
});
function explainEntryFailure(error) {
  // A committed signup/recovery can fail to obtain a session under capacity.
  // Hide stale identity data, but retain the one-time recovery credential.
  plClearAuthenticatedView(true);
  const detail = error instanceof Error ? error.message : String(error);
  let hint = "Войдите с доверенного устройства, создайте учётную запись или восстановите доступ.";
  if (/HTTP 503/.test(detail)) hint = "Сервер входа не подключён: запустите first-party BFF.";
  else if (/HTTP 403/.test(detail)) hint = "Origin не совпадает с публичным HTTPS-адресом сервера.";
  else if (location.protocol !== "https:") hint += " Для защищённой сессии нужен HTTPS.";
  el("who").textContent = "Нет подтверждённой сессии. " + hint;
}
void (async () => {
  if (busy || navigating) return;
  busy = true;
  try { await initialize(); }
  catch (error) {
    if(!(error instanceof SessionSuperseded)){
      explainEntryFailure(error);
      message("Действие не подтверждено: " + (error instanceof Error ? error.message : String(error)));
    }
  }
  finally { busy = false; }
})();

/* BEGIN PETRELLINK-CONSUMER-20261113-V3 - presentation only, canonical auth/calls remain in start.js */
const PL_UI_KEY='petrellink.ui.preferences.v1';
const plUI=id=>document.getElementById(id);
const plQuickPanel=plUI('pl-quick-panel'),plQuickName=plUI('pl-quick-name');
const plQuickVideo=plUI('pl-quick-video'),plQuickMic=plUI('pl-quick-mic');
const plQuickRelay=plUI('pl-quick-relay');
const plQuickAction=plUI('pl-quick-action'),plQuickHint=plUI('pl-quick-hint');
function plUiRead(){
  try{const x=JSON.parse(localStorage.getItem(PL_UI_KEY)||'{}');
    if(!x||typeof x!=='object'||Array.isArray(x))return {};
    return {name:typeof x.name==='string'?x.name.slice(0,40):'',video:x.video!==false,mic:x.mic!==false,relayOnly:x.relayOnly===true};
  }catch(_){return {};}
}
function plUiSave(){
  try{localStorage.setItem(PL_UI_KEY,JSON.stringify({name:plQuickName.value.trim().slice(0,40),video:plQuickVideo.checked,mic:plQuickMic.checked,relayOnly:plQuickRelay.checked}));}
  catch(_){
    message(document.documentElement.lang==="en"?"Call preferences apply in this tab only.":"Настройки звонка действуют только в этой вкладке.");
  }
}
function plUiPreferredButtons(){
  const video=plQuickVideo.checked;
  document.querySelectorAll('#contacts .pl-contact-card').forEach(li=>{
    const buttons=li.querySelectorAll('.actions>button');
    if(buttons.length<2)return;
    buttons[0].classList.toggle('pl-preferred-action',!video);
    buttons[1].classList.toggle('pl-preferred-action',video);
  });
}
const plUiText={
 ru:{calls:'Звонки',broadcast:'Эфир',title:'Всё готово для общения',subtitle:'Вам понадобится только знакомый человек.',name:'Как подписать этот браузер? (видно только вам)',video:'Видеозвонок',mic:'Микрофон',relay:'Повышенная приватность. Только через TURN, без сохранения диагностики в браузере. Без TURN звонок не подключится.',secure:'🔒 Защищённое соединение · Без установки приложения',join:'Выбрать, кому позвонить',signup:'Создать защищённый профиль',hintIn:'Выберите контакт ниже. Камера и микрофон потребуют вашего разрешения.',hintOut:'Первое устройство регистрируется защищённым способом. Имя остаётся только в этом браузере.'},
 en:{calls:'Calls',broadcast:'Live',title:'Ready to connect',subtitle:'All you need is someone you know.',name:'Name for this browser (visible only to you)',video:'Video call',mic:'Microphone',relay:'Higher privacy. TURN only, no browser diagnostic history. Without TURN the call will not connect.',secure:'🔒 Secure connection · No app required',join:'Choose someone to call',signup:'Create a secure profile',hintIn:'Choose a contact below. Camera and microphone require your permission.',hintOut:'Your first device will be enrolled securely. This name stays in this browser.'}
};
function plUiSync(){
 const signed=document.body.classList.contains('pl-signed-in');
 const english=document.documentElement.lang==='en';
 const words=plUiText[english?'en':'ru'];
 document.querySelectorAll('[data-pl-ui]').forEach(node=>{const key=node.getAttribute('data-pl-ui');if(Object.hasOwn(words,key))node.textContent=words[key];});
 plQuickName.placeholder=english?'Your name':'Ваше имя';
 const hasContacts=knownContacts.length>0;
 plQuickAction.textContent=signed?(hasContacts?words.join:(english?'Invite someone':'Пригласить друга')):words.signup;
 plQuickHint.textContent=signed?words.hintIn:words.hintOut;
 // This nickname is local presentation only. It cannot become a Call,
 // Device, tenant or signing identity and is never sent to the BFF.
 const localDevice=plUI('pl-friendly-identity');
 if(localDevice&&signed){
   const alias=plQuickName.value.trim().slice(0,40);
   const text=alias
     ?(english?'This browser: ':'Этот браузер: ')+alias+
       (english?'. Choose a contact below.':'. Выберите контакт ниже.')
     :(english?'Profile active. Invite a friend or choose a contact.':
       'Профиль активен. Пригласите знакомого или выберите контакт для звонка.');
   localDevice.textContent=text;
   localDevice.dataset.plOriginalText=text;
 }
 plQuickPanel.classList.toggle('pl-quick-signed-in',signed);
 plUiPreferredButtons();
}
const plSavedUi=plUiRead();
plQuickName.value=plSavedUi.name||'';
plQuickVideo.checked=plSavedUi.video!==false;
plQuickMic.checked=plSavedUi.mic!==false;
plQuickRelay.checked=plSavedUi.relayOnly===true;
for(const input of [plQuickName,plQuickVideo,plQuickMic,plQuickRelay]){
 input.addEventListener('input',()=>{plUiSave();plUiPreferredButtons();});
 input.addEventListener('change',()=>{plUiSave();plUiPreferredButtons();});
}
plUI('contacts').addEventListener('click',event=>{
 const target=event.target instanceof Element?event.target.closest('button'):null;
 const actions=target?.parentElement;
 if(!actions?.classList.contains('actions')||!actions.parentElement?.classList.contains('pl-contact-card'))return;
 const buttons=[...actions.querySelectorAll(':scope > button')];
 const n=buttons.indexOf(target);
 if(n!==0&&n!==1)return;
 plQuickVideo.checked=n===1;plUiSave();
},true);
el("pl-quick-action").addEventListener("click",()=>{
 plUiSave();
 if(!document.body.classList.contains('pl-signed-in')){
  const signup=plUI('signup');
  if(signup&&!signup.disabled&&!signup.hidden){signup.click();return;}
  plUI('pl-advanced')?.setAttribute('open','');
  plUI('pl-onboard')?.scrollIntoView({block:'start',behavior:'smooth'});return;
 }
 const contacts=plUI('pl-contacts');if(!contacts||contacts.hidden)return;
 contacts.scrollIntoView({block:'start',behavior:'smooth'});
 if(!knownContacts.length){
  // Keep Web Share API inside the original user gesture for a truly empty book.
  void plShareInvite();
 }else{
  // An empty filtered list is not an empty address book: clear the filter
  // rather than sending an unrelated invitation.
  const search=plUI('pl-contacts-filter');
  if(search){search.value='';renderContacts(knownContacts);search.focus({preventScroll:true});}
 }
});
const plUiObserver=new MutationObserver(records=>{
 if(records.some(r=>r.attributeName==='hidden'||r.attributeName==='class'||r.type==='childList'))queueMicrotask(plUiSync);
});
for(const id of ['pl-new-user','pl-user-cabinet','pl-contacts','contacts','pl-incoming']){
 const node=plUI(id);
 if(node)plUiObserver.observe(node,{attributes:true,attributeFilter:['hidden'],childList:id==='contacts'});
}
plUiObserver.observe(document.body,{attributes:true,attributeFilter:['class']});
plUI('pl-language')?.addEventListener('change',()=>queueMicrotask(plUiSync));
plUiSync();
/* END PETRELLINK-CONSUMER-20261113-V3 */
