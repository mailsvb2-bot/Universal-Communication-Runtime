// Canonical browser transport-leg lease transitions. This module owns only
// transport offer/grant fencing; capture, E2EE, media budgets and recovery
// policy remain with their existing owners. State is the current session's
// startWebRtc record, not another call/session registry.
(() => {
  "use strict";
  const OFFER=/^[A-Za-z0-9_-]{43}$/;
  const CLAIM_SCOPE=["tenant_id","namespace_id","call_id","participant_kind","participant_id","device_id","session_id"];
  const sameScope=(left,right)=>!!left&&!!right&&typeof left.session_id==="string"&&
    CLAIM_SCOPE.every(key=>left[key]===right[key]);
  const current=(state,owner)=>!!owner&&state.offerOwner===owner&&state.offerId===owner.offerId;
  function replace(state,next){
    // No code may split these two compatibility fields through async awaits.
    state.offerOwner=next;
    state.offerId=next?.offerId??null;
    return next;
  }
  function install(state,offerId,claims,token){
    if(typeof offerId!=="string"||!OFFER.test(offerId)||!claims||typeof claims.session_id!=="string"||!claims.session_id||typeof token!=="string"||!token)
      throw Error("Invalid WebRTC transport authority");
    return replace(state,Object.freeze({offerId,claims:Object.freeze({...claims}),token}));
  }
  function rotate(state,owner,offerId){
    if(!current(state,owner)||typeof offerId!=="string"||!OFFER.test(offerId))
      throw Error("WebRTC offer changed before ICE restart commitment");
    return replace(state,Object.freeze({offerId,claims:owner.claims,token:owner.token}));
  }
  function renew(state,owner,previousToken,nextToken){
    if(!current(state,owner)||owner.token!==previousToken||typeof nextToken!=="string"||!nextToken||nextToken===previousToken)
      throw Error("WebRTC offer changed during grant renewal");
    return replace(state,Object.freeze({...owner,token:nextToken}));
  }
  function retire(state,owner,{offerId,claims,token,confirmed}){
    if(state.offerId!==offerId)return false;
    const active=state.offerOwner;
    if(active){
      if(active.offerId!==offerId||!sameScope(active.claims,claims))return false;
      // A late denied request using a revoked grant cannot retire its renewed
      // successor. A confirmed exact same-scope close/absence can retire it.
      if(!confirmed&&(active!==owner||active.token!==token))return false;
    }else if(owner){
      return false;
    }
    replace(state,null);return true;
  }
  globalThis.UcrTransportLegOwner=Object.freeze({install,rotate,renew,retire});
})();
