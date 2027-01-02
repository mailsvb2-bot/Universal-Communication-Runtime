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
    state.standbyOwner=null;
    return replace(state,Object.freeze({offerId,claims:Object.freeze({...claims}),token}));
  }
  function rotate(state,owner,offerId){
    if(!current(state,owner)||typeof offerId!=="string"||!OFFER.test(offerId))
      throw Error("WebRTC offer changed before ICE restart commitment");
    state.standbyOwner=null;
    return replace(state,Object.freeze({offerId,claims:owner.claims,token:owner.token}));
  }
  function renew(state,owner,previousToken,nextToken){
    if(!current(state,owner)||owner.token!==previousToken||typeof nextToken!=="string"||!nextToken||nextToken===previousToken)
      throw Error("WebRTC offer changed during grant renewal");
    const next=replace(state,Object.freeze({...owner,token:nextToken}));
    // Same exact physical active offer and canonical grant scope. Only the
    // bearer rotates; a pending standby operation keeps its attempt identity.
    if(state.standbyOwner?.activeOwner===owner)
      state.standbyOwner=Object.freeze({...state.standbyOwner,activeOwner:next});
    return next;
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
    state.standbyOwner=null;
    replace(state,null);return true;
  }
  // One supplemental physical offer, still under the existing session lease.
  // The attempt object survives same-scope bearer renewal, not ICE rotation,
  // logical Leave or a replacement session. No separate media/key owner.
  function standbyCurrent(state,attempt){
    const record=state.standbyOwner;
    return record&&record.attempt===attempt&&current(state,record.activeOwner)?record:null;
  }
  function reserveStandby(state,owner){
    if(!current(state,owner)||state.standbyOwner)throw Error("WebRTC standby slot unavailable");
    const attempt=Object.freeze({});
    state.standbyOwner=Object.freeze({attempt,activeOwner:owner,offerId:null,phase:"preparing"});
    return attempt;
  }
  function bindStandbyOffer(state,attempt,offerId){
    const record=standbyCurrent(state,attempt);
    if(!record||typeof offerId!=="string"||!OFFER.test(offerId)||offerId===record.activeOwner.offerId||
       (record.offerId!==null&&record.offerId!==offerId))throw Error("WebRTC standby offer superseded");
    state.standbyOwner=Object.freeze({...record,offerId,phase:record.phase==="retiring"?"retiring":"prepared"});
    return state.standbyOwner;
  }
  function beginStandbyRetirement(state,attempt){
    const record=standbyCurrent(state,attempt);
    if(!record)return null;
    state.standbyOwner=Object.freeze({...record,phase:"retiring"});
    return state.standbyOwner;
  }
  function confirmStandbyRetirement(state,attempt,offerId,confirmed){
    const record=standbyCurrent(state,attempt);
    if(!record||record.phase!=="retiring"||record.offerId!==offerId||confirmed!==true)return false;
    state.standbyOwner=null;return true;
  }
  function promoteStandby(state,attempt,offerId){
    const record=standbyCurrent(state,attempt);
    if(!record||record.phase!=="prepared"||record.offerId!==offerId||!OFFER.test(offerId))
      throw Error("WebRTC standby promotion superseded");
    // The caller commits this only after exact server promotion acknowledgement.
    // The two active compatibility fields change in one synchronous boundary.
    state.standbyOwner=null;
    return replace(state,Object.freeze({offerId,claims:record.activeOwner.claims,token:record.activeOwner.token}));
  }
  globalThis.UcrTransportLegOwner=Object.freeze({install,rotate,renew,retire,standbyCurrent,reserveStandby,bindStandbyOffer,beginStandbyRetirement,confirmStandbyRetirement,promoteStandby});
})();
