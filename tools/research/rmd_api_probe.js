function kraw(a){ return BigInt(lara.kread64('0x'+a.toString(16))); }
function norm(v){ if (typeof v === 'bigint') v='0x'+v.toString(16); return BigInt(lara.stripPtr(String(v))); }
function kptr(a){ return norm(kraw(a)); }
var out={};
out.sb=lara.rc.initSpringboard();
var flagAddr=null;
try {
  var my=lara.ownProc(); var proc=BigInt(lara.stripPtr(my.proc));
  var ro=kptr(proc+24n), task=kptr(ro+8n), vm=kptr(task+40n);
  var first=kptr(vm); flagAddr=kraw(first+16n)+0x805140n;
  lara.writeBytes('0x'+flagAddr.toString(16),[1,0,0,0]);
} catch(e){ out.flagErr=String(e); }
if(!out.flagErr){
  try { if(!lara.procExists('remotemanagementd')) lara.notify('com.apple.remotemanagement.accountsChanged'); } catch(e){}
  var up=false; for(var i=0;i<150;i++){ if(lara.procExists('remotemanagementd')){up=true;break;} lara.sleep(20); }
  out.up=up; out.pid=lara.pidOf('remotemanagementd');
  if(up){
    try{ out.init=lara.rc.initDaemon(); }catch(e){ out.initErr=String(e); }
  }
  try{ lara.writeBytes('0x'+flagAddr.toString(16),[0,0,0,0]); }catch(e){}
  if(out.init && out.init.ok){
    var p='remotemanagementd';
    // loaded images
    try{
      var cntAddr=lara.rc.dlsymStripped(p,'_dyld_image_count');
      var nameAddr=lara.rc.dlsymStripped(p,'_dyld_get_image_name');
      var n=Number(lara.hexToBigInt(lara.rc.callAddr(p,cntAddr,[])));
      out.images=[];
      for(var i=0;i<n;i++){
        var np=lara.rc.callAddr(p,nameAddr,[i]);
        if(np==='0x0'||np===0||np==='0') continue;
        var s=lara.rc.readCString(p,np,256);
        if(/RemoteManagement|ScreenTime|ManagedSettings|CoreData|SQLite|FamilyControls|ManagedConfiguration|DMC|Trusted|Accounts|CoreServices/i.test(s)) out.images.push(s);
      }
    }catch(e){ out.imagesErr=String(e); }
    // candidate classes
    var cands=['RMAdminStore','RMAdminStoreService','RMStoreDeclaration','RMStoreConfiguration','RMConfiguration','RMModelDeclarationBase','RMModelConfigurationBase','RMDeclaration','RMPolicyStore','RMStatusPublisher','RMSubscriber','RMStoreXPCConnection','RMStoreUtility','RMConfigurationSubscriber','RMConfigurationSubscriberClient','RMConfigurationSubscriberDescription','RMModelApplicationStoreDeclaration','RMModelAccountSettingsDeclaration','RMModelPasscodeSettingsDeclaration','RMAdminStoreChanges','RMAdminStoreSnapshot','STPersistenceController','STBlueprint','STBlueprintConfiguration','STCoreOrganization','STCoreOrganizationSettings','STCoreUser','STUserDeviceState','STScreenTimeSettings','ManagedSettingsStore','ManagedSettingsAgent'];
    out.classes={};
    for(var j=0;j<cands.length;j++){
      try{ out.classes[cands[j]]=lara.rc.classAddr(p,cands[j]); }catch(e){ out.classes[cands[j]]='missing'; }
    }
  }
}
JSON.stringify(out);
