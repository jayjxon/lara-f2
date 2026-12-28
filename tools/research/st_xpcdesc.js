function hx(v){ return '0x'+v.toString(16); }
function dlsymS(p,n){ return lara.rc.dlsymStripped(p,n); }
function callA(p,addr,args){ return lara.rc.callAddr(p,addr,args); }
function bytesToStr(b){ var s=''; for(var i=0;i<b.length;i++) s+=String.fromCharCode(b[i]); return s; }
function toN(s){ return BigInt.asIntN(64, lara.hexToBigInt(s)); }
var out={};
out.sb=lara.rc.initSpringboard();
if(!lara.procExists("ScreenTimeAgent")){ lara.notify("com.apple.ScreenTimeSettingsAgent.StartAppMonitorNotification"); for(var i=0;i<100&&!lara.procExists("ScreenTimeAgent");i++) lara.sleep(20); }
out.alive=lara.procExists("ScreenTimeAgent"); out.pid=lara.pidOf("ScreenTimeAgent");
if(out.alive){
  var signedNotify=lara.dlsymSigned("notify_post");
  var ctx=lara.allocString("com.apple.ScreenTimeSettingsAgent.StartAppMonitorNotification");
  var q=lara.callNative("dispatch_get_global_queue",[0,0]);
  for (var ms=800; ms<=30000; ms+=800) { var when=lara.callNative("dispatch_time",[0,ms*1000000]); lara.callNative("dispatch_after_f",[when,q,ctx,signedNotify]); }
  out.init=lara.rc.initProcess("ScreenTimeAgent","com.apple.ScreenTimeAgent","");
  if(out.init && out.init.ok){
    var p="ScreenTimeAgent";
    var msgD=dlsymS(p,"objc_msgSend"), f_strlen=dlsymS(p,"strlen"), f_memcpy=dlsymS(p,"memcpy");
    var selCache={};
    function sel(n){ if(!selCache[n]) selCache[n]=lara.rc.selAddr(p,n); return selCache[n]; }
    function msg(obj,name,args){ return callA(p,msgD,[obj,sel(name)].concat(args||[])); }
    function readStr(ptr){ var len=Number(toN(callA(p,f_strlen,[ptr]))); if(len<=0) return ""; var buf=lara.rc.alloc(p,len+1); callA(p,f_memcpy,[buf,ptr,len+1]); var b64=lara.rc.memReadBase64(p,buf,len); lara.rc.free(p,buf); return bytesToStr(lara.base64ToBytes(b64)); }
    function nss(ns){ if(!ns||ns==='0x0') return null; return readStr(msg(ns,"UTF8String",[])); }
    function desc(obj){ if(!obj||obj==='0x0') return null; try{ return nss(msg(obj,"description",[])); }catch(e){ return 'ERR '+e; } }
    try{
      var cfgCls=lara.rc.classAddr(p,"STPersistenceConfiguration");
      var url=msg(cfgCls,"managedObjectModelURL",[]);
      out.modelURL={ptr:url, desc:desc(url), abs:url&&url!=='0x0'?nss(msg(msg(url,"absoluteString",[]),"UTF8String",[])):null};
      var model=msg(cfgCls,"managedObjectModel",[]);
      out.model=model;
      if(model && model!=='0x0'){ out.modelDesc=desc(model); }
      var sd=msg(cfgCls,"localPersistentXPCStoreDescription",[]);
      out.sd=sd;
      out.sdDesc=desc(sd);
      if(sd && sd!=='0x0'){
        out.sdType=desc(msg(sd,"type",[]));
        var u=msg(sd,"URL",[]); out.sdURL={ptr:u, desc:desc(u), abs:u&&u!=='0x0'?nss(msg(msg(u,"absoluteString",[]),"UTF8String",[])):null};
        out.sdConfig=desc(msg(sd,"configuration",[]));
        out.sdOptions=desc(msg(sd,"options",[]));
        out.sdAsync=Number(toN(msg(sd,"shouldAddStoreAsynchronously",[])));
        out.sdMigrate=Number(toN(msg(sd,"shouldMigrateStoreAutomatically",[])));
      }
    }catch(e){ out.err=String(e); }
  }
}
JSON.stringify(out);
