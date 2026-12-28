function hx(v){ return '0x'+v.toString(16); }
function dlsymS(p,n){ return lara.rc.dlsymStripped(p,n); }
function callA(p,addr,args){ return lara.rc.callAddr(p,addr,args); }
function bytesToStr(b){ var s=''; for(var i=0;i<b.length;i++) s+=String.fromCharCode(b[i]); return s; }
function toN(s){ return BigInt.asIntN(64, lara.hexToBigInt(s)); }
var out={};
try { out.sb=lara.rc.initSpringboard(); } catch(e){ out.sbErr=String(e); }
if(!out.sbErr){
  var signedNotify=lara.dlsymSigned("notify_post");
  var ctx=lara.allocString("com.apple.ScreenTimeSettingsAgent.StartAppMonitorNotification");
  var q=lara.callNative("dispatch_get_global_queue",[0,0]);
  for (var ms=800; ms<=40000; ms+=800) {
    var when=lara.callNative("dispatch_time",[0,ms*1000000]);
    lara.callNative("dispatch_after_f",[when,q,ctx,signedNotify]);
  }
  out.init=lara.rc.initProcess("ScreenTimeAgent","com.apple.ScreenTimeAgent","");
  if(out.init && out.init.ok){
    var p="ScreenTimeAgent";
    var msgD=dlsymS(p,"objc_msgSend");
    var f_strlen=dlsymS(p,"strlen"), f_memcpy=dlsymS(p,"memcpy"), f_free=dlsymS(p,"free");
    var selCache={};
    function sel(n){ if(!selCache[n]) selCache[n]=lara.rc.selAddr(p,n); return selCache[n]; }
    function msg(obj, name, args){ return callA(p,msgD,[obj,sel(name)].concat(args||[])); }
    function readStr(ptr){
      var len=Number(toN(callA(p,f_strlen,[ptr])));
      if(len<=0) return "";
      var buf=lara.rc.alloc(p,len+1);
      callA(p,f_memcpy,[buf,ptr,len+1]);
      var b64=lara.rc.memReadBase64(p,buf,len);
      lara.rc.free(p,buf);
      return bytesToStr(lara.base64ToBytes(b64));
    }
    function nsstr(s){
      var cs=lara.rc.allocString(p,s);
      var cls=lara.rc.classAddr(p,"NSString");
      var o=msg(cls,"stringWithUTF8String:",[cs]);
      lara.rc.free(p,cs);
      return o;
    }
    function nsstrVal(ns){ var u=msg(ns,"UTF8String",[]); return readStr(u); }
    function readNSData(nsdata){
      var len=Number(toN(msg(nsdata,"length",[])));
      if(len<=0) return [];
      var bytesPtr=msg(nsdata,"bytes",[]);
      var buf=lara.rc.alloc(p,len);
      callA(p,f_memcpy,[buf,bytesPtr,len]);
      var b64=lara.rc.memReadBase64(p,buf,len);
      lara.rc.free(p,buf);
      return lara.base64ToBytes(b64);
    }
    try{
      var dpcCls=lara.rc.classAddr(p,"STDaemonPersistenceController");
      var dpc=msg(dpcCls,"alloc",[]);
      dpc=msg(dpc,"init",[]);
      out.dpc=dpc;
      out.hasLoaded0=Number(toN(msg(dpc,"hasStoreLoaded",[])))?true:false;
      try{ msg(dpc,"resume",[]); out.resumeCalled=true; }catch(e){ out.resumeErr=String(e); }
      for(var i=0;i<30;i++){ var hl=Number(toN(msg(dpc,"hasStoreLoaded",[]))); if(hl){ out.hasLoaded=true; out.loadedAfter=i; break;} if(typeof lara.sleep==='function') lara.sleep(100); }
      out.hasLoaded2=Number(toN(msg(dpc,"hasStoreLoaded",[])))?true:false;
      var vc=msg(dpc,"viewContext",[]);
      out.viewContext=vc;
      if(vc && vc!=='0x0'){
        var frCls=lara.rc.classAddr(p,"NSFetchRequest");
        var fr=msg(frCls,"alloc",[]);
        fr=msg(fr,"initWithEntityName:",[nsstr("STBlueprintConfiguration")]);
        out.fetchReq=fr;
        var arr=msg(vc,"executeFetchRequest:error:",[fr,"0x0"]);
        out.fetchArr=arr;
        if(arr && arr!=='0x0'){
          var cnt=Number(toN(msg(arr,"count",[])));
          out.count=cnt;
          var found=null, ids=[];
          for(var j=0;j<cnt;j++){
            var obj=msg(arr,"objectAtIndex:",[j]);
            var ident=nsstrVal(msg(obj,"identifier",[]));
            ids.push(ident);
            if(ident.indexOf("application.store")>=0 || ident.indexOf("account.settings")>=0) found=obj;
          }
          out.ids=ids;
          if(found){
            out.foundIdent=nsstrVal(msg(found,"identifier",[]));
            out.foundType=nsstrVal(msg(found,"type",[]));
            var pd=msg(found,"payloadPlist",[]);
            var bytes=readNSData(pd);
            out.payloadLen=bytes.length;
            out.payloadHex=bytes.map(function(x){return ("0"+x.toString(16)).slice(-2);}).join(" ");
            out.payloadFlipByte=bytes[211];
          }
        }
      }
    }catch(e){ out.cdErr=String(e); }
  }
}
JSON.stringify(out);
