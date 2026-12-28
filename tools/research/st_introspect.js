function hx(v){ return '0x'+v.toString(16); }
function toBig(s){ return BigInt(s); }
function dlsymS(p,n){ return lara.rc.dlsymStripped(p,n); }
function callA(p,addr,args){ return lara.rc.callAddr(p,addr,args); }
function bytesToStr(b){ var s=''; for(var i=0;i<b.length;i++) s+=String.fromCharCode(b[i]); return s; }
var out={};
try { out.sb=lara.rc.initSpringboard(); } catch(e){ out.sbErr=String(e); }
if(!out.sbErr){
  var signedNotify=lara.dlsymSigned("notify_post");
  var ctx=lara.allocString("com.apple.ScreenTimeSettingsAgent.StartAppMonitorNotification");
  var q=lara.callNative("dispatch_get_global_queue",[0,0]);
  for (var ms=800; ms<=45000; ms+=1000) {
    var when=lara.callNative("dispatch_time",[0,ms*1000000]);
    lara.callNative("dispatch_after_f",[when,q,ctx,signedNotify]);
  }
  out.init=lara.rc.initProcess("ScreenTimeAgent","com.apple.ScreenTimeAgent","");
  if(out.init && out.init.ok){
    var p="ScreenTimeAgent";
    var f_strlen=dlsymS(p,"strlen"), f_memcpy=dlsymS(p,"memcpy"), f_free=dlsymS(p,"free");
    var f_ccml=dlsymS(p,"class_copyMethodList"), f_mgn=dlsymS(p,"method_getName"), f_sgn=dlsymS(p,"sel_getName"), f_ogc=dlsymS(p,"object_getClass");
    var f_ccpl=dlsymS(p,"class_copyPropertyList"), f_pgn=dlsymS(p,"property_getName");
    function readStr(ptr){
      var len=Number(toBig(callA(p,f_strlen,[ptr])));
      if(len<=0) return "";
      var buf=lara.rc.alloc(p,len+1);
      callA(p,f_memcpy,[buf,ptr,len+1]);
      var b64=lara.rc.memReadBase64(p,buf,len);
      lara.rc.free(p,buf);
      return bytesToStr(lara.base64ToBytes(b64));
    }
    function listMethods(cls,meta){
      var countBuf=lara.rc.alloc(p,8);
      var c=cls;
      if(meta) c=callA(p,f_ogc,[cls]);
      var arr=callA(p,f_ccml,[c,countBuf]);
      var n=lara.rc.readU32(p,countBuf);
      var names=[];
      if(arr && arr!=='0x0' && n>0){
        var b=lara.rc.readBytes(p,arr,n*8);
        for(var i=0;i<n;i++){
          var m=0n; for(var j=7;j>=0;j--) m=(m<<8n)|BigInt(b[i*8+j]);
          var sel=callA(p,f_mgn,[hx(m)]);
          var np=callA(p,f_sgn,[sel]);
          names.push(readStr(np));
        }
        callA(p,f_free,[arr]);
      }
      lara.rc.free(p,countBuf);
      return names;
    }
    function listProps(cls){
      var countBuf=lara.rc.alloc(p,8);
      var arr=callA(p,f_ccpl,[cls,countBuf]);
      var n=lara.rc.readU32(p,countBuf);
      var names=[];
      if(arr && arr!=='0x0' && n>0){
        var b=lara.rc.readBytes(p,arr,n*8);
        for(var i=0;i<n;i++){
          var pr=0n; for(var j=7;j>=0;j--) pr=(pr<<8n)|BigInt(b[i*8+j]);
          var np=callA(p,f_pgn,[hx(pr)]);
          names.push(readStr(np));
        }
        callA(p,f_free,[arr]);
      }
      lara.rc.free(p,countBuf);
      return names;
    }
    var specs=[
      ["STPersistenceController",true],["STPersistenceController",false],
      ["STBlueprintConfiguration",true],["STBlueprintConfiguration",false],
      ["STBlueprint",true],["STBlueprint",false],
      ["STScreenTimeOrganizationController",true],["STScreenTimeOrganizationController",false],
      ["STScreenTimeSettings",false],["STScreenTimeAgentConnection",false]
    ];
    out.methods={};
    specs.forEach(function(sp){
      var nm=sp[0], meta=sp[1], key=nm+(meta?'.class':'.inst');
      try{
        var c=lara.rc.classAddr(p,nm);
        out.methods[key]=listMethods(c,meta);
        if(!meta && (nm==='STBlueprintConfiguration'||nm==='STScreenTimeOrganizationController'||nm==='STBlueprint')) out.methods[key+'.props']=listProps(c);
      }catch(e){ out.methods[key]='ERR '+e; }
    });
  }
}
JSON.stringify(out);
