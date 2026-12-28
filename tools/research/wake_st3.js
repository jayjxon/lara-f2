var out={};
try { out.sb=lara.rc.initSpringboard(); } catch(e){ out.sbErr=String(e); }
if (!out.sbErr) {
  var signedNotify=lara.dlsymSigned("notify_post");
  var ctx=lara.allocString("com.apple.ScreenTimeSettingsAgent.StartAppMonitorNotification");
  var q=lara.callNative("dispatch_get_global_queue",[0,0]);
  out.ctx=ctx; out.q=q;
  var sched=0;
  for (var ms=800; ms<=65000; ms+=1000) {
    var when=lara.callNative("dispatch_time",[0,ms*1000000]);
    lara.callNative("dispatch_after_f",[when,q,ctx,signedNotify]);
    sched++;
  }
  out.scheduled=sched;
  try { out.init=lara.rc.initProcess("ScreenTimeAgent","com.apple.ScreenTimeAgent",""); } catch(e){ out.initErr=String(e); }
  if (out.init && out.init.ok) {
    var classes=["STPersistenceController","STDaemonPersistenceController","STBlueprint","STBlueprintConfiguration","STScreenTimeOrganizationController","STScreenTimeSettings","STCoreUser","STCoreOrganization","STCoreOrganizationSettings","STUserDeviceState","STCoreDevice","STScreenTimeAgentConnection"];
    out.classes={};
    classes.forEach(function(n){ try{ out.classes[n]=lara.rc.classAddr("ScreenTimeAgent",n); }catch(e){ out.classes[n]="missing"; } });
  }
}
JSON.stringify(out);
