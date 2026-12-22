"""Built React UI against a synthetic WebView2 host. Nothing leaves the browser."""
if not __debug__:
    raise SystemExit("CarbonVPN checks require Python assertions. Remove -O and PYTHONOPTIMIZE.")

import json
import subprocess
from pathlib import Path
from uuid import UUID

from playwright.sync_api import sync_playwright

repo = Path(__file__).resolve().parents[1]
dist = repo / 'src/CarbonVPN.App/wwwroot'
origin = 'https://app.carbonvpn.local/'
fixture = subprocess.check_output([
    'node', '--experimental-strip-types', '--input-type=module', '-e',
    "import {MOCK_APP_STATE} from './ui/src/mockState.ts'; console.log(JSON.stringify(MOCK_APP_STATE))"
], cwd=repo, encoding='utf-8')
mock = r"""
(() => {
  const s = /*state*/;
  const ids = ['a'.repeat(32),'b'.repeat(32)];
  const title = ['North','South'];
  const meta = {
    ...s.subscription,
    nodeCount: 1,
    deviceLimit: 5,
    activeDevices: 2,
    deviceLimitReached: false,
    providerOrigin: 'https://billing.example.invalid',
    supportOrigin: 'https://t.me',
    renewLabel: 'Renew',
    announceText: 'Maintenance OK',
  };
  const importReport = {
    format: 'base64-yaml',
    importedNodes: 1,
    skippedNodes: 2,
    brokenChains: 1,
    unsupportedNodes: 1,
    invalidNodes: 0,
    duplicateNodes: 0,
    truncatedNodes: 0,
    skippedParameters: 1,
    skippedRules: 0,
    providerRulesCount: 0,
    usedFallbackUserAgent: true,
    fallbackUserAgentId: 'clash-verge',
    fallbackReason: 'html_response',
    issues: [
      { code: 'broken_chain', count: 1 },
      { code: 'unsupported_protocol', count: 1, detail: 'juicity' },
      { code: 'incompatible_parameters', count: 1 },
    ],
  };
  const routingOffer = {
    name: 'Provider Split',
    fingerprint: 'fp-demo-1234',
    directCount: 2,
    proxyCount: 3,
    blockCount: 1,
    totalRules: 6,
    ignoredCount: 2,
    ignoredSystemSettings: true,
    approved: false,
    sampleRules: ['BLOCK · ads.example', 'VPN · api.service.example', 'DIRECT · bank.example'],
  };
  s.subscriptions = ids.map((id,i)=>({
    id, title:title[i],
    meta: i===0 ? {...meta, importReport, routingOffer} : meta,
    enabled:true, intervalHours:12, autoUpdate:false, needsSource:false, isLocal:false,
    hwidMode: i===0 ? 'pseudonym' : 'private',
    hwidOrigin: i===0 ? 'https://sub.provider.example' : null,
  }));
  s.servers = [
    {...s.servers[0],name:"Berlin",pingMs:null,providerId:ids[0],providerTitle:title[0],id:'cvpn-'+ids[0]+'-'+'e'.repeat(24)},
    {...s.servers[0],name:"Berlin | AnyTLS",protocol:"anytls",transport:"TCP",security:"TLS",sourceFormat:"URI",providerId:ids[1],providerTitle:title[1],id:'cvpn-'+ids[1]+'-'+'e'.repeat(24)},
  ];
  s.servers.forEach(n=>{n.canChain=true;n.carriesUdp=true;});
  s.subscription = { ...meta, title: title[0] };
  s.tunnelStatuses.discord.effectiveTarget = s.servers[0].name;
  s.userChains=[];
  s.activeMainNode=s.servers[0].id;
  s.mainPinnedServer=s.activeMainNode;
  s.mainSelectionMode='PinnedServer';
  s.favoriteServers=[];
  const host=window.testHost??{};
  s.guardEnabled=false; s.guardState='off'; s.isPreviewMode=false; s.language=host.language??'ru';
  window.s=s;
  let handle;
  const sessionState = (window.__hostSession ??= {
    activeTab: 'dashboard',
    monitorTab: 'connections',
    settingsCategory: 0,
    dashboardSearch: '',
    dashboardProvider: '',
    dashboardLimit: 80,
    dashboardScrollTop: 0,
    tunnelDraft: null,
    hasActiveModalBlocker: false,
  });
  const prefs={accent:"amethyst",language:s.language,systemAllowed:true,visible:true,session:sessionState};
  let protoStatus={carbonVpnRegistered:true,clashRegistered:false,clashClaimedByOther:true,clashCurrentHandler:'OtherClash'};
  const calls=window.calls=[];
  window.sampleRoute=()=>handle({data:{type:'event',event:'radar',data:[{
    key:'work',processName:'chrome.exe',processPath:'C:\\Apps\\chrome.exe',host:'work.example',
    destinationIp:'203.0.113.8',network:'tcp',destinationPort:'443',dnsMode:'fake-ip',
    currentChain:'MAIN-VPN -> Berlin → WARP',matchedRule:'Match',matchedTunnelId:'',
    uploadBytes:10,downloadBytes:2**30,downloadSpeedBps:1536,connectionCount:1
  }]}});
  window.present=visible=>handle({data:{type:'event',event:'presentation',data:{...prefs,visible}}});
  window.helpFromTray=()=>handle({data:{type:'event',event:'openHelp',data:true}});
  window.emitDeepLink=preview=>handle({data:{type:'event',event:'deepLinkImport',data:preview}});
  window.emitToast=(kind,message)=>handle({data:{type:'event',event:'toast',data:{kind,message}}});
  window.emitState=patch=>{Object.assign(s,patch);handle({data:{type:'event',event:'state',data:structuredClone(s)}});};
  const data={today:20261213,rows:[
    {day:20261213,provider:ids[0],app:'YouTube',download:2**30,upload:0},
    {day:20261212,provider:ids[0],app:'telegram.exe',download:2**29,upload:2**29},
    {day:20261213,provider:ids[1],app:'chrome.exe',download:2**30,upload:2**30},
    {day:20261130,provider:ids[1],app:'browser.exe',download:2**30,upload:0},
    {day:20260201,provider:ids[0],app:'chrome.exe',download:2**30,upload:0},
  ]};
  const queries=Array.from({length:2000},(_,i)=>({id:i+1,source:'1.1.1.1',cached:i===0,
    domain:'dns-'+(i+1)+'.example.invalid',time:Date.now()+i,type:'A',elapsed:i%19,
    code:i===42?'NXDOMAIN':'NOERROR',answers:i===42?[]:['192.0.2.6']}));
  const watches = new Set();
  const approvals = new Map();
  window.approvals = approvals;
  let watch=0;
  let restoreSource='file';
  Object.defineProperty(navigator,'mediaDevices',{value:{getUserMedia:async()=>{
    const canvas=Object.assign(document.createElement('canvas'),{width:128,height:128});
    const ctx=canvas.getContext('2d');const stream=canvas.captureStream(10);
    window.testTrack=stream.getVideoTracks()[0];
    setTimeout(()=>ctx.fillRect(0,0,128,128),80);
    return stream;
  }}});
  window.chrome??={};
  window.chrome.webview={
    addEventListener:(_,fn)=>handle=fn,
    postMessage:msg=>{
      const {id,action,payload}=JSON.parse(msg)
      calls.push({action,payload});
      const send=data=>handle({data:{type:'response',id,ok:true,data:structuredClone(data)}});
      switch(action){
        case 'getUiPreferences':
          if(host.prefs==='timeout') return;
          if(host.prefs==='reject') return handle({data:{type:'response',id,ok:false,error:'private detail'}});
          return send({...prefs, session: structuredClone(sessionState)});
        case 'getUiSessionState': return send(structuredClone(sessionState));
        case 'windowAction': return send({ok:true});
        case 'syncUiSessionState':
          if (window.rejectNextSync) {
            window.rejectNextSync=false;
            return handle({data:{type:'response',id,ok:false,error:'Session rejected'}});
          }
          Object.assign(sessionState, payload || {});
          window.__savedSessionJson = JSON.stringify(sessionState);
          return send({ok:true});
        case 'setLanguage':
          s.language=payload.language;
          prefs.language=payload.language;
          handle({data:{type:'event',event:'presentation',data:{...prefs}}});
          return send(s);
        case 'switchGeminiServer':
        case 'runGeminiCalibration': return send(s);
        case 'getPingRunStatus': return send(null);
        case 'scheduleUpdate':
          if(payload.version!==s.appUpdate.latestVersion || payload.sha256!==s.appUpdate.expectedSha256) throw Error('changed');
          s.appUpdate.installAtBoot=payload.enabled;return send(s);
        case 'previewDiagnostics':return send('{"schema":3,"mainConfirmed":false}');
        case 'saveDiagnostics':return send(true);
        case 'setAppMaintenance':s.appMaintenance=payload.mode;s.offerAppMaintenance=false;return send(s);
        case 'resumeSubscriptionRequests':s.subscriptionRequestsPaused=false;return send(s);
        case 'getReports':return send(host.choice??{decided:true,clientId:null});
        case 'setReports':
          if(host.rejectReports) return handle({data:{type:'response',id,ok:false,error:'private detail'}});
          host.choice={decided:true,clientId:payload.enabled?'ABC123DEF456':null};
          return send(host.choice);
        case 'reportUiFault':case 'uiFailed':return send({ok:true});
        case 'supportFile':return send(true);
        case 'previewProviderRules':return send([
          {type:'DOMAIN',value:'shop.example',action:'direct'},
          {type:'DOMAIN',value:'ads.example',action:'block'},
          {type:'DOMAIN',value:'video.example',action:'vpn',target:'Germany'}]);
        case 'previewRegionalList':return send(['+.example.ru','site.example']);
        case 'checkAppUpdate':
          s.appUpdate={currentVersion:'2.1.1',latestVersion:'2.1.2',updateAvailable:true,
            status:'available',totalBytes:82000000,downloadedBytes:0};return send(s);
        case 'downloadAppUpdate':
          s.appUpdate.status='ready';s.appUpdate.expectedSha256='a'.repeat(64);return send(s);
        case 'installAppUpdate':
          s.appUpdate.status='installing';return send(s);
        case 'getState':return host.getState ? host.getState({handle,id,send,s}) : send(s);
        case 'previewPriority':
          if (window.priorityOffline) return handle({data:{type:'response',id,ok:false,error:'offline'}});
          return send(payload.ids.map((id,i)=>({id,first:i+5,count:1,target:'DIRECT',dns:'direct'})));
        case 'createChain': {
          const last=s.servers.find(n=>n.id===payload.exitId);
          const id='cvpn-'+last.providerId+'-chain-'+'f'.repeat(32);
          s.userChains.push({...payload,id});
          s.servers.push({...last,id,canChain:false,name:'Berlin → WARP'});
          return send(s);
        }
        case 'deleteChain':
          s.userChains=s.userChains.filter(c=>c.id!==payload.id);
          s.servers=s.servers.filter(n=>n.id!==payload.id);
          return send(s);
        case 'applyPriority':s.tunnelPriority=payload.ids;return send(s);
        case 'getRadar':return send([]);
        case 'getRunningApps':return send(['Apps','Tools'].map(dir=>({
          processName:'chrome.exe',displayTitle:'Google Chrome',executablePath:'C:\\'+dir+'\\chrome.exe'
        })));
        case 'analyzeRoute': {
          if (window.priorityOffline) return handle({data:{type:'response',id,ok:false,error:'offline'}});
          const a=payload.assignment, q=payload.query;
          const before=q?{priority:6,source:'Tunnel',kind:'DOMAIN-SUFFIX',value:'work.example',
            tunnelId:s.tunnels[0].id,target:'REJECT',fallback:'REJECT',dns:'default',missing:q.network?null:'NETWORK'}:null;
          if (q?.host==='work.example' && q.network==='UDP' && !a)
            return send({prediction:{...before,reason:'udpUnsupported'},conflicts:[],affected:[],overridden:false});
          const overridden=a && q.host==='blocked.example';
          const id=payload.tunnel?.id || (a?.targetTunnelId==='__new__'?'proposed':a?.targetTunnelId);
          const mode=a?.routeMode||payload.tunnel?.routeMode;
          const prediction=before && id && !overridden?{...before,tunnelId:id,
            kind:a?.exactDomains?'DOMAIN':'PROCESS-PATH',value:q.host||q.processPath||q.processName,
            target:mode==='Direct' || (mode==='MainVpn' && !s.mainVpnEnabled)
              ? 'DIRECT' : mode==='Block'?'REJECT':'Berlin'}:before;
          return send({before:id?before:null, prediction, overridden,
            conflicts:[{earlier:4,later:6,reason:'shadow',source:'Tunnel',condition:'work.example'}],
            affected:a?[{process:'chrome.exe',host:'work.example',from:'Berlin',to:prediction.target}]:[]
          });
        }
        case 'reassignRadarItem':s.canUndoRoute=true;return send(s);
        case 'undoRoute':s.canUndoRoute=false;return send(s);
        case 'uiReady':window.ready=true;return send({});
        case 'getTraffic':return send(data);
        case 'clearTraffic':data.rows=[];return send(true);
        case 'startDns':{
          const id=crypto.randomUUID();
          watches.add(id);watch++;
          return send(id);
        }
        case 'getDns':
          if(!watches.has(payload.watch)||!Number.isSafeInteger(payload.after)) throw Error('Invalid DNS request');
          return send(watch===1&&!payload.after?queries:[]);
        case 'stopDns':
          if(!watches.delete(payload.watch)) throw Error('Unknown DNS watch');
          return send(true);
        case 'forgetQr':case 'exportBackup':case 'cancelRestore':case 'beginCamera':return send(true);
        case 'getPendingDeepLink':return send({preview:null,error:null});
        case 'getProtocolRegistration':return send(protoStatus);
        case 'registerProtocolHandlers':
          protoStatus={carbonVpnRegistered:true,clashRegistered:!!payload.includeClash,clashClaimedByOther:false,clashCurrentHandler:null};
          return send(protoStatus);
        case 'openSubscriptionUrl':return send({ok:true});
        case 'setAntiDpiSettings':
          if(payload.tlsFragmentEnabled!==undefined) s.tlsFragmentEnabled=payload.tlsFragmentEnabled;
          if(payload.tlsFragmentPreset!==undefined) s.tlsFragmentPreset=payload.tlsFragmentPreset;
          if(payload.echEnabled!==undefined) s.echEnabled=payload.echEnabled;
          if(payload.echQueryServerName!==undefined) s.echQueryServerName=payload.echQueryServerName;
          if(payload.smuxEnabled!==undefined) s.smuxEnabled=payload.smuxEnabled;
          if(payload.smuxProtocol!==undefined) s.smuxProtocol=payload.smuxProtocol;
          if(payload.smuxPadding!==undefined) s.smuxPadding=payload.smuxPadding;
          if(payload.smuxOnlyTcp!==undefined) s.smuxOnlyTcp=payload.smuxOnlyTcp;
          return send(s);
        case 'canUndoBackup':return send(false);
        case 'previewBackup':
          restoreSource=payload.undo?'undo':'file';
          return send({createdAt:new Date().toISOString(),tunnels:5,previousTunnels:2,
            favorites:7,profiles:3,missingSources:1,unresolvedServers:2,accent:'amethyst',language:s.language,changesRouting:true,undo:payload.undo,source:restoreSource});
        case 'restoreBackup':
          if(restoreSource==='cloud'&&s.cloudBackup?.configured){
            s.cloudBackup={...s.cloudBackup,lastSyncAt:'2026-12-13T20:30:00Z',lastSyncAction:'restore',lastSyncOk:true,lastSyncMessage:'Настройки восстановлены из облака.'};
          }
          restoreSource='file';
          return send(s);
        case 'saveCloudBackupConfig':{
          const user=(payload.username||'').trim();
          const masked=user?user.slice(0,2)+'***'+user.slice(-1):(s.cloudBackup?.maskedUsername||'al***u');
          s.cloudBackup={
            configured:true,
            provider:payload.provider||'custom',
            serverUrl:payload.serverUrl||'https://webdav.yandex.ru',
            remotePath:payload.remotePath||'CarbonVPN',
            hasUsername:true,
            maskedUsername:masked,
            hasPassword:true,
            hasEncryptionPassword:true,
            lastSyncAt:null,lastSyncAction:null,lastSyncOk:null,lastSyncMessage:null,lastBackupCreatedAt:null,loadError:null,
          };
          return send(s);
        }
        case 'clearCloudBackupConfig':
          s.cloudBackup={configured:false,provider:'yandex',serverUrl:'',remotePath:'CarbonVPN',
            hasUsername:false,maskedUsername:'',hasPassword:false,hasEncryptionPassword:false,
            lastSyncAt:null,lastSyncAction:null,lastSyncOk:null,lastSyncMessage:null,lastBackupCreatedAt:null,loadError:null};
          return send(s);
        case 'testCloudBackup':
          if(s.cloudBackup?.configured){
            s.cloudBackup={...s.cloudBackup,lastSyncAt:'2026-12-13T20:20:00Z',lastSyncAction:'test',lastSyncOk:true,lastSyncMessage:'Подключение успешно. Найдена облачная копия (1,4 КБ).'};
          }
          return send({ok:true,remoteBackupExists:true,remoteBackupSizeBytes:1430,remoteBackupModifiedAt:'2026-12-13T20:15:00Z',
            message:'Подключение успешно. Найдена облачная копия (1,4 КБ).'});
        case 'uploadCloudBackup':
          s.cloudBackup={...s.cloudBackup,lastSyncAt:'2026-12-13T20:25:00Z',lastSyncAction:'upload',lastSyncOk:true,
            lastSyncMessage:'Копия зашифрована и отправлена в облако.',lastBackupCreatedAt:'2026-12-13T20:25:00Z'};
          return send(s);
        case 'previewCloudBackup':
          restoreSource='cloud';
          return send({createdAt:'2026-12-13T20:25:00Z',tunnels:4,previousTunnels:2,
            favorites:6,profiles:2,missingSources:0,accent:'amethyst',language:s.language,changesRouting:true,undo:false,older:true,source:'cloud'});
        case 'scanQr':return send(payload.mode==='camera'?null:
          {token:'opaque-local-token',description:'https://demo.invalid/••••',isLocal:false,
            ...(window.qrSuggestedTitle?{suggestedTitle:window.qrSuggestedTitle}:{})});
        case 'importConfigFile':return send(
          {token:'file-local-token',description:'Xray JSON · узлов: 3',isLocal:true,suggestedTitle:'ImportedXray',scheme:'file'});
        case 'autoTuneNodeCompatibility':
        case 'diagnoseNodeCompatibility':{
          const srv=s.servers.find(x=>(x.id||x.name)===payload.serverId);
          if(!srv) throw Error('Unknown node');
          const attempt=action==='autoTuneNodeCompatibility';
          const ok=attempt&&!window.tuningFails;
          if(ok) srv.compatibilityModeId='tls_fragment_balanced';
          const lang=(ru,en,zh)=>s.language==='en'?en:s.language==='zh-CN'?zh:ru;
          const mode=lang('TLS-фрагментация (сбалансированная)','TLS fragmentation (balanced)','TLS 分片（均衡）');
          const tuned=Boolean(srv&&srv.compatibilityModeId);
          return send({
            nodeId:payload.serverId,nodeName:srv?srv.name:payload.serverId,protocol:srv?srv.protocol:'vless',
            transport:'TCP',security:'TLS',compatible:tuned,failureKind:tuned?'ok':'tls_error',
            summary:tuned?lang('Подключение подтверждено','Connection verified','连接已确认'):lang('Ошибка TLS','TLS error','TLS 错误'),
            recommendation:tuned?mode:lang('Проверьте режим','Check the mode','检查模式'),
            latencyMs:tuned?39:null,canAutoTune:!tuned,autoTuned:ok,
            appliedModeId:tuned?srv.compatibilityModeId:null,
            appliedModeLabel:tuned?mode:null,
            hasActiveOverride:tuned,usesChain:false,firstHopName:null,
            capabilities:{tlsFragment:true,ech:true,smux:true,vision:true,reality:true,xhttp:true,http3:false,udp:true,chains:true},
            steps:[
              {id:'dns',status:'ok',label:'DNS',detail:'Resolved 1 address(es)',elapsedMs:4},
              {id:attempt?'auto_tune':'tls',status:tuned?'ok':'failed',label:attempt?mode:'TLS',detail:tuned?'Strict TLS handshake OK':'Connection reset during ClientHello',elapsedMs:19},
            ],
            testedModes:attempt?[mode]:[],checkedAtUtc:'2026-12-14T18:00:00Z'
          });
        }
        case 'clearNodeCompatibilityOverride':{
          const srv=s.servers.find(x=>(x.id||x.name)===payload.serverId);
          if(srv) srv.compatibilityModeId=null;
          return send(s);
        }
        case 'setGuard':s.guardEnabled=payload.enabled;s.guardState=payload.enabled?'connected':'off';return send(s);
        case 'setSpeedLimit':
          s.speedLimits=s.speedLimits.filter(l=>l.process!==payload.process);
          if(payload.download||payload.upload)s.speedLimits.push(payload);
          return send(s);
        case 'reviewSmartRule':
          approvals.set(payload.rule, crypto.randomUUID());
          return send({token:approvals.get(payload.rule),domains:['+.example.net','voice.example.org']});
        case 'approveSmartRule':
          if(!approvals.has(payload.rule)||approvals.get(payload.rule)!==payload.token) throw Error('Unknown review');
          approvals.delete(payload.rule);
          s[payload.rule].pendingCount=0;return send(s);
        case 'setSmartRule':
          s[payload.rule]={enabled:payload.enabled,applied:payload.enabled,
            updatedAt:'2026-12-13T10:20:00Z',updateFailed:payload.rule==='adBlock'};
          return send(s);
        case 'setAutostart':
          s.autostartEnabled=payload.enabled;s.startMinimizedToTray=payload.startMinimized;return send(s);
        case 'setAutoPing':s.autoPingEnabled=payload.enabled;return send(s);
        case 'setExpiryReminders':s.expiryReminders=payload.enabled;return send(s);
        case 'setProviderRules':
          s.providerRulesEnabled=payload.enabled;
          for(const p of s.subscriptions) if(p.clashRules)
            p.clashRules.approved=payload.enabled && payload.reviewed.includes(p.clashRules.fingerprint);
          return send(s);
        case 'setDnsSettings':
          if(payload.dnsPreset!==undefined) s.dnsPreset=payload.dnsPreset;
          if(payload.customDnsServers!==undefined) s.customDnsServers=payload.customDnsServers;
          if(payload.regionalDnsPreset!==undefined) s.regionalDnsPreset=payload.regionalDnsPreset;
          return send(s);
        case 'setDnsFakeIp':s.dnsFakeIpEnabled=payload.enabled;return send(s);
        case 'setIpv6Enabled':s.ipv6Enabled=payload.enabled;return send(s);
        case 'setAllowLan':s.allowLanEnabled=payload.enabled;return send(s);
        case 'setHideDeviceHwid':s.hideDeviceHwid=payload.enabled;return send(s);
        case 'setConnectionMode':
          s.connectionMode=payload.mode;
          if(payload.startCore) s.coreRunning=true;
          s.activeConnectionMode=s.coreRunning?payload.mode:null;
          s.systemProxyActive=s.coreRunning&&payload.mode==='SystemProxy';
          s.systemProxyPort=s.systemProxyActive?28757:null;
          s.suggestSystemProxyFallback=false;
          return send(s);
        case 'toggleMainVpn':s.mainVpnEnabled=payload.enabled;s.guardState=payload.enabled?'connected':'locked';return send(s);
        case 'startCore':s.coreRunning=true;return send(s);
        case 'stopCore':s.coreRunning=false;s.starting=false;s.waitingForNetwork=false;return send(s);
        case 'selectMainCountry':
          s.activeMainNode=s.mainPinnedServer=payload.pinnedServer;
          if(window.selectMakesCoreRunning){s.coreRunning=true;}
          return send(s);
        case 'setFavoriteServers': {
          const finish = ok => {
            if (!ok) return handle({data:{type:'response',id,ok:false,error:'Favorites rejected'}});
            s.favoriteServers=payload.serverNames;
            send(s);
          };
          if (window.favoriteQueue) return window.favoriteQueue.push(finish);
          return finish(true);
        }
        case 'inspectSource':return send({isLocal:!payload.source.startsWith('https://'),
          token:'typed',scheme:payload.source.startsWith('https://')?'https':'file',
          description:payload.source.startsWith('https://')?'https://panel.provider.example/••••':'Xray JSON · 1'});
        case 'acceptImport':{
          if(!window.reviewed || payload.token!=='reviewed')throw Error('unknown review');
          const item=window.reviewed;
          if(item.action==='add')s.subscriptions.push({...s.subscriptions[0],title:item.title||'New',id:'c'.repeat(32),
            hwidMode:item.hwidConsent?'pseudonym':'private',hwidOrigin:item.hwidConsent?'https://panel.provider.example':null});
          else if(item.action!=='replace')throw Error('invalid review action');
          window.reviewed=null;
          return send(s);
        }
        case 'reviewImport':
        case 'manageSubscription':{
          const entry=s.subscriptions.find(p=>p.id===payload.id);
          if(payload.action==='add'&&window.requirePartialConfirm&&payload.partialMode===undefined){
            handle({data:{type:'response',id,ok:false,error:'Partial compatibility confirmation required',code:'PARTIAL_COMPATIBILITY_CONFIRM',
              details:{
                format:'xray-json',importedNodes:1,compatibleNodes:2,partialNodes:1,incompatibleNodes:1,
                partialNodesIncluded:false,ignoredClientSections:3,skippedNodes:2,brokenChains:0,
                unsupportedNodes:1,invalidNodes:0,duplicateNodes:0,truncatedNodes:0,skippedParameters:0,
                skippedRules:0,providerRulesCount:0,issues:[{code:'partial_compatibility',count:1}],
                nodeDetails:[
                  {name:'DE Mux Node',protocol:'vless',status:'partial',differences:['xray_mux_disabled']},
                  {name:'US Legacy QUIC',protocol:'vmess',status:'incompatible',differences:['unsupported_transport:quic']},
                ],
              }}});
            return;
          }
          if(payload.action==='add'&&window.requireHwidConsent&&payload.hwidConsent===undefined){
            handle({data:{type:'response',id,ok:false,error:'Provider requires HWID',code:'HWID_CONSENT_REQUIRED',
              details:{origin:'https://panel.provider.example',profileId:null,deviceLimit:3}}});
            return;
          }
          if(action==='reviewImport'){
            window.reviewed=payload;
            return send({token:'reviewed',count:1,skipped:0,redirected:false});
          }
          if(payload.action==='add')s.subscriptions.push({...s.subscriptions[0],title:payload.title||'New',id:'c'.repeat(32),
            hwidMode:payload.hwidConsent?'pseudonym':'private',hwidOrigin:payload.hwidConsent?'https://panel.provider.example':null});
          if(payload.action==='remove')s.subscriptions=s.subscriptions.filter(p=>p!==entry);
          if(payload.action==='edit'&&entry){
            if(payload.approveRoutingFingerprint!==undefined&&entry.meta.routingOffer){
              entry.meta={...entry.meta,routingOffer:{...entry.meta.routingOffer,approved:payload.approveRoutingFingerprint===entry.meta.routingOffer.fingerprint}};
            }
            if(payload.hwidMode!==undefined){
              entry.hwidMode=payload.hwidMode;
              entry.hwidOrigin=null;
            }
            const {approveRoutingFingerprint:_a,hwidMode:_h,...rest}=payload;
            Object.assign(entry,rest);
          }
          return send(s);
        }
        default:throw Error('Missing fixture for '+action)
      }
    }
  }
})();
""".replace('/*state*/', fixture.strip())


def check_favorite_writes(page):
    star = page.locator('[data-slot] button[aria-pressed]').first
    page.evaluate("window.favoriteQueue = []")
    star.click()
    page.wait_for_function("() => favoriteQueue.length === 1")
    assert star.get_attribute("aria-pressed") == "true"
    page.evaluate("favoriteQueue.shift()(false)")
    page.get_by_text("Favorites rejected", exact=True).wait_for()
    assert star.get_attribute("aria-pressed") == "false"

    # A slow first save must not overwrite the next click.
    star.click()
    star.click()
    assert star.get_attribute("aria-pressed") == "false"
    page.evaluate("favoriteQueue.shift()(true)")
    page.wait_for_function("() => favoriteQueue.length === 1")
    assert star.get_attribute("aria-pressed") == "false"
    page.evaluate("favoriteQueue.shift()(true)")
    assert page.evaluate("s.favoriteServers.length === 0")
    page.evaluate("delete window.favoriteQueue")


def check_failed_post(page):
    page.evaluate("""() => {
      const host = window.chrome.webview;
      const {setTimeout, clearTimeout} = window;
      const post = host.postMessage;
      const pending = new Set();
      window.setTimeout = (fn, delay, ...args) => {
        const id = setTimeout(fn, delay, ...args);
        if (delay === 45000) pending.add(id);
        return id;
      };
      window.clearTimeout = id => { pending.delete(id); clearTimeout(id); };
      host.postMessage = raw => {
        if (JSON.parse(raw).action === 'setFavoriteServers') throw Error('Host unavailable');
        post(raw);
      };
      window.restoreHost = () => {
        Object.assign(window, {setTimeout, clearTimeout});
        host.postMessage = post;
        return pending.size;
      };
    }""")
    page.locator('[data-slot] button[aria-pressed]').first.click()
    page.get_by_text("Host unavailable", exact=True).wait_for()
    assert page.evaluate("restoreHost()") == 0


def check_draft_sync(page):
    name = page.locator("dialog.drawer-shell input[required]")
    name.wait_for()
    page.wait_for_function("() => window.__hostSession.tunnelDraft != null")
    page.evaluate("window.calls.length = 0")
    name.press_sequentially("sample", delay=5)
    page.wait_for_function("() => window.__hostSession.tunnelDraft.name === 'sample'")
    assert page.evaluate("calls.filter(c => c.action === 'syncUiSessionState').length") == 1

    page.evaluate("window.rejectNextSync = true")
    name.fill("retry")
    page.wait_for_function("() => !window.rejectNextSync")
    assert page.evaluate("__hostSession.tunnelDraft.name") == "sample"
    page.wait_for_function("() => __hostSession.tunnelDraft.name === 'retry'")
    assert page.evaluate("calls.filter(c => c.action === 'syncUiSessionState').length") == 3

    # Window actions must flush a new draft before the host can suspend the view.
    name.fill("before minimize")
    page.evaluate("document.querySelector('header button[data-caption]').click()")
    assert page.evaluate("""() => {
      const relevant = calls.filter(c => ['windowAction', 'syncUiSessionState'].includes(c.action));
      return relevant.at(-1).action === 'windowAction' &&
             relevant.at(-2).payload.tunnelDraft.name === 'before minimize';
    }""")
    page.evaluate("present(false)")
    page.evaluate("present(true)")


def run(pw):
    browser = pw.chromium.launch()
    page = browser.new_page(viewport={"width": 980, "height": 640})
    page.set_default_timeout(4500)
    errors = []
    page.on('pageerror', lambda e: errors.append(str(e)))
    page.on('console', lambda e: errors.append(e.text) if e.type == 'error' else None)
    assets = {origin+'index.html': dist/'index.html'}
    assets.update({origin+'assets/'+p.name: p for p in (dist/'assets').iterdir()})
    page.route('**/*',lambda r: r.fulfill(path=assets[r.request.url]) if r.request.url in assets else r.abort())
    page.add_init_script(mock)
    page.goto(origin+'index.html')
    page.wait_for_function('() => window.ready')
    loc=page.locator
    ev=page.evaluate
    wait=page.wait_for_timeout

    def click(text):
        page.get_by_text(text,exact=True).first.click()

    def nav(tab):
        loc('[data-nav="'+tab+'"]').click()

    def failed_priority(lang):
        ev('() => {window.priorityOffline=true}')
        before = len(calls('analyzeRoute'))
        loc('[data-priority-toggle]').press('Enter')
        editor = loc('[data-priority]')
        editor.locator('[role=alert]').wait_for()
        page.wait_for_function("n=>window.calls.filter(c=>c.action==='analyzeRoute').length>n", arg=before)
        editor.locator('[role=progressbar]').wait_for(state='detached')
        message = editor.locator('[role=alert]').inner_text()
        assert message and editor.inner_text().count(message) == 1, (lang, editor.inner_text())
        rows = editor.locator('.route-order > span.muted').all_inner_texts()
        assert rows and set(rows) == {'—'}, (lang, rows)
        assert editor.locator('button.primary').is_disabled()
        if lang == 'ru' and (repo/'artifacts').exists():
            loc('[data-toast-kind]').first.wait_for(state='detached', timeout=12000)
            page.screenshot(path=repo/'artifacts'/'priority-unavailable-ru.png', animations='disabled')
        ev('() => {window.priorityOffline=false}')
        editor.locator('button').nth(1).press('Space')
        editor.locator('button.primary:enabled').wait_for()
        assert editor.locator('[role=alert]').count() == 0
        editor.locator('.route-actions button.soft').click()
        editor.wait_for(state='detached')

    def tunnel_layout(lang):
        form = loc('#tunnel-edit')
        tab = form.locator('[data-domain-tab]')
        tab.wait_for()
        assert form.locator('.grid-cols-12 [aria-pressed=true]').count() == 1
        for width, height in [(800,600),(1220,780)]:
            page.set_viewport_size({'width':width,'height':height})
            form.evaluate('e=>e.scrollTop=0')
            layout(f'{lang}-drawer-{width}')
            def visible_above_footer(target):
                return target.evaluate("""e=>{
                  const box=e.getBoundingClientRect(), form=e.closest('form').getBoundingClientRect()
                  return box.top>=form.top-1 && box.bottom<=form.bottom+1
                }""")
            if (repo/'artifacts').exists() and width == 800:
                page.screenshot(path=repo/'artifacts'/f'{lang}-tunnel-open-{width}.png', animations='disabled')
            assert visible_above_footer(tab), (lang, width, tab.bounding_box(),form.bounding_box())
            tab.click()
            field = form.locator('input[placeholder][aria-invalid]')
            field.wait_for()
            assert field.evaluate("""e=>{
              const css=getComputedStyle(e), ctx=document.createElement('canvas').getContext('2d')
              ctx.font=css.font
              return ctx.measureText(e.placeholder).width < e.clientWidth-parseFloat(css.paddingLeft)-parseFloat(css.paddingRight)
            }""")
            assert field.locator('..').locator('button.primary').count() == 1
            exact = field.locator('../..').locator('label:has(input[type=checkbox])').first
            assert visible_above_footer(field) and visible_above_footer(exact), (lang,exact.bounding_box(),form.bounding_box())
            assert visible_above_footer(tab)
            if (repo/'artifacts').exists():
                page.screenshot(path=repo/'artifacts'/f'{lang}-tunnel-domain-{width}.png', animations='disabled')
        page.set_viewport_size({'width':980,'height':640})

    def layout(name):
        wait(360)
        assert not errors, (name,errors)
        wide=ev("""()=>[...document.querySelectorAll('main, .dialog[open], header, .profile-card, .hero, .periods, .insight-toolbar, .server-tools, .dns-table')]
          .filter(e=>e.clientWidth&&e.scrollWidth-e.clientWidth>2).map(e=>[e.className,e.scrollWidth,e.clientWidth])""")
        assert not wide, (name,wide)
        assert 'cvpn-' not in loc('body').inner_text(), name

    def calls(name):
        return ev("action=>window.calls.filter(x=>x.action===action).map(x=>x.payload)",name)

    def gemini_route(lang):
        previous = ev("()=>({geminiCalibration:s.geminiCalibration,coreRunning:s.coreRunning,mainVpnEnabled:s.mainVpnEnabled})")
        previous_size = page.viewport_size
        page.set_viewport_size({'width':800,'height':600})
        ev("""()=>emitState({coreRunning:true,mainVpnEnabled:true,geminiCalibration:{
          enabled:true,status:'calibrating',activeNode:s.servers[0].id,reserveCount:1,
          webCheck:{state:'ready',activeNode:s.servers[0].id,standby:s.servers[1].id},
          codeCheck:{state:'seeking'}}})""")
        panel = page.get_by_test_id('smart-calibration-panel')
        button = page.get_by_test_id('gemini-recalibrate-btn')
        layout(f'{lang}-gemini-route')
        panel.scroll_into_view_if_needed()
        wait(200)
        assert button.bounding_box()['y'] + button.bounding_box()['height'] <= 600
        assert '1060' in panel.inner_text()
        assert page.get_by_test_id('gemini-reserve-count').inner_text() == '1'
        assert button.inner_text().strip() == {'ru':'Сменить сервер','en':'Switch server','zh-CN':'切换节点'}[lang]
        page.screenshot(path=repo/'artifacts'/f'gemini-route-{lang}.png')
        before = len(calls('switchGeminiServer'))
        button.click()
        assert len(calls('switchGeminiServer')) == before + 1 and calls('switchGeminiServer')[-1] == {}
        assert {'ru':'Страница доступна','en':'Page reachable','zh-CN':'网页可访问'}[lang] in panel.inner_text()
        ev("""()=>emitState({geminiCalibration:{...s.geminiCalibration,reserveCount:0,
          webCheck:{state:'seeking',activeNode:s.servers[0].id},codeCheck:{state:'ready'}}})""")
        layout(f'{lang}-gemini-seeking')
        assert '1060' in panel.inner_text() and button.is_enabled()
        assert page.get_by_test_id('gemini-reserve-count').inner_text() == '0'
        assert not page.get_by_test_id('gemini-active-node').count()
        assert not page.get_by_test_id('gemini-calibration-status').locator('.text-emerald-400').count()
        before = len(calls('switchGeminiServer'))
        button.click()
        assert len(calls('switchGeminiServer')) == before + 1
        ev("""()=>emitState({geminiCalibration:{...s.geminiCalibration,status:'idle',
          webCheck:{...s.geminiCalibration.webCheck,state:'access'},codeCheck:{state:'ready'}}})""")
        layout(f'{lang}-gemini-access')
        assert not page.get_by_test_id('gemini-active-node').count() and button.is_enabled()
        ev("""()=>emitState({geminiCalibration:{...s.geminiCalibration,reserveCount:0,
          webCheck:{state:'unchanged',activeNode:s.servers[0].id}}})""")
        layout(f'{lang}-gemini-unchanged')
        assert not page.get_by_test_id('gemini-active-node').count() and button.is_enabled()
        ev("""()=>emitState({geminiCalibration:{...s.geminiCalibration,reserveCount:0,
          webCheck:{state:'exhausted',activeNode:s.servers[0].id},codeCheck:{state:'ready',standby:'Other'}}})""")
        layout(f'{lang}-gemini-exhausted')
        assert '1060' not in panel.inner_text()
        assert page.get_by_test_id('gemini-reserve-count').inner_text() == '0'
        before = len(calls('runGeminiCalibration'))
        button.click()
        assert len(calls('runGeminiCalibration')) == before + 1
        ev("data=>emitState(data)", previous)
        page.set_viewport_size(previous_size)

    def startup_registration(lang):
        before=len(calls('setAutostart'))
        previous=ev("()=>({autostartEnabled:s.autostartEnabled,startMinimizedToTray:s.startMinimizedToTray,appUpdate:s.appUpdate})")
        page.set_viewport_size({'width':800,'height':600})
        ev(r"""()=>emitState({autostartStatus:'otherRun',autostartEnabled:false,startMinimizedToTray:true,
            canMoveAutostart:true,autostartPreviousVersion:'2.1.3',appUpdate:{...s.appUpdate,currentVersion:'2.1.4'},
            autostartPreviousPath:'C:\\Downloads\\Portable copy\\'+'Folder'.repeat(14)+'\\CarbonVPN.exe',
            autostartCurrentPath:'C:\\Program Files\\CarbonVPN\\CarbonVPN.exe'})""")
        warning=loc('[data-testid="autostart-conflict"]')
        warning.wait_for()
        assert '2.1.3' in warning.inner_text() and 'Portable copy' in warning.inner_text()
        warning.locator('button').scroll_into_view_if_needed()
        layout(f'{lang}-startup-registration')
        page.screenshot(path=repo/'artifacts'/f'autostart-other-{lang}.png')
        warning.locator('button').click()
        dialog=loc('[data-testid="autostart-move"]')
        dialog.wait_for()
        assert '2.1.4' in dialog.inner_text() and 'Program Files' in dialog.inner_text()
        layout(f'{lang}-move-startup')
        page.screenshot(path=repo/'artifacts'/f'autostart-confirm-{lang}.png')
        dialog.locator('.soft').click()
        assert len(calls('setAutostart'))==before
        warning.locator('button').click()
        dialog.locator('.primary').click()
        assert calls('setAutostart')[-1]=={'enabled':True,'startMinimized':True,'moveExisting':True}
        ev("()=>emitState({autostartStatus:'conflict',canMoveAutostart:false})")
        warning.locator('button').wait_for(state='detached')
        assert warning.is_visible() and 'Portable copy' not in warning.inner_text()
        ev("previous=>emitState({...previous,autostartStatus:'off',autostartPreviousVersion:null,autostartPreviousPath:null,autostartCurrentPath:null})",previous)
        warning.wait_for(state='detached')
        page.set_viewport_size({'width':980,'height':640})

    try:
        layout('dashboard')
        tools_y = loc('.server-tools').bounding_box()['y']
        ev("()=>emitState({recentIssue:{kind:'device',active:true}})")
        wait(350)
        assert not loc('main [data-help-error]').count()
        assert abs(loc('.server-tools').bounding_box()['y'] - tools_y) < 1
        ev("()=>emitState({recentIssue:null})")
        check_favorite_writes(page)
        check_failed_post(page)
        # Check the shipped files in Chromium, including flags outside our demo providers.
        icons = repo/'ui/node_modules/flag-icons'
        countries = json.loads((icons/'country.json').read_text(encoding='utf-8'))
        assert sum(bool(c['iso']) for c in countries) == 249
        assets_dir = dist/'assets'
        urls = []
        for country in countries:
            code = country['code']
            files = [p for p in assets_dir.glob(code+'-*.svg') if len(p.stem[len(code)+1:]) == 8]
            assert len(files) == 1, code
            urls.append('assets/'+files[0].name)
        ev("""async urls => {
          for (const url of urls) {
            const image = new Image();
            image.src = url;
            await image.decode();
          }
        }""", urls)
        for width, height in [(1220, 780), (800, 600), (980, 640)]:
            page.set_viewport_size({'width': width, 'height': height})
            layout(f'server-actions-{width}')
            recovery = loc('.server-list .main-recovery').bounding_box()
            filters = loc('.server-filters').bounding_box()
            assert 0 < filters['y'] - recovery['y'] - recovery['height'] <= 9
            assert filters['height'] >= 42
            controls = loc('.server-filters > *').all()
            assert len(controls) >= 2
            right = None
            for control in controls:
                box = control.bounding_box()
                assert abs(box['height'] - filters['height']) < 1
                if right is not None:
                    assert 0 < box['x'] - right <= 9
                right = box['x'] + box['width']
            rows = loc('[data-server-row]')
            assert rows.count() >= 2
            ping = rows.first.locator('.ping-cell')
            assert ping.inner_text() == 'Пинг'
            assert ping.bounding_box()['width'] <= 55
            for row in rows.all()[:2]:
                bounds = row.bounding_box()
                for selector in ('.ping-cell', '.compat-row-btn', 'button[aria-pressed]'):
                    button = row.locator(selector).bounding_box()
                    offset = button['y'] + button['height']/2 - bounds['y'] - bounds['height']/2
                    assert abs(offset) <= 1, (width, selector, offset)
        nav('tunnels')
        failed_priority('ru')
        loc('main button.primary').first.click()
        tunnel_layout('ru')
        page.keyboard.press('Escape')
        loc('#tunnel-edit').wait_for(state='detached')
        nav('dashboard')
        # Two-hop builder on the production bundle, including stale/invalid selections.
        ev("""() => { window.savedServers=structuredClone(s.servers); s.servers[1]={...s.servers[1],name:'WARP',protocol:'wireguard',requiresUdp:true};
          s.servers[0].carriesUdp=false; emitState({}); }""")
        nav('tunnels')
        loc('[data-chain-toggle]').click()
        loc('[data-hop=first]').click()
        loc('[data-chain-option]').nth(0).click()
        loc('[data-hop=exit]').click()
        loc('[data-chain-option]').nth(0).click()
        assert loc('[data-save-chain]').is_disabled()
        loc('[data-hop=exit]').click()
        loc('[data-chain-option]').nth(1).click()
        assert loc('[data-save-chain]').is_disabled() and 'UDP' in loc('.chain-actions').inner_text()
        page.keyboard.press('Escape')
        ev("() => { s.servers[0].carriesUdp=true; emitState({}); }")
        nav('dashboard')
        nav('tunnels')
        loc('[data-chain-toggle]').click()
        loc('[data-hop=first]').click()
        loc('[data-chain-option]').nth(0).click()
        loc('[data-hop=exit]').click()
        loc('[data-chain-option]').nth(1).click()
        for w,h in [(1120,760),(800,520)]:
            page.set_viewport_size({'width': w, 'height': h})
            layout(f'chains-{w}')
            assert loc('[data-save-chain]').is_enabled()
            if (repo/'artifacts').exists():
                page.screenshot(path=repo/'artifacts'/f'chains-{w}.png')
        loc('[data-save-chain]').click()
        loc('.chain-saved').wait_for()
        assert 'WARP' in loc('.chain-saved').inner_text()
        loc('.chain-saved button').click()
        loc('dialog button.danger').click()
        loc('.chain-saved').wait_for(state='detached')
        page.keyboard.press('Escape')
        page.set_viewport_size({'width': 980, 'height': 640})

        ev("() => emitState({servers:window.savedServers})")
        nav('dashboard')
        layout('restored-dashboard')
        assert loc('.node-provider').all_inner_texts()==['North','South']
        assert 'AnyTLS' in loc('.server-type').nth(1).inner_text()
        assert '| AnyTLS' not in loc('[data-server-row]').nth(1).inner_text()
        loc('[aria-label="Фильтр подписок"]').select_option(label='South')
        assert loc('[data-server-row]').count()==1
        loc('[data-slot] button[aria-pressed]').first.click()
        wait(350)
        assert ev("s.favoriteServers[0]===s.servers[1].id")
        loc('[data-server-row]').first.click()
        wait(200)
        assert ev("s.mainPinnedServer===s.servers[1].id")
        nav('settings')
        loc('[data-settings-cat="3"]').click()
        loc('[data-testid="smart-calibration-toggle"]').click()
        gemini_route('ru')
        loc('[data-testid="smart-calibration-toggle"]').click()
        click('Подписки')
        layout('profiles')
        assert 'Устройства: 2 из 5' in loc('[data-testid="profile-device-limit"]').first.inner_text()
        report = loc('[data-testid="profile-import-report"]').first
        assert report.is_visible() and 'Отчёт импорта · пропущено 2' in report.inner_text()
        report.locator('summary').click()
        assert 'juicity' in report.inner_text() and 'Base64 YAML' in report.inner_text()
        assert 'clash-verge' in loc('[data-testid="profile-fallback-ua"]').first.inner_text()
        layout('profiles-import-report-open')
        report.locator('summary').click()

        # Safe provider routing header preview & consent dialog
        assert loc('[data-testid="profile-routing-row"]').first.is_visible()
        loc('[data-testid="profile-routing-open"]').first.click()
        loc('[data-testid="provider-routing-dialog"]').wait_for()
        assert 'Provider Split' in loc('[data-testid="provider-routing-dialog"]').inner_text()
        assert 'DNS' in loc('[data-testid="provider-routing-ignored"]').inner_text()
        layout('provider-routing-dialog')
        loc('[data-testid="provider-routing-approve"]').click()
        loc('[data-testid="provider-routing-dialog"]').wait_for(state='detached')
        assert calls('manageSubscription')[-1]['approveRoutingFingerprint'] == 'fp-demo-1234'
        assert 'применены' in loc('[data-testid="profile-routing-row"]').first.inner_text()
        loc('[data-testid="profile-routing-open"]').first.click()
        loc('[data-testid="provider-routing-revoke"]').click()
        loc('[data-testid="provider-routing-dialog"]').wait_for(state='detached')
        assert calls('manageSubscription')[-1]['approveRoutingFingerprint'] == ''

        # HWID revocation in profile menu & one-time consent prompt in SourceDialog
        loc('[aria-label="Действия · North"]').click()
        loc('[data-testid="profile-hwid-revoke"]').click()
        assert calls('manageSubscription')[-1]['hwidMode'] == 'denied'
        ev("() => { window.requireHwidConsent = true; }")
        click('Добавить подписку')
        loc('dialog[open]').wait_for()
        loc('dialog input[type="password"]').fill('https://panel.provider.example/sub')
        loc('dialog .primary').click()
        loc('[data-testid="import-preview"]').wait_for()
        assert 'panel.provider.example' in loc('dialog').inner_text() and '/sub' not in loc('dialog').inner_text()
        assert not calls('reviewImport')
        loc('dialog .primary').click()
        loc('[data-testid="hwid-consent-box"]').wait_for()
        page.wait_for_function('()=>document.querySelector("[data-testid=hwid-consent-box]").contains(document.activeElement)')
        assert 'https://panel.provider.example' in loc('[data-testid="hwid-consent-box"]').inner_text()
        layout('hwid-consent-dialog')
        loc('[data-testid="hwid-consent-allow"]').click()
        loc('[data-testid="import-result"]').wait_for()
        assert calls('reviewImport')[-1]['hwidConsent'] is True and not calls('acceptImport')
        loc('dialog .primary').click()
        loc('dialog[open]').wait_for(state='detached')
        assert calls('acceptImport')[-1]=={'token':'reviewed', 'autoUpdate':True}
        ev("() => { window.requireHwidConsent = false; }")
        loc('[aria-label="Действия · New"]').click()
        click('Удалить')
        loc('dialog .danger').click()
        assert loc('.profile-card').count()==2

        # Local Xray/sing-box JSON file/text import + partial-compatibility confirmation
        ev("() => { window.requirePartialConfirm = true; }")
        click('Добавить подписку')
        loc('dialog[open]').wait_for()
        loc('[data-testid="import-config-file-btn"]').click()
        loc('[data-testid="import-preview"]').wait_for()
        assert 'Xray JSON' in loc('[data-testid="import-preview"]').inner_text()
        loc('[aria-label="Сбросить ссылку"]').click()
        assert loc('dialog input').first.input_value()==''
        loc('dialog input').first.fill('ImportedXray')
        loc('[data-testid="source-paste-text-toggle"]').click()
        loc('[data-testid="source-config-textarea"]').fill('{"outbounds":[{"tag":"proxy","protocol":"vless"}]}')
        loc('dialog .primary').click()
        loc('[data-testid="import-preview"]').wait_for()
        loc('dialog .primary').click()
        loc('[data-testid="partial-compat-box"]').wait_for()
        assert 'DE Mux Node' in loc('[data-testid="partial-compat-nodes"]').inner_text()
        assert 'Xray Mux' in loc('[data-testid="partial-compat-nodes"]').inner_text()
        assert loc('[data-testid="partial-compat-only"]').is_visible()
        layout('partial-compat-dialog')
        loc('[data-testid="partial-compat-include"]').click()
        loc('[data-testid="import-result"]').wait_for()
        loc('dialog .primary').click()
        loc('dialog[open]').wait_for(state='detached')
        assert calls('reviewImport')[-1]['partialMode'] == 'include'
        assert calls('acceptImport')[-1]=={'token':'reviewed'}
        ev("() => { window.requirePartialConfirm = false; }")
        loc('[aria-label="Действия · ImportedXray"]').click()
        click('Удалить')
        loc('dialog .danger').click()
        assert loc('.profile-card').count()==2
        loc('[data-testid="profile-renew-btn"]').first.click()
        assert 'https://billing.example.invalid' in loc('[data-testid="provider-link"]').inner_text()
        assert not calls('openSubscriptionUrl')
        loc('[data-testid="provider-link"] .soft').click()
        assert not calls('openSubscriptionUrl')
        ev("""()=>{window.originalSub=structuredClone({subscription:s.subscription,subscriptions:s.subscriptions});
          const p=s.subscriptions[0], meta={...p.meta,hasSourceUrl:true,nodeCount:4,updatedAt:new Date().toISOString(),
            expiryConfirmedAt:new Date().toISOString(),expireUnix:Math.floor(Date.now()/1000)+864000,
            accessIssue:'SUBSCRIPTION_TIMEOUT',lastError:'test-timeout'};
          emitState({subscription:meta,subscriptions:[{...p,enabled:true,isLocal:false,meta}]})}""")
        page.get_by_test_id('saved-servers').wait_for()
        assert 'Сохранены' in loc('.subscription-card').inner_text()
        assert not loc('.profile-card [data-help-error]').is_visible()
        assert not page.get_by_test_id('expiry-check').is_visible()
        ev("""()=>{const p=s.subscriptions[0]; const meta={...p.meta,nodeCount:0};
          emitState({subscription:meta,subscriptions:[{...p,meta}]})}""")
        loc('.profile-card .inline-warning').filter(has_text='test-timeout').wait_for()
        assert not page.get_by_test_id('saved-servers').count()
        ev("()=>emitState(window.originalSub)")
        reminder = page.get_by_test_id('expiry-reminders')
        row = loc('.expiry-row')
        count = len(calls('setExpiryReminders'))
        for target in ['svg','h2','p']:
            row.locator(target).click()
        row.click(position={'x':row.bounding_box()['width']-62,'y':8})
        assert len(calls('setExpiryReminders')) == count
        assert reminder.get_attribute('aria-checked') == 'true'
        reminder.click()
        assert len(calls('setExpiryReminders')) == count+1
        assert calls('setExpiryReminders')[-1]=={'enabled':False}
        ev('''() => { window.savedMeta=structuredClone(s.subscriptions[0].meta);
          const end = new Date();
          end.setDate(end.getDate()+3);
          end.setHours(23,59,59,0);
          Object.assign(s.subscriptions[0].meta,{expireUnix:end.getTime()/1000,expiryConfirmedAt:new Date().toISOString()});
          emitState({subscriptions:s.subscriptions}) }''')
        loc('[data-testid="expiry-check"]').first.filter(has_text='продлил').wait_for()
        ev('''() => {
          s.subscriptions[0].meta.expireUnix+=1;
          emitState({subscriptions:s.subscriptions}) }''')
        loc('.profile-card').first.get_by_test_id('expiry-check').wait_for(state='hidden')
        ev('''() => {
          Object.assign(s.subscriptions[0].meta,{expireUnix:Math.floor(Date.now()/1000)-60,expiryConfirmedAt:new Date().toISOString()});
          emitState({subscriptions:s.subscriptions}) }''')
        loc('[data-testid="expiry-check"]').first.filter(has_text='продлил').wait_for()
        ev("() => { s.subscriptions[0].accessWithdrawn=true;emitState({subscriptions:s.subscriptions}) }")
        loc('.profile-card').first.get_by_text('Провайдер приостановил доступ').wait_for()
        assert 'продлил' in loc('[data-testid="expiry-check"]').first.inner_text()
        assert loc('[data-testid="profile-renew-btn"]').first.get_attribute('data-urgent')=='false'
        ev("() => { s.subscriptions[0].accessWithdrawn=false;emitState({subscriptions:s.subscriptions}) }")
        ev("() => {s.subscriptions[0].meta.deviceLimitReached=true;emitState({subscriptions:s.subscriptions})}")
        loc('[data-testid="profile-renew-btn"]').first.filter(has_text='устройствами').wait_for()
        ev("() => {s.subscriptions[0].meta=window.savedMeta;emitState({subscriptions:s.subscriptions})}")
        loc('[data-testid="profile-renew-btn"]').first.click()
        loc('[data-testid="provider-link"] .primary').click()
        assert calls('openSubscriptionUrl')[-1]=={'id':'a'*32,'kind':'renew','origin':'https://billing.example.invalid'}
        assert loc('[data-testid="protocol-registration-strip"]').is_visible()
        loc('[data-testid="protocol-registration-strip"] button').click()
        loc('[data-testid="protocol-registration-strip"]').wait_for(state='hidden')
        assert calls('registerProtocolHandlers')[-1]=={'includeClash':True}
        ev("""()=>window.emitDeepLink({token:'dl-token-1',description:'https://panel.example.invalid/••••',isLocal:false,suggestedTitle:'OneClickVPN',scheme:'clash'})""")
        loc('[data-testid="import-preview"]').wait_for()
        assert 'clash://' in loc('[data-testid="import-preview"]').inner_text()
        layout('deeplink-dialog')
        loc('dialog .primary').click()
        loc('[data-testid="import-result"]').wait_for()
        assert calls('reviewImport')[-1]['importToken']=='dl-token-1'
        refresh=page.get_by_role('checkbox', name='Обновлять эту подписку автоматически')
        assert refresh.is_checked(timeout=1500)
        loc('dialog .primary').click()
        assert calls('acceptImport')[-1]['autoUpdate'] is True
        page.get_by_text('OneClickVPN',exact=True).first.wait_for()
        loc('[aria-label="Действия · OneClickVPN"]').click()
        click('Удалить')
        loc('dialog .danger').click()
        assert loc('.profile-card').count()==2
        click('Добавить подписку')
        layout('add')
        assert loc('.qr-methods button').count()==4
        click('Камера')
        page.wait_for_function("() => window.testTrack?.readyState==='live'")
        click('Остановить камеру')
        page.wait_for_function("() => window.testTrack.readyState==='ended'")
        for method in ['Файл','Экран','Буфер']:
            click(method)
            loc('.qr-success').wait_for()
            if method!='Буфер':
                loc('[aria-label="Сбросить QR-код"]').click()
        loc('dialog input').first.fill('Travel')
        loc('.dialog .primary').click()
        loc('[data-testid="import-result"]').wait_for()
        assert refresh.is_checked()
        refresh.uncheck()
        loc('dialog .primary').click()
        page.get_by_text('Travel',exact=True).first.wait_for()
        assert calls('acceptImport')[-1]['autoUpdate'] is False
        req=calls('reviewImport')[-1]
        assert req['importToken']=='opaque-local-token' and 'source' not in req
        assert 'opaque-local-token' not in loc('body').inner_text()
        loc('[aria-label="Действия · Travel"]').click()
        click('Переименовать')
        loc('dialog input').first.fill('Personal')
        loc('dialog .primary').click()
        loc('[aria-label="Действия · Personal"]').click()
        click('Удалить')
        loc('dialog .danger').click()
        assert loc('.profile-card').count()==2
        loc('.refresh-capsule').click()
        assert calls('manageSubscription')[-1]['action']=='refresh'
        print('Provider-specific selection, favorites, QR sources, camera shutdown, rename, delete, refresh OK')

        click('Общие')
        assert loc('.categories button').evaluate_all("bs=>bs.map(b=>b.dataset.settingsCat)")==list('012354')
        assert not loc('[data-testid="smart-rules"]').count()
        assert not loc('.backup-actions').is_visible()
        for w,h in [(980,640),(1220,780)]:
            page.set_viewport_size({'width': w, 'height': h})
            layout(f'ru-general-{w}')
            assert loc('main').evaluate('el => el.scrollHeight === el.clientHeight')
        page.set_viewport_size({'width': 980, 'height': 640})
        for name in ['Запускать вместе с Windows','Сворачивать в трей при запуске']:
            toggle=page.get_by_role('switch',name=name)
            before=toggle.get_attribute('aria-checked')
            toggle.click()
            assert toggle.get_attribute('aria-checked') != before
            toggle.click()
            assert toggle.get_attribute('aria-checked') == before
        assert len(calls('setAutostart'))==4
        startup_registration('ru')
        click('Маршруты')
        limits = loc('[data-testid="speed-limits"]')
        limits.get_by_text('Добавить приложение', exact=True).click()
        assert limits.locator('option[value="chrome.exe"]').count() == 1
        limits.locator('[name=process]').fill('chrome.exe')
        limits.get_by_text('Сохранить', exact=True).click()
        assert not calls('setSpeedLimit')
        limits.locator('[name=download]').fill('60')
        limits.get_by_text('Сохранить', exact=True).click()
        assert calls('setSpeedLimit')[-1] == {'process':'chrome.exe','download':60,'upload':0}
        limits.get_by_role('button', name='Изменить chrome.exe').click()
        assert limits.locator('[name=download]').input_value() == '60'
        limits.locator('[name=upload]').fill('5')
        layout('speed-limits-editor')
        limits.screenshot(path=repo/'artifacts'/'speed-limits-edit.png')
        limits.get_by_text('Сохранить', exact=True).click()
        assert calls('setSpeedLimit')[-1]['upload'] == 5
        limits.screenshot(path=repo/'artifacts'/'speed-limits.png')
        limits.get_by_role('button', name='Удалить chrome.exe').click()
        assert calls('setSpeedLimit')[-1] == {'process':'chrome.exe','download':0,'upload':0}
        smart = loc('[data-testid="smart-rules"]')
        assert not loc('[data-testid="scenarios"]').count()
        regional = loc('[data-testid="regional-rules"]')
        regional.locator('.textlink').click()
        assert 'example.ru' in loc('dialog[open] textarea').input_value()
        page.keyboard.press('Escape')
        ru = regional.get_by_role('switch', name='Российские сайты без VPN')
        ads = smart.get_by_role('switch', name='Блокировать рекламу')
        assert ru.get_attribute('aria-checked') == ads.get_attribute('aria-checked') == 'false'
        assert not calls('setSmartRule')
        ru.click()
        ads.click()
        assert ru.get_attribute('aria-checked') == ads.get_attribute('aria-checked') == 'true'
        assert 'сохранённому списку' in smart.inner_text() and 'обычный IP' in regional.inner_text()
        assert ru.bounding_box()['width'] < 60
        layout('smart-rules')
        for category in ('ruDirect','adBlock'):
            ev("key=>emitState({[key]:{...s[key],pendingCount:2}})",category)
            review_list=loc('[data-review-list="'+category+'"]')
            review_list.press("Enter")
            review_dialog=loc('[data-review-domains]')
            review_dialog.wait_for()
            review_dialog.locator('input').fill('VOICE')
            assert review_dialog.locator('textarea').input_value()=='voice.example.org'
            assert '2' in review_dialog.locator('.primary').inner_text()
            page.keyboard.press('Escape')
            review_dialog.wait_for(state='detached')
            assert not [c for c in calls('approveSmartRule') if c['rule']==category]
            review_list.click()
            assert '+.example.net' in review_dialog.locator('textarea').input_value()
            review_dialog.locator('.primary').click()
            review_list.wait_for(state='detached')
            approval = calls('approveSmartRule')[-1]
            assert approval['rule'] == category and str(UUID(approval['token'])) == approval['token']
            assert not ev("key=>approvals.has(key)",category)
        ru.click()
        ads.click()
        assert calls('setSmartRule') == [{'rule':key,'enabled':enabled}
            for enabled in (True,False) for key in ('ruDirect','adBlock')]
        rules = loc('[aria-label="Правила от VPN-провайдера"]')
        fake_ip = loc('[aria-label="Режим Fake-IP"]')
        ipv6 = loc('[aria-label="Поддержка IPv6"]')
        allow_lan = loc('[aria-label="Доступ из локальной сети"]')
        hide_hwid = loc('[aria-label="Скрывать идентификатор устройства"]')
        assert not rules.count() and not fake_ip.is_visible() and not calls('setProviderRules')
        assert 'Провайдер не добавил правил' in smart.inner_text()
        ev('''() => { s.subscriptions[0].clashRules={directCount:1,proxyCount:2,blockCount:3,approved:false,
          fingerprint:'e'.repeat(64),totalRules:6};emitState({subscriptions:s.subscriptions}) }''')
        # Undo can restore the preference without granting approval for any rule set.
        ev("()=>emitState({providerRulesEnabled:true})")
        smart.get_by_text('Правила пока не действуют.', exact=False).wait_for()
        assert rules.get_attribute('aria-checked') == 'false'
        rules.click()
        dlg = loc('[data-testid="clash-review-dialog"]')
        dlg.wait_for()
        assert 'обычный IP' in dlg.inner_text()
        dlg.get_by_text('shop.example').wait_for()
        assert 'Germany' in dlg.inner_text() and 'Блокировать' in dlg.inner_text()
        assert calls('previewProviderRules')[-1] == {'fingerprint':'e'*64,'offset':0}
        dlg.locator('.soft').click()
        assert not calls('setProviderRules')
        rules.click()
        dlg.locator('.primary').click()
        assert calls('setProviderRules')[-1]=={'enabled':True,'reviewed':['e'*64]}
        loc('[aria-label="Правила от VPN-провайдера"][aria-checked="true"]').wait_for()
        rules.click()
        ev("() => { delete s.subscriptions[0].clashRules; emitState({subscriptions:s.subscriptions}) }")
        click('Расширенные')
        assert loc('.advanced-groups [aria-expanded=false]').count()==4
        assert not rules.is_visible()
        loc('[data-testid="dns-toggle"]').press('Enter')
        assert loc('[data-testid="regional-dns-select"]').input_value()=='none'
        loc('[data-testid="regional-dns-select"]').select_option('ru')
        assert calls('setDnsSettings')[-1]=={'regionalDnsPreset':'ru'}
        assert loc('[data-testid="dns-preset-select"]').input_value()=='auto'
        loc('[data-testid="dns-preset-select"]').select_option('quad9')
        assert calls('setDnsSettings')[-1]=={'dnsPreset':'quad9'}
        loc('[data-testid="dns-toggle"] .fold-status').filter(has_text='Quad9').wait_for(state='attached')
        assert loc('[data-testid="dns-preset-select"]').input_value() == 'quad9'
        loc('[data-testid="dns-preset-select"]').select_option('custom')
        loc('[data-testid="custom-dns-input"]').fill('https://1.1.1.1/dns-query\ntls://dns.quad9.net:853')
        loc('[data-testid="custom-dns-save"]').click()
        assert calls('setDnsSettings')[-1]=={'dnsPreset':'custom','customDnsServers':['https://1.1.1.1/dns-query','tls://dns.quad9.net:853']}
        loc('[data-testid="dns-toggle"] .fold-status').filter(has_text='Свой DNS').wait_for(state='attached')
        assert loc('[data-testid="dns-preset-select"]').input_value() == 'custom'
        loc('[data-dns-restore]').click()
        assert calls('setDnsSettings')[-1]=={'dnsPreset':'auto','regionalDnsPreset':'none'}
        assert loc('[data-testid="dns-preset-select"]').input_value()=='auto'
        assert fake_ip.get_attribute('aria-checked')=='false'
        fake_ip.click()
        loc('[aria-label="Режим Fake-IP"][aria-checked="true"]').wait_for()
        loc('[data-testid="network-toggle"]').press('Space')
        assert fake_ip.is_visible()
        assert ipv6.get_attribute('aria-checked')=='false'
        ipv6.click()
        loc('[aria-label="Поддержка IPv6"][aria-checked="true"]').wait_for()
        assert allow_lan.get_attribute('aria-checked')=='false'
        allow_lan.click()
        loc('[aria-label="Доступ из локальной сети"][aria-checked="true"]').wait_for()
        assert '192.168.43.112:28757' in loc('[data-testid="allow-lan-address"]').inner_text()
        loc('[data-testid="servers-toggle"]').click()
        ping = page.get_by_role('switch',name='Проверять пинг автоматически')
        initial_ping=ping.get_attribute('aria-checked')=='true'
        ping.click()
        ping.click()
        assert calls('setAutoPing')==[{'enabled':not initial_ping},{'enabled':initial_ping}]
        assert hide_hwid.get_attribute('aria-checked')=='false'
        hide_hwid.click()
        loc('[aria-label="Скрывать идентификатор устройства"][aria-checked="true"]').wait_for()
        loc('[data-testid="antidpi-toggle"]').click()
        tls_frag = loc('[data-testid="antidpi-tls-fragment-switch"]')
        ech_sw = loc('[data-testid="antidpi-ech-switch"]')
        smux_sw = loc('[data-testid="antidpi-smux-switch"]')
        assert tls_frag.get_attribute('aria-checked')=='false'
        tls_frag.click()
        loc('[data-testid="antidpi-tls-fragment-preset"]').select_option('aggressive')
        assert ech_sw.get_attribute('aria-checked')=='false'
        ech_sw.click()
        loc('[data-testid="antidpi-ech-query-input"]').fill('cloudflare-ech.com')
        loc('[data-testid="antidpi-ech-save"]').click()
        assert smux_sw.get_attribute('aria-checked')=='false'
        smux_sw.click()
        loc('[data-testid="antidpi-smux-protocol"]').select_option('yamux')
        loc('[data-testid="antidpi-smux-only-tcp"]').click()
        assert calls('setAntiDpiSettings')[-1]=={'smuxOnlyTcp':True}
        assert calls('setDnsFakeIp')==[{'enabled':True}]
        assert calls('setIpv6Enabled')==[{'enabled':True}]
        assert calls('setAllowLan')==[{'enabled':True}]
        assert calls('setHideDeviceHwid')==[{'enabled':True}]
        layout('advanced-settings')
        click('Общие')
        assert not fake_ip.is_visible()
        loc('[data-testid="backup-toggle"]').click()
        click('Сохранить копию')
        page.get_by_text("Резервная копия сохранена.").wait_for()
        click('Восстановить из файла')
        layout('backup')
        assert 'заново' in loc('dialog').inner_text()
        assert '2' in loc('dialog [data-backup-unresolved]').inner_text()
        assert 'ID' in loc('dialog [data-backup-privacy]').inner_text()
        loc('dialog .primary').click()
        click('Откатить')
        assert calls('previewBackup')[-1]['undo']
        page.keyboard.press('Escape')

        # Cloud WebDAV backup UI flow
        assert loc('[data-testid="cloud-backup-section"]').is_visible()
        assert not loc('[data-testid="cloud-backup-form"]').is_visible()
        loc('[data-testid="cloud-backup-toggle"]').click()
        loc('[data-testid="cloud-backup-form"]').wait_for()
        assert loc('[data-testid="cloud-server-url"]').input_value()=='https://webdav.yandex.ru'
        loc('[data-testid="cloud-provider-koofr"]').click()
        assert loc('[data-testid="cloud-server-url"]').input_value()=='https://app.koofr.net/dav/Koofr'
        loc('[data-testid="cloud-provider-nextcloud"]').click()
        loc('[data-testid="cloud-server-url"]').fill('https://cloud.example.invalid/remote.php/dav/files/alice/')
        loc('[data-testid="cloud-remote-path"]').fill('CarbonVPN/Work')
        loc('[data-testid="cloud-username"]').fill('alice-webdav')
        loc('[data-testid="cloud-password"]').fill('secret-webdav-pass')
        loc('[data-testid="cloud-encryption-password"]').fill('secret-enc-key-2026')
        layout('cloud-backup-form')
        loc('[data-testid="cloud-backup-test-draft"]').click()
        assert 'Подключение успешно' in loc('[data-testid="cloud-backup-message"]').inner_text()
        loc('[data-testid="cloud-backup-save"]').click()
        loc('[data-testid="cloud-backup-form"]').wait_for(state='hidden')
        assert 'Nextcloud' in loc('[data-testid="cloud-backup-badge"]').inner_text()
        body_text = loc('body').inner_text()
        assert 'secret-webdav-pass' not in body_text and 'secret-enc-key-2026' not in body_text and 'alice-webdav' not in body_text
        loc('[data-testid="cloud-backup-upload"]').click()
        assert 'Отправлено в облако' in loc('[data-testid="cloud-backup-sync-status"]').inner_text()
        loc('[data-testid="cloud-backup-restore"]').click()
        layout('cloud-backup-restore-dialog')
        assert 'Восстановить из облака?' in loc('dialog').inner_text()
        assert 'старше' in loc('dialog [data-backup-older]').inner_text()
        assert 'быстрого отката' in loc('dialog').inner_text()
        loc('dialog .primary').click()
        assert 'Восстановлено из облака' in loc('[data-testid="cloud-backup-sync-status"]').inner_text()
        for w,h in [(860,600),(980,640),(1220,780)]:
            page.set_viewport_size({'width': w, 'height': h})
            layout('cloud-backup-responsive')
        page.set_viewport_size({'width': 980, 'height': 640})
        loc('[data-testid="cloud-backup-toggle"]').click()
        loc('[data-testid="cloud-backup-clear"]').click()
        loc('dialog .danger').click()
        assert not loc('[data-testid="cloud-backup-upload"]').is_visible()
        assert calls('clearCloudBackupConfig')
        print('Cloud WebDAV backup form, presets, upload, restore confirmation, privacy and reset OK')

        loc('#guard-card [role=switch]').click()
        layout('guard-confirm')
        assert not calls('setGuard')
        click('Отмена')
        loc('#guard-card [role=switch]').click()
        click('Включить защиту')
        nav('dashboard')
        loc('[data-power]').first.click()
        assert not calls('toggleMainVpn')
        loc('dialog .danger').click()
        loc('.guard-notice').wait_for()
        assert calls('toggleMainVpn')[-1]=={'enabled':False,'expectedGuard':True}
        layout('lock')
        loc('.guard-notice').click()
        loc('#guard-card [role=switch]').click()
        assert calls('setGuard')==[{'enabled':True},{'enabled':False}]
        assert loc('[data-testid="connection-mode-tun"]').get_attribute('aria-pressed')=='true'
        loc('[data-testid="connection-mode-proxy"]').click()
        assert loc('[data-testid="connection-mode-proxy"]').get_attribute('aria-pressed')=='true'
        assert loc('[data-testid="system-proxy-status-line"]').is_visible()
        assert loc('#guard-card [role=switch]').is_disabled()
        layout('system-proxy-settings')
        loc('[data-testid="connection-mode-tun"]').click()
        assert loc('[data-testid="connection-mode-tun"]').get_attribute('aria-pressed')=='true'
        assert not loc('#guard-card [role=switch]').is_disabled()
        print('Backup preview, rollback, protection confirmation, System Proxy mode toggle and Guard interlock OK')

        nav('radar')
        click('Статистика')
        loc('.periods').wait_for()
        layout('statistics')
        assert loc('.period strong').first.inner_text().startswith('3,00 ')
        amounts=lambda: [float(t.replace(',','.').split()[0]) for t in loc('.period strong').all_inner_texts()]
        assert amounts()==[3,4,5,6],amounts()
        loc('[aria-label="Статистика подписки"]').select_option(label='North')
        assert amounts()==[1,2,2,3],amounts()
        for i in [3,0,2,1]:
            loc('.period').nth(i).click()
            assert loc('.period').nth(i).get_attribute('aria-pressed')=='true'
        loc('[aria-label="Очистить статистику"]').click()
        loc('dialog .danger').click()
        loc('.empty-chart').wait_for()
        click('DNS-запросы')
        loc('.dns-row').first.wait_for()
        assert '2000 из 2000' in loc('.insight-toolbar').inner_text()
        assert 1<loc('.dns-row').count()<50
        click('Пауза')
        page.wait_for_function("() => calls.filter(c=>c.action==='stopDns').length===1")
        click('Только ошибки')
        assert loc('.dns-row').count()==1
        loc('.dns-row').first.click()
        assert 'NXDOMAIN' in loc('dialog').inner_text()
        page.keyboard.press('Escape')
        click('Только ошибки')
        click('Продолжить')
        loc('[aria-label="Поиск DNS"]').fill('dns-15.example')
        assert loc('.dns-row').count()==1
        loc('[aria-label="Очистить поиск"]').click()
        loc('.dns-scroll').evaluate('el=>el.scrollTop=el.scrollHeight')
        page.get_by_text('dns-1.example.invalid',exact=True).wait_for()
        for w,h in [(860,600),(980,640),(1220,780)]:
            page.set_viewport_size({'width': w, 'height': h})
            layout('DNS')
        loc('[aria-label="Очистить журнал"]').click()
        loc('.dns-empty').wait_for()
        ev("present(false)")
        wait(100)
        assert len(calls('stopDns'))>=3
        ev("present(true)")
        page.wait_for_function("() => calls.filter(c=>c.action==='startDns').length>=4")
        nav('settings')
        wait(150)
        assert len(calls('stopDns'))>=4
        for request in calls('getDns') + calls('stopDns'):
            assert str(UUID(request['watch'])) == request['watch']
        assert not errors,errors
        print('Traffic periods, provider filters, reset, DNS 2,000 rows, pause, search, privacy and resizing OK')

        # Multi-language (ru -> en -> zh-CN -> ru) live switching, zero Cyrillic leaks, and responsive layout
        ev("() => window.present(true)")
        loc('[data-settings-cat="0"]').click()
        loc('[data-testid="language-card"]').wait_for()
        assert loc('[data-testid="language-option-ru"]').get_attribute('aria-pressed') == 'true'
        stop_before = len(calls('stopCore'))
        start_before = len(calls('startCore'))

        def assert_no_cyrillic(tag):
            leaked = ev("""() => {
              const text = document.body.innerText
                .replaceAll('Русский', '')
                .replaceAll('Telegram напрямую', '') // exact user-defined tunnel label
                .replaceAll('.рф', '');
              const m = text.match(/[\\u0400-\\u04FF]+/g);
              return m ? [...new Set(m)].slice(0, 12) : [];
            }""")
            assert not leaked, (tag, leaked)

        for lang_code, expected_html_lang, checks in [
            ('en', 'en', {
                'settings_h1': 'Settings',
                'lang_title': 'Language',
                'dashboard_nav': 'Home',
                'tunnels_nav': 'My Tunnels',
                'monitor_h1': 'Flow Monitor',
                'backup_lang_dt': 'Language',
            }),
            ('zh-CN', 'zh-CN', {
                'settings_h1': '设置',
                'lang_title': '界面语言',
                'dashboard_nav': '首页',
                'tunnels_nav': '我的分流',
                'monitor_h1': '流量监控',
                'backup_lang_dt': '界面语言',
            }),
        ]:
            nav('settings')
            loc('[data-settings-cat="0"]').click()
            loc(f'[data-testid="language-option-{lang_code}"]').click()
            page.wait_for_function(f"() => document.documentElement.lang === '{expected_html_lang}'")
            assert loc(f'[data-testid="language-option-{lang_code}"]').get_attribute('aria-pressed') == 'true'
            assert calls('setLanguage')[-1] == {'language': lang_code}
            assert len(calls('stopCore')) == stop_before and len(calls('startCore')) == start_before

            # Check General + Advanced + Cloud Backup form + Backup preview dialog
            startup_registration(lang_code)
            assert checks['settings_h1'] in loc('h1').first.inner_text()
            assert checks['lang_title'] in loc('[data-testid="language-card"]').inner_text()
            assert loc('[data-nav="dashboard"]').inner_text().strip() == checks['dashboard_nav']
            assert checks['tunnels_nav'] in loc('[data-nav="tunnels"]').inner_text()
            for w,h in [(980,640),(1220,780)]:
                page.set_viewport_size({'width': w, 'height': h})
                layout(f'{lang_code}-general-{w}')
                assert loc('main').evaluate('el => el.scrollHeight === el.clientHeight')
            loc('[data-settings-cat="5"]').click()
            for group in ['dns','network','servers','antidpi']:
                loc(f'[data-testid="{group}-toggle"]').click()
            for w,h in [(980,640),(1220,780)]:
                page.set_viewport_size({'width': w, 'height': h})
                layout(f'{lang_code}-advanced-{w}')
                assert_no_cyrillic(f'{lang_code}-advanced-{w}')
            loc('[data-settings-cat="0"]').click()
            loc('[data-testid="backup-toggle"]').click()
            loc('[data-testid="cloud-backup-toggle"]').click()
            for w, h in [(980, 640), (1220, 780)]:
                page.set_viewport_size({'width': w, 'height': h})
                layout(f'{lang_code}-settings-general-{w}')
                assert_no_cyrillic(f'{lang_code}-settings-general-{w}')
            page.set_viewport_size({'width': 980, 'height': 640})
            loc('[data-testid="cloud-backup-toggle"]').click()

            # Check backup restore preview displays Language row in target locale
            loc('.backup-actions button').nth(1).click()
            loc('dialog[open]').wait_for()
            assert checks['backup_lang_dt'] in loc('dialog[open]').inner_text()
            layout(f'{lang_code}-backup-dialog')
            assert_no_cyrillic(f'{lang_code}-backup-dialog')
            page.keyboard.press('Escape')

            # Appearance, Subscriptions (+ SourceDialog), Routes (+ panels), Updates
            loc('[data-settings-cat="1"]').click()
            layout(f'{lang_code}-settings-appearance')
            assert_no_cyrillic(f'{lang_code}-settings-appearance')

            loc('[data-settings-cat="2"]').click()
            assert not loc('[data-testid=panel-private]').count()
            ev("()=>emitState({subscriptionRequestsPaused:true})")
            page.get_by_test_id('resume-requests').click()
            assert calls('resumeSubscriptionRequests')[-1] == {}
            assert not page.get_by_test_id('resume-requests').count()
            layout(f'{lang_code}-settings-profiles')
            assert_no_cyrillic(f'{lang_code}-settings-profiles')
            loc('.provider-toolbar button.primary').click()
            loc('dialog[open]').wait_for()
            layout(f'{lang_code}-source-dialog')
            assert_no_cyrillic(f'{lang_code}-source-dialog')
            page.keyboard.press('Escape')

            loc('[data-settings-cat="3"]').click()
            loc('[data-testid="smart-calibration-toggle"]').click()
            gemini_route(lang_code)
            loc('[data-testid="faceit-routing-toggle"]').click()
            assert loc('[data-gemini-scope]').inner_text()
            assert loc('[data-service-scope]').count() == 1
            layout(f'{lang_code}-settings-routes')
            assert_no_cyrillic(f'{lang_code}-settings-routes')

            loc('[data-settings-cat="4"]').click()
            page.set_viewport_size({'width': 800, 'height': 600})
            card = loc('[data-testid="app-update-card"]')
            ev('''()=>{window.originalUpdate=s.appUpdate;emitState({appUpdate:{...s.appUpdate,status:'error',
              updateAvailable:false,checkedAt:new Date().toISOString(),checkUnavailable:true,error:null}})}''')
            card.locator('[role=status]').first.wait_for()
            assert 'GitHub' not in card.inner_text()
            assert not card.locator('[role=status]').first.locator('svg').count()
            layout(f'{lang_code}-update-unavailable')
            assert_no_cyrillic(f'{lang_code}-update-unavailable')
            ev("()=>emitState({appUpdate:{...s.appUpdate,checkUnavailable:false,error:'test-bad-signature'}})")
            card.get_by_text('test-bad-signature').wait_for()
            ev("()=>emitState({appUpdate:window.originalUpdate})")
            ev("()=>{emitState({recentIssue:{kind:'device',observedAt:'2026-01-03T10:01:02Z',active:true}});helpFromTray()}")
            help_view=loc('[data-connection-help]')
            help_view.wait_for()
            assert '2026' in help_view.locator('time').inner_text()
            contact=help_view.locator('[data-help-contact] summary')
            contact.press('Enter')
            assert 'MisterAnchous/CarbonVPN' in help_view.inner_text()
            contact.press('Enter')
            guide=help_view.locator('[data-offline-guide]')
            guide.locator('summary').press('Enter')
            assert guide.locator('li').count() >= 4
            assert all(name in guide.inner_text() for name in ('Windows','Guard','Setup','Portable'))
            assert not guide.locator('a,iframe,img,button').count()
            assert help_view.locator('[data-testid="diagnostics"]').is_enabled()
            layout(f'{lang_code}-help')
            assert_no_cyrillic(f'{lang_code}-help')
            saved_before=len(calls('saveDiagnostics'))
            help_view.locator('[data-testid="diagnostics"]').press('Enter')
            loc('.diagnostic-preview').wait_for()
            assert 'mainConfirmed' in loc('.diagnostic-preview').inner_text()
            page.keyboard.press('Escape')
            loc('.diagnostic-preview').wait_for(state='detached')
            assert not len(calls('saveDiagnostics'))-saved_before
            page.keyboard.press('Escape')
            help_view.wait_for(state='detached')
            loc('[data-open-help]').click()
            help_view.wait_for()
            help_view.locator('[data-testid="diagnostics"]').click()
            help_view.locator('dialog[open] .primary').click()
            assert len(calls('saveDiagnostics'))==saved_before+1
            page.keyboard.press('Escape')
            help_view.wait_for(state='detached')
            ev('()=>emitState({recentIssue:null})')
            startup_prev=ev("()=>s.autostartEnabled")
            ev("()=>emitState({autostartEnabled:true})")
            for mode in ('prepare', 'boot', 'manual'):
                card.locator('[data-maintenance]').click()
                assert card.locator('[data-mode]').count()==3
                card.locator('[data-mode="'+mode+'"]').click()
                assert calls('setAppMaintenance')[-1]=={'mode':mode}
            ev("enabled=>emitState({autostartEnabled:enabled})", startup_prev)
            assert not loc('[data-summary-privacy]').count()
            for create in (True,False):
                page.get_by_test_id('support-file').click()
                assert calls('supportFile')[-1]=={'create':create}
            assert_no_cyrillic(f'{lang_code}-updates')
            card.locator('button').first.click()
            card.locator('[data-testid="download-update"]').click()
            card.locator('[data-testid="restart-update"]').wait_for()
            startup_was=ev("()=>s.autostartEnabled")
            ev("()=>emitState({autostartEnabled:true})")
            schedule=card.locator('[data-schedule-update]')
            previous_count=len(calls('scheduleUpdate'))
            install_before=len(calls('installAppUpdate'))
            schedule.press("Enter")
            loc('dialog[open]').wait_for()
            page.keyboard.press('Escape')
            loc('dialog[open]').wait_for(state='detached')
            assert len(calls('scheduleUpdate'))==previous_count
            schedule.click()
            assert '2.1.2' in loc('dialog[open]').inner_text()
            loc('dialog[open] .danger').click()
            card.locator('[role=status]').filter(has_text='2.1.2').wait_for()
            assert calls('scheduleUpdate')[-1]=={'enabled':True,'version':'2.1.2','sha256':'a'*64}
            schedule.click()
            assert calls('scheduleUpdate')[-1]['enabled']==False
            ev("enabled=>emitState({autostartEnabled:enabled})",startup_was)
            card.locator('[data-testid="restart-update"]').click()
            loc('dialog[open]').wait_for()
            page.keyboard.press('Escape')
            loc('dialog[open]').wait_for(state='detached')
            assert len(calls('installAppUpdate'))==install_before
            shots = repo / 'artifacts' / 'update-ui'
            shots.mkdir(parents=True, exist_ok=True)
            card.scroll_into_view_if_needed()
            page.screenshot(path=str(shots / f'{lang_code}.png'))
            card.locator('[data-testid="later-update"]').click()
            card.locator('[data-testid="show-update"]').click()
            card.locator('[data-testid="restart-update"]').wait_for()
            layout(f'{lang_code}-settings-updates')
            assert_no_cyrillic(f'{lang_code}-settings-updates')
            card.locator('[data-testid="restart-update"]').click()
            loc('dialog[open]').wait_for()
            ev("()=>emitState({appUpdate:{...s.appUpdate,expectedSha256:'b'.repeat(64)}})")
            loc('dialog[open]').wait_for(state='detached')
            assert len(calls('installAppUpdate'))==install_before
            card.locator('[data-testid="restart-update"]').click()
            version_in_confirm='2.1.2' in loc('dialog[open]').inner_text()
            loc('dialog[open] .danger').click()
            assert len(calls('installAppUpdate'))==install_before+1
            assert calls('installAppUpdate')[-1]=={'version':'2.1.2','sha256':'b'*64}
            assert version_in_confirm
            ev("()=>emitState({appUpdate:{...s.appUpdate,status:'ready'}})")

            # Dashboard + Active Routes dialog
            nav('dashboard')
            for w, h in [(980, 640), (1220, 780)]:
                page.set_viewport_size({'width': w, 'height': h})
                layout(f'{lang_code}-dashboard-{w}')
                assert_no_cyrillic(f'{lang_code}-dashboard-{w}')
            page.set_viewport_size({'width': 980, 'height': 640})
            loc('.power-actions button').first.click()
            loc('dialog[open]').wait_for()
            layout(f'{lang_code}-routes-dialog')
            assert 'Telegram напрямую' in loc('dialog[open]').inner_text()
            assert_no_cyrillic(f'{lang_code}-routes-dialog')
            page.keyboard.press('Escape')

            # Tunnels + TunnelModal
            nav('tunnels')
            layout(f'{lang_code}-tunnels')
            assert_no_cyrillic(f'{lang_code}-tunnels')
            failed_priority(lang_code)
            loc('[data-priority-toggle]').press('Enter')
            editor = loc('[data-priority]')
            editor.locator('button').nth(1).press('Space')
            editor.locator('button.primary:enabled').wait_for()
            layout(f'{lang_code}-priority')
            assert_no_cyrillic(f'{lang_code}-priority')
            assert calls('previewPriority')[-1]['ids'][0] != calls('previewPriority')[-2]['ids'][0]
            editor.locator('button.primary').press('Enter')
            editor.wait_for(state='detached')
            assert calls('applyPriority')[-1] == calls('previewPriority')[-1]
            loc('main button.primary').first.click()
            loc('dialog.drawer-shell').wait_for()
            layout(f'{lang_code}-tunnel-modal')
            assert_no_cyrillic(f'{lang_code}-tunnel-modal')
            tunnel_layout(lang_code)
            page.keyboard.press('Escape')

            # Flow Manager: Connections, Statistics, DNS
            nav('radar')
            assert checks['monitor_h1'] in loc('h1').first.inner_text()
            for tab_id in ['connections', 'statistics', 'dns']:
                loc(f'[data-monitor-tab="{tab_id}"]').click()
                if tab_id == 'connections':
                    ev('sampleRoute()')
                    loc('.radar-exit [title="Berlin → WARP"]').first.wait_for()
                    values = loc('.monitor-content .text-right.tabular-nums').first.inner_text()
                    assert '1.5 ' in values and '1.00 ' in values, (lang_code, values)
                    if lang_code == 'en' and (repo/'artifacts').exists():
                        layout('chain-monitor')
                        page.screenshot(path=repo/'artifacts'/'chains-monitor.png')
                    before = len(calls('analyzeRoute'))
                    # Measure the simulator independently of the monitor tab's entrance.
                    loc('.monitor-content').evaluate('e => Promise.all(e.getAnimations().map(a => a.finished))')
                    loc('[data-debug-toggle]').press('Enter')
                    sim = loc('[data-simulator]')
                    sim.wait_for()
                    panel = loc('.radar-panel')
                    top = panel.bounding_box()['y']
                    wait(320)
                    assert len(calls('analyzeRoute')) == before
                    assert not sim.locator('.route-report').count()
                    assert abs(panel.bounding_box()['y'] - top) < 1
                    assert sim.bounding_box()['height'] < 150
                    assert top >= sim.bounding_box()['y'] + sim.bounding_box()['height']
                    sim.locator('[data-rule-conflicts]').press('Enter')
                    sim.locator('.route-list li').first.wait_for()
                    assert len(calls('analyzeRoute')) == before + 1
                    sim.locator('[data-rule-conflicts]').press('Enter')
                    assert abs(panel.bounding_box()['y'] - top) < 1
                    sim.locator('select').first.select_option(index=2)
                    sim.locator('input').nth(1).fill('work.example')
                    sim.locator('[data-prediction]').wait_for()
                    assert calls('analyzeRoute')[-1]['query']['processPath'] == r'C:\Tools\chrome.exe'
                    assert 'work.example' in sim.inner_text()
                    sim.locator('[data-route-conditions]').press('Enter')
                    sim.locator('.route-advanced select').select_option('UDP')
                    sim.locator('.route-explanation').filter(has_text='UDP').wait_for(timeout=4000)
                    assert 'udpUnsupported' not in sim.inner_text()
                    sim.locator('[data-route-conditions]').press('Enter')
                    row = loc('[data-radar-row]').first
                    row.locator('button').nth(1).press('Space')
                    row.locator('[data-prediction]').wait_for()
                    assert not row.locator('dl').first.is_visible()
                    assert 'DOMAIN-SUFFIX' not in row.inner_text()
                    row.locator('.route-fold summary').last.press('Enter')
                    assert 'fake-ip' in row.locator('dl').first.inner_text() and 'Berlin' in row.locator('dl').first.inner_text()
                    row.locator('.route-fold summary').last.press('Enter')
                    row.locator('.route-tools button').first.press('Enter')
                    row.locator('[data-scope]').select_option('path')
                    assert row.locator('button.primary').is_disabled()
                    row.locator('[data-destination]').select_option(':MainVpn')
                    row.locator('[data-impact]').wait_for()
                    row.locator('[data-impact] summary').press('Enter')
                    assert 'work.example' in row.locator('[data-impact]').inner_text()
                    main_off=not ev('s.mainVpnEnabled')
                    consent=row.locator('.route-consent input')
                    if main_off:
                        assert row.locator('button.primary').is_disabled()
                        consent.check()
                        ev("()=>emitState({mainVpnEnabled:true})")
                        row.locator('[data-impact]').wait_for()
                        consent.wait_for(state='detached')
                        ev("()=>emitState({mainVpnEnabled:false})")
                        consent.wait_for()
                        assert not consent.is_checked() and row.locator('button.primary').is_disabled()
                        consent.check()
                    else:
                        assert not consent.count()
                    assert row.locator('button.primary').is_enabled()
                    row.locator('button.primary').press('Enter')
                    sim.locator('[data-undo] summary').first.wait_for()
                    assert calls('reassignRadarItem')[-1]['processPath'] == r'C:\Apps\chrome.exe'
                    choice=calls('reassignRadarItem')[-1]
                    assert choice['confirmDirect']==main_off
                    assert not choice['host'] and not choice['processName']
                    assert choice['context']['host'] and choice['context']['processPath']==choice['processPath']
                    sim.locator('[data-undo] summary').first.press('Space')
                    sim.locator('[data-undo] button').press('Enter')
                    sim.locator('[data-undo] summary').first.wait_for(state='detached')
                    assert calls('undoRoute')
                layout(f'{lang_code}-monitor-{tab_id}')
                assert_no_cyrillic(f'{lang_code}-monitor-{tab_id}')

        # Switch back to Russian and confirm instant round-trip without touching core
        nav('settings')
        loc('[data-settings-cat="0"]').click()
        loc('[data-testid="language-option-ru"]').click()
        page.wait_for_function("() => document.documentElement.lang === 'ru'")
        assert 'Настройки' in loc('h1').first.inner_text()
        loc('[data-settings-cat="4"]').click()
        page.set_viewport_size({'width': 800, 'height': 600})
        card.locator('[data-testid="restart-update"]').wait_for()
        card.scroll_into_view_if_needed()
        page.screenshot(path=str(shots / 'ru.png'))
        loc('[data-settings-cat="0"]').click()
        assert len(calls('stopCore')) == stop_before and len(calls('startCore')) == start_before

        # Verify Russian locale decimal comma formatting in Flow Monitor (formatSpeed / formatBytes)
        nav('radar')
        loc('[data-monitor-tab="connections"]').click()
        ev('sampleRoute()')
        ru_values = loc('.monitor-content .text-right.tabular-nums').first.inner_text()
        assert '1,5 ' in ru_values and '1,00 ' in ru_values, ('ru', ru_values)

        # Verify Faceit DIRECT option is disabled and shows Guard hint when Guard is enabled
        nav('settings')
        loc('[data-settings-cat="3"]').click()
        prev_faceit = ev("() => ({ guardEnabled: s.guardEnabled, faceitMoscowWhitelistEnabled: s.faceitMoscowWhitelistEnabled, faceitMoscowServer: s.faceitMoscowServer })")
        ev("() => emitState({ guardEnabled: true, faceitMoscowWhitelistEnabled: true, faceitMoscowServer: 'DIRECT' })")
        if loc('[data-testid="faceit-routing-toggle"]').get_attribute('aria-expanded') != 'true':
            loc('[data-testid="faceit-routing-toggle"]').click()
        loc('[data-testid="faceit-moscow-server-select"]').wait_for()
        assert loc('[data-testid="faceit-moscow-server-select"] option[value="DIRECT"]').is_disabled()
        loc('[data-testid="faceit-guard-direct-hint"]').wait_for()
        ev("p => emitState(p)", prev_faceit)

        # Verify usingSavedServers banner renders for SUBSCRIPTION_PROVIDER_ERROR and SUBSCRIPTION_RATE_LIMIT
        loc('[data-settings-cat="2"]').click()
        prev_subs = ev("() => ({ subscriptions: s.subscriptions, subscription: s.subscription })")
        for issue_code in ('SUBSCRIPTION_PROVIDER_ERROR', 'SUBSCRIPTION_RATE_LIMIT', 'SUBSCRIPTION_INCOMPLETE'):
            ev("""code => {
                const sub = { ...s.subscriptions[0], enabled: true, isLocal: false, needsSource: false, accessWithdrawn: false,
                    meta: { ...s.subscriptions[0].meta, hasSourceUrl: true, nodeCount: 3, updatedAt: '2026-12-15T10:00:00Z',
                        lastError: 'Temporary panel error', accessIssue: code, deviceLimitReached: false, hwidConsentNeeded: false } };
                emitState({ subscriptions: [sub], subscription: sub.meta });
            }""", issue_code)
            loc('[data-testid="saved-servers"]').first.wait_for()
        ev("p => emitState(p)", prev_subs)

        # Verify modal dialog restores focus to its trigger button when dismissed with Escape
        trigger_btn = loc('.provider-toolbar button.primary')
        trigger_btn.focus()
        trigger_btn.click()
        loc('dialog[open]').wait_for()
        page.keyboard.press('Escape')
        loc('dialog[open]').wait_for(state='detached')
        page.wait_for_function("() => document.activeElement === document.querySelector('.provider-toolbar button.primary')")

        # Verify strict CSP meta tag and non-error toast rendering (success/info/warning)
        csp = ev("() => document.querySelector('meta[http-equiv=\"Content-Security-Policy\"]')?.getAttribute('content') || ''")
        assert "default-src 'none'" in csp and "script-src 'self'" in csp and "'unsafe-eval'" not in csp, csp
        ev("() => window.emitToast('success', 'Tunnel saved OK')")
        ev("() => window.emitToast('info', 'Info toast OK')")
        ev("() => window.emitToast('warning', 'Warn toast OK')")
        loc('[data-toast-kind="success"]').wait_for()
        loc('[data-toast-kind="info"]').wait_for()
        loc('[data-toast-kind="warning"]').wait_for()
        assert loc('[data-toast-kind="success"]').get_attribute('role') == 'status'
        assert 'Tunnel saved OK' in loc('[data-toast-kind="success"]').inner_text()

        # Verify handleSelectAndConnectServer uses fresh selectMainCountry snapshot (no stale closure)
        nav('dashboard')
        start_calls_0 = len(calls('startCore'))
        ev("() => { window.selectMakesCoreRunning = true; window.emitState({ coreRunning: false }); }")
        loc('[data-slot]').nth(0).click()
        page.wait_for_timeout(120)
        assert len(calls('startCore')) == start_calls_0, 'Stale closure triggered redundant startCore'
        ev("() => { window.selectMakesCoreRunning = false; window.emitState({ coreRunning: false }); }")
        loc('[data-slot]').nth(0).click()
        page.wait_for_function(f"() => window.calls.filter(c=>c.action==='startCore').length === {start_calls_0 + 1}")

        # Check Compatibility command, collapsed technical details, safe auto-tune & reset
        loc('[data-testid="compat-check-btn"]').first.click()
        loc('[data-testid="compat-dialog"]').wait_for()
        loc('[data-testid="compat-verdict"]').wait_for()
        assert loc('[data-testid="compat-verdict"]').get_attribute('data-failure') == 'tls_error'
        assert not loc('[data-testid="compat-details"]').evaluate('el => el.open'), 'Technical details must stay collapsed by default'
        layout('compat-dialog-tls-error')
        loc('[data-testid="compat-details"] summary').click()
        assert loc('[data-testid="compat-details"]').evaluate('el => el.open')
        assert 'TLS-фрагментация' in loc('[data-testid="compat-details"]').inner_text()
        ev("() => {window.tuningFails=true}")
        loc('[data-testid="compat-autotune-btn"]').click()
        page.wait_for_function("() => calls.some(c=>c.action==='autoTuneNodeCompatibility')")
        loc('[data-testid="compat-verdict"][data-ok=false]').wait_for()
        assert not loc('[data-testid="compat-active-mode"]').count()
        assert not ev("()=>s.servers.some(n=>n.compatibilityModeId)")
        ev("() => {window.tuningFails=false}")
        loc('[data-testid="compat-autotune-btn"]').click()
        page.wait_for_function("() => document.querySelector('[data-testid=\"compat-verdict\"]')?.getAttribute('data-ok') === 'true'")
        loc('[data-testid="compat-active-mode"]').wait_for()
        layout('compat-dialog-tuned')
        assert len(calls('autoTuneNodeCompatibility')) >= 1
        loc('[data-testid="compat-reset-mode-btn"]').click()
        page.wait_for_function("() => window.calls.filter(c=>c.action==='clearNodeCompatibilityOverride').length >= 1")
        page.keyboard.press('Escape')
        loc('[data-testid="compat-dialog"]').wait_for(state='detached')

        # Verify SourceDialog QR scan does not overwrite a user-entered profile title (stale closure fix)
        nav('settings')
        loc('[data-settings-cat="2"]').click()
        loc('.provider-toolbar button.primary').click()
        loc('dialog[open]').wait_for()
        ev("() => { window.qrSuggestedTitle = 'QR Suggested Name'; }")
        loc('dialog input').first.fill('My Custom Profile')
        loc('.qr-methods button').nth(1).click()
        loc('.qr-success').wait_for()
        assert loc('dialog input').first.input_value() == 'My Custom Profile', 'QR scan overwrote user-entered title'
        loc('[aria-label="Сбросить QR-код"]').click()
        loc('dialog input').first.fill('')
        loc('.qr-methods button').nth(1).click()
        loc('.qr-success').wait_for()
        assert loc('dialog input').first.input_value() == 'QR Suggested Name', 'QR scan failed to fill empty title'
        ev("() => { window.qrSuggestedTitle = ''; }")
        # Verify SourceDialog sets hasActiveModalBlocker=true while open, and clears on close
        page.wait_for_function("() => JSON.parse(window.__savedSessionJson || '{}').hasActiveModalBlocker === true")
        page.keyboard.press('Escape')
        page.wait_for_function("() => JSON.parse(window.__savedSessionJson || '{}').hasActiveModalBlocker === false")

        # Verify deep-sleep reload restores active tab + unfinished TunnelModal draft
        nav('tunnels')
        loc('main button.primary').first.click()
        loc('dialog.drawer-shell').wait_for()
        name_input = loc('dialog.drawer-shell input[required]')
        check_draft_sync(page)
        name_input.fill('Sample')
        wait(450)
        box = name_input.bounding_box()
        y = box['y'] + box['height']/2
        page.mouse.move(box['x'] + box['width'] - 20, y)
        page.mouse.down()
        page.mouse.move(30, y, steps=12)
        page.mouse.up()
        wait(300)
        assert loc('dialog[open]').count() == 1 and name_input.is_visible()
        assert name_input.evaluate('e => e.selectionStart === 0 && e.selectionEnd === e.value.length')
        page.keyboard.press('Backspace')
        assert name_input.input_value() == ''
        page.mouse.click(30, y)
        loc('dialog.drawer-shell').wait_for(state='detached')
        loc('main button.primary').first.click()
        loc('dialog.drawer-shell input[required]').fill('Draft Deep Sleep Tunnel')
        loc('dialog.drawer-shell button:has-text("Сайты")').click()
        loc('dialog.drawer-shell input[placeholder*="example"], dialog.drawer-shell input[placeholder*="youtube"], dialog.drawer-shell form input[type="text"]').last.fill('work.example.org')
        page.wait_for_function("() => { const st = JSON.parse(window.__savedSessionJson || '{}'); return st.activeTab === 'tunnels' && st.tunnelDraft && st.tunnelDraft.name === 'Draft Deep Sleep Tunnel' && st.tunnelDraft.domainInput === 'work.example.org'; }")
        saved_session = ev("() => window.__savedSessionJson")
        # Recreate page (simulates WebView2 teardown in DeepSleep -> fresh page on wake)
        page2 = browser.new_page(viewport={"width": 980, "height": 640})
        page2.set_default_timeout(4500)
        page2.on('pageerror', lambda e: errors.append(str(e)))
        page2.on('console', lambda m: errors.append(m.text) if m.type == 'error' else None)
        page2.route('**/*', lambda r: r.fulfill(path=assets[r.request.url]) if r.request.url in assets else r.abort())
        page2.add_init_script(f"window.__hostSession = {saved_session};")
        page2.add_init_script(mock)
        page2.goto(origin + 'index.html')
        page2.wait_for_function('() => window.ready')
        page2.locator('dialog.drawer-shell').wait_for()
        assert page2.locator('dialog.drawer-shell input[required]').input_value() == 'Draft Deep Sleep Tunnel'
        assert page2.locator('dialog.drawer-shell form input[type="text"]').last.input_value() == 'work.example.org'
        # Pressing Escape must detect unsaved edits compared to original rule baseline
        page2.keyboard.press('Escape')
        page2.locator('dialog.dialog').wait_for()
        page2.locator('dialog.dialog button.danger, dialog.dialog button:has-text("Не сохранять"), dialog.dialog button:has-text("Закрыть без")').first.click()
        page2.locator('dialog.drawer-shell').wait_for(state='detached')
        page2.wait_for_function("() => JSON.parse(window.__savedSessionJson || '{}').tunnelDraft === null")
        page2.close()

        assert not errors, errors
        print('Multi-language RU/EN/ZH-CN switching, CSP, non-error toasts, server select race fix, SourceDialog QR title preservation, deep-sleep draft restore, and responsive layouts OK')
    finally:
        if errors:
            print(errors)
        browser.close()


if __name__ == '__main__':
    with sync_playwright() as pw:
        run(pw)
