"""Built React UI against a synthetic WebView2 host. Nothing leaves the browser."""
import json
import subprocess
from pathlib import Path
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
  const meta = {...s.subscription,nodeCount:1};
  s.subscriptions = ids.map((id,i)=>({id,title:title[i],meta,enabled:true,
    intervalHours:12,autoUpdate:false,needsSource:false,isLocal:false}));
  s.servers = ids.map((id,i)=>({...s.servers[0],name:"Berlin",providerId:id,
      providerTitle:title[i],id:'cvpn-'+id+'-'+'e'.repeat(24)}));
  s.activeMainNode=s.servers[0].id;
  s.mainPinnedServer=s.activeMainNode;
  s.mainSelectionMode='PinnedServer';
  s.favoriteServers=[];
  s.guardEnabled=false; s.guardState='off'; s.isPreviewMode=false;
  window.s=s;
  let handle;
  const prefs={accent:"amethyst",systemAllowed:true,visible:true};
  const calls=window.calls=[];
  window.present=visible=>handle({data:{type:'event',event:'presentation',data:{...prefs,visible}}});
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
  let watch=0;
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
        case 'getUiPreferences': return send(prefs);
        case 'getPingRunStatus': return send(null);
        case 'getState':return send(s);
        case 'getRadar':return send([]);
        case 'uiReady':window.ready=true;return send({});
        case 'getTraffic':return send(data);
        case 'clearTraffic':data.rows=[];return send(true);
        case 'startDns':return send(String(++watch));
        case 'getDns':return send(watch===1&&!payload.after?queries:[]);
        case 'stopDns':case 'forgetQr':case 'exportBackup':case 'cancelRestore':case 'beginCamera':return send(true);
        case 'canUndoBackup':return send(false);
        case 'previewBackup':return send({createdAt:new Date().toISOString(),tunnels:5,previousTunnels:2,
          favorites:7,profiles:3,missingSources:1,accent:'amethyst',changesRouting:true,undo:payload.undo});
        case 'restoreBackup':return send(s);
        case 'scanQr':return send(payload.mode==='camera'?null:
          {token:'opaque-local-token',description:'https://demo.invalid/••••',isLocal:false});
        case 'setGuard':s.guardEnabled=payload.enabled;s.guardState=payload.enabled?'connected':'off';return send(s);
        case 'toggleMainVpn':s.mainVpnEnabled=payload.enabled;s.guardState=payload.enabled?'connected':'locked';return send(s);
        case 'selectMainCountry':s.activeMainNode=s.mainPinnedServer=payload.pinnedServer;return send(s);
        case 'setFavoriteServers':s.favoriteServers=payload.serverNames;return send(s);
        case 'manageSubscription':{
          const entry=s.subscriptions.find(p=>p.id===payload.id);
          if(payload.action==='add')s.subscriptions.push({...s.subscriptions[0],title:payload.title,id:'c'.repeat(32)});
          if(payload.action==='remove')s.subscriptions=s.subscriptions.filter(p=>p!==entry);
          if(payload.action==='edit')Object.assign(entry,payload);
          return send(s);
        }
        default:throw Error('Missing fixture for '+action)
      }
    }
  }
})();
""".replace('/*state*/', fixture.strip())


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
    page.wait_for_function('window.ready')
    loc=page.locator
    ev=page.evaluate
    wait=page.wait_for_timeout

    def click(text):
        page.get_by_text(text,exact=True).first.click()

    def nav(tab):
        loc('[data-nav="'+tab+'"]').click()

    def layout(name):
        wait(360)
        assert not errors, (name,errors)
        wide=ev("""()=>[...document.querySelectorAll('main, .dialog[open], header, .profile-card, .hero, .periods, .insight-toolbar, .server-tools, .dns-table')]
          .filter(e=>e.clientWidth&&e.scrollWidth-e.clientWidth>2).map(e=>[e.className,e.scrollWidth,e.clientWidth])""")
        assert not wide, (name,wide)
        assert 'cvpn-' not in loc('body').inner_text(), name

    def calls(name):
        return ev("action=>window.calls.filter(x=>x.action===action).map(x=>x.payload)",name)

    try:
        layout('dashboard')
        assert loc('.node-provider').all_inner_texts()==['North','South']
        loc('[aria-label="Фильтр подписок"]').select_option(label='South')
        assert loc('[data-server-row]').count()==1
        loc('[data-slot] button[aria-pressed]').first.click()
        wait(350)
        assert ev("s.favoriteServers[0]===s.servers[1].id")
        loc('[data-server-row]').first.click()
        wait(200)
        assert ev("s.mainPinnedServer===s.servers[1].id")
        nav('settings')
        click('Подписки')
        layout('profiles')
        click('Добавить подписку')
        layout('add')
        assert loc('.qr-methods button').count()==4
        click('Камера')
        page.wait_for_function("window.testTrack?.readyState==='live'")
        click('Остановить камеру')
        page.wait_for_function("window.testTrack.readyState==='ended'")
        for method in ['Файл','Экран','Буфер']:
            click(method)
            loc('.qr-success').wait_for()
            if method!='Буфер':
                loc('[aria-label="Сбросить QR-код"]').click()
        loc('dialog input').first.fill('Travel')
        loc('.dialog .primary').click()
        page.get_by_text('Travel',exact=True).first.wait_for()
        req=calls('manageSubscription')[-1]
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
        click('Сохранить копию')
        page.get_by_text("Резервная копия сохранена.").wait_for()
        click('Восстановить из файла')
        layout('backup')
        assert 'заново' in loc('dialog').inner_text()
        loc('dialog .primary').click()
        click('Откатить')
        assert calls('previewBackup')[-1]['undo']
        page.keyboard.press('Escape')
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
        layout('lock')
        loc('.guard-notice').click()
        loc('#guard-card [role=switch]').click()
        assert calls('setGuard')==[{'enabled':True},{'enabled':False}]
        print('Backup preview, rollback, protection confirmation and offline recovery link OK')

        nav('radar')
        click('Статистика')
        loc('.periods').wait_for()
        layout('statistics')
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
        page.wait_for_function("calls.filter(c=>c.action==='stopDns').length===1")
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
            page.set_viewport_size(dict(width=w,height=h))
            layout('DNS')
        loc('[aria-label="Очистить журнал"]').click()
        loc('.dns-empty').wait_for()
        ev("present(false)")
        wait(100)
        assert len(calls('stopDns'))>=3
        ev("present(true)")
        page.wait_for_function("calls.filter(c=>c.action==='startDns').length>=4")
        nav('settings')
        wait(150)
        assert len(calls('stopDns'))>=4
        assert not errors,errors
        print('Traffic periods, provider filters, reset, DNS 2,000 rows, pause, search, privacy and resizing OK')
    finally:
        if errors:
            print(errors)
        browser.close()


if __name__ == '__main__':
    with sync_playwright() as pw:
        run(pw)
