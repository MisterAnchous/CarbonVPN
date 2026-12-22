"""Run after npm run build in ui. Requires Node 24 and Python Playwright with Chromium.
All requests resolve to the built UI in memory. No real WebView, VPN or profile.
"""

if not __debug__:
    raise SystemExit("CarbonVPN checks require Python assertions. Remove -O and PYTHONOPTIMIZE.")

import json
import subprocess
from pathlib import Path

from playwright.sync_api import sync_playwright

repo = Path(__file__).resolve().parents[1]
root = repo / "src/CarbonVPN.App/wwwroot"
pw = sync_playwright().start()
browser = pw.chromium.launch()
page = browser.new_page(viewport={"width": 1220, "height": 780}, locale="ru-RU")
page.set_default_timeout(4000)
errors = []
page.on("pageerror", lambda e: errors.append(str(e)))
page.on("console", lambda e: errors.append(e.text) if e.type == "error" else None)
url = "https://demo.carbonvpn.test/index.html"
assets = {url: root / "index.html"}
assets.update(
    {
        "https://demo.carbonvpn.test/assets/" + f.name: f
        for f in (root / "assets").iterdir()
    }
)
page.route(
    "**/*",
    lambda r: (
        r.fulfill(path=assets[r.request.url]) if r.request.url in assets else r.abort()
    ),
)
loc = page.locator
wait = page.wait_for_timeout
ev = page.evaluate


def nav(tab):
    loc('[data-nav="' + tab + '"]').click()


def drag(y):
    handle = loc("[data-slot] button[aria-pressed]").first.bounding_box()
    x, top = handle["x"] + 16, handle["y"] + 16
    first = loc("[data-slot]").first.get_attribute("data-slot")
    page.mouse.move(x, top)
    page.mouse.down()
    page.mouse.move(x, top + y, steps=6)
    loc("[data-moving=true]").first.wait_for()
    page.mouse.up()
    wait(380)
    assert loc("[data-slot]").nth(1).get_attribute("data-slot") == first
    assert not loc("[data-moving=true]").count()


page.goto(url)
loc(".server-type").first.wait_for()
assert loc("[data-slot]").count() == 10
check = loc('[data-testid="active-server-indicator"]')
assert check.count() == 1
assert loc(".server-type").first.inner_text().replace("\n","")=="VLESSTCPREALITYYAML"
assert "Активные маршруты" in loc(".power-actions").inner_text()
assert "VPN включён" not in loc("body").inner_text()
assert check.evaluate("el => el.nextElementSibling.title.includes('пинг')")
assert not loc('[data-testid="hotspot-setting"]').count()
nav("settings")
loc('[data-settings-cat="5"]').click()
loc('[data-testid="network-toggle"]').click()
hotspot = loc('[data-testid="hotspot-setting"]')
assert hotspot.evaluate("el => el.classList.contains('advanced-line') && el.querySelector('button').offsetLeft === el.nextElementSibling.querySelector('button').offsetLeft")
page.get_by_role("switch", name="Раздача с телефона (LTE)").click()
assert loc('[data-testid="hotspot-setting"] [role=switch][aria-checked=true]').count() == 1
assert "Выберите Wi-Fi" not in loc('[data-testid="hotspot-setting"]').inner_text()
assert "Раздача с телефона" in loc('[data-testid="hotspot-setting"]').inner_text()
loc('[data-settings-cat="0"]').click()
nav("dashboard")
loc(".server-type").first.wait_for()
for i in [3, 2]:
    loc("[data-slot] button[aria-pressed]").nth(i).click()
    wait(410)
assert loc("[data-slot] button[aria-pressed=true]").count() == 2
drag(76)
nav("tunnels")
wait(390)
drag(246)
page.get_by_text("Добавить туннель").click()
loc("dialog.drawer-shell").wait_for()
page.keyboard.press("Escape")
loc("dialog.drawer-shell").wait_for(state="detached")
nav("settings")
# A category used to fade in again when the page transition finished.
wait(440)
ev("""window.settingsAnimations=[];
document.addEventListener('animationstart', e=>{
    if(e.target.matches('.settings-group'))settingsAnimations.push(e.animationName)
})""")
assert loc(".categories button").count() == 6
assert not loc('[data-settings-cat="6"]').count()
for i in [1, 2, 3, 4, 5, 0]:
    ev("settingsAnimations.length=0")
    loc(".categories button").nth(i).click()
    wait(430)
    assert ev("settingsAnimations") == ["settings-in"], (i, ev("settingsAnimations"))
    nav("radar")
    wait(340)
    ev("settingsAnimations.length=0")
    nav("settings")
    wait(440)
    assert ev("settingsAnimations") == ["settings-in"], (i, ev("settingsAnimations"))
print("All six categories enter exactly once")
loc('[data-settings-cat="5"]').click()
wait(400)
for group in ('antidpi', 'zapret'):
    heading = page.get_by_test_id(group + '-toggle')
    heading.scroll_into_view_if_needed()
    heading.evaluate('''h => {
        const {x,y} = h.getBoundingClientRect();
        window.foldShift=0;
        function measure() {
            const rect=h.getBoundingClientRect();
            window.foldShift=Math.max(window.foldShift,Math.abs(rect.x-x),Math.abs(rect.y-y));
            window.foldFrame=requestAnimationFrame(measure);
        }
        measure();
    }''')
    assert heading.get_attribute("aria-expanded") == "false"
    heading.click()
    wait(450)
    assert heading.get_attribute("aria-expanded") == "true"
    assert ev('window.foldShift') < 1, group
    if group == 'zapret':
        page.get_by_test_id('zapret-panel').wait_for()
    heading.click()
    wait(400)
    ev('cancelAnimationFrame(window.foldFrame)')
    assert ev('window.foldShift') < 1, group
page.get_by_test_id('zapret-panel').wait_for(state="hidden")
loc('[data-testid="network-toggle"]').click()
chrome = page.get_by_role("switch", name="Совместимость с Chrome")
assert chrome.get_attribute("aria-checked") == "true"
chrome.click()
assert chrome.get_attribute("aria-checked") == "false"
chrome.click()
loc(".categories button").nth(2).click()
page.get_by_role("switch", name="Автообновление подписки").click()
intervals = page.get_by_role("group", name="Интервал обновления")
assert intervals.locator("button").all_text_contents() == [
    "1 ч",
    "3 ч",
    "6 ч",
    "12 ч",
    "24 ч",
    "48 ч",
]
for hours in ["1 ч", "3 ч"]:
    intervals.get_by_role("button", name=hours, exact=True).click()
    assert intervals.locator('[aria-pressed="true"]').inner_text() == hours
for button in loc("button[aria-expanded]").all():
    button.click()
    wait(320)
    assert button.get_attribute("aria-expanded") == "true"
    button.click()
    wait(280)

loc(".categories button").nth(3).click()
for button in loc(".settings-group button[aria-expanded]").all():
    button.click()
    wait(330)
    assert button.get_attribute("aria-expanded") == "true"
    button.click()
    wait(250)
loc(".categories button").nth(1).click()
assert loc(".swatch").count()==8
assert "Анимации интерфейса" not in loc("body").inner_text()
accent_samples = {}


def sample_accent(selector, prop, pseudo=None):
    value = loc(selector).first.evaluate(
        "(el, args) => getComputedStyle(el, args[1])[args[0]]", [prop, pseudo])
    accent_samples.setdefault((selector, prop, pseudo), set()).add(value)


for i in range(8):
    loc(".swatch").nth(i).click()
    wait(320)
    assert loc(".swatch").nth(i).get_attribute("aria-pressed")=="true"
    assert 'radial-gradient' in loc('.swatch[aria-pressed=true]').evaluate('el=>getComputedStyle(el).backgroundImage')
    ratio=ev("""() => {
        const luminance=rgb=>rgb.map(v=>v/255).map(v=>v<=.04045?v/12.92:((v+.055)/1.055)**2.4)
                                  .reduce((a,v,i)=>a+v*[.2126,.7152,.0722][i],0)
        const rgb=getComputedStyle(document.documentElement).getPropertyValue('--accent').match(/[0-9.]+/g).map(Number)
        return (luminance(rgb)+.05)/(luminance([32,38,45])+.05)
    }""")
    assert ratio>=4.5, (i,ratio)
    loc('[data-settings-cat="0"]').click()
    for mode in ('proxy', 'tun'):
        option=loc(f'[data-testid="connection-mode-{mode}"]')
        option.click()
        page.mouse.move(2, 2)
        wait(240)
        assert option.get_attribute('aria-pressed') == 'true'
        # Canvas resolves both rgb() and color(srgb ...) from color-mix.
        ratios=option.evaluate("""el=>{
          const ctx=document.createElement('canvas').getContext('2d',{willReadFrequently:true})
          const light=color=>{
            ctx.fillStyle=color
            ctx.fillRect(0,0,1,1)
            return Array.from(ctx.getImageData(0,0,1,1).data).slice(0,3)
              .map(v=>v/255).map(v=>v<=.04045?v/12.92:((v+.055)/1.055)**2.4)
              .reduce((a,v,i)=>a+v*[.2126,.7152,.0722][i],0)
          }
          const bg=light(getComputedStyle(el).backgroundColor)
          return ['.mode-title','.setting-hint'].map(selector=>{
            const fg=light(getComputedStyle(el.querySelector(selector)).color)
            return (Math.max(fg,bg)+.05)/(Math.min(fg,bg)+.05)
          })
        }""")
        assert min(ratios)>=4.5, (i,mode,ratios)
    loc('[data-settings-cat="4"]').click()
    sample_accent('.update-card .titleicon', 'backgroundColor')
    nav('vps')
    sample_accent('.paste small', 'color')
    sample_accent('.figure', 'backgroundImage')
    sample_accent('.figure', 'backgroundImage', '::before')
    for gradient in ('top', 'lip', 'face', 'lit', 'haze'):
        sample_accent('#vps-' + gradient + ' stop', 'stopColor')
    sample_accent('#vps-grid path', 'stroke')
    sample_accent('.art .wave', 'stroke')
    sample_accent('.art .t3 path', 'stroke')
    nav('game')
    sample_accent('.banner', 'backgroundImage')
    sample_accent('.banner .icon', 'color')
    sample_accent('.banner .icon', 'backgroundColor')
    sample_accent('.node .titleicon', 'backgroundColor')
    sample_accent('.node .titleicon', 'borderTopColor')
    page.get_by_test_id('game-apply').click()
    sample_accent('.path:not(.wait)', 'backgroundColor')
    sample_accent('.path label', 'color')
    nav('settings')
    loc('[data-settings-cat="1"]').click()
fixed = [key for key, values in accent_samples.items() if len(values) != 8]
assert not fixed, ('Accents did not follow all eight swatches', fixed)
print("VPS illustration, game routes and update icon follow all eight accents")
print("TUN and proxy contrast verified across all eight accents")
ev("localStorage.setItem('carbon.motion','off')")
page.reload()
nav("settings")
loc(".categories button").nth(1).click()
assert loc(".swatch").nth(7).get_attribute("aria-pressed")=="true"
assert ev("document.documentElement.dataset.motion")== "on"
for width,height in [(980,640),(1220,780),(800,600),(860,600)]:
    page.set_viewport_size({"width": width,"height": height})
    for tab in ["dashboard","tunnels","radar","settings"]:
        nav(tab)
        assert ev("document.querySelector('main').scrollWidth<=document.querySelector('main').clientWidth")
nav("dashboard")
loc(".power-actions button").first.click()
assert loc("dialog").is_visible()
page.keyboard.press("Escape")
nav("tunnels")
page.get_by_text("Добавить туннель").click()
loc(".drawer input[required]").fill("Тестовое правило")
page.keyboard.press("Escape")
page.get_by_text("Продолжить").click()
loc('input[placeholder*="Вручную"]').fill("editor.exe")
loc(".drawer footer .primary").click()
wait(490)
assert "Тестовое правило" in loc("main").inner_text()
loc(".field input").fill("editor.exe")
wait(300)
assert loc("[data-tunnel-card]").count()==1
loc('[aria-label^="Действия"]').click()
page.get_by_text("Редактировать",exact=True).click()
loc(".drawer [data-rule-name]").fill("Проверка архива")
loc(".drawer footer .primary").click()
wait(490)
loc(".field input").fill("editor.exe")
wait(320)
page.get_by_role("button", name="Действия · Проверка архива").click()
assert not page.get_by_text("В архив",exact=True).count()
page.keyboard.press("Escape")
nav("settings")
loc(".categories button").nth(3).click()
assert not page.get_by_text("Архив туннелей").count()
nav("tunnels")
loc(".field input").fill("editor.exe")
wait(300)
assert page.get_by_role("switch", name="Проверка архива").is_visible()
loc('[aria-label^="Действия"]').click()
page.get_by_text("Удалить",exact=True).click()
loc(".dialog .danger").click()
wait(400)
assert not loc("[data-tunnel-card]").count()
page.emulate_media(reduced_motion="reduce")
page.wait_for_function("() => document.documentElement.dataset.motion==='off'")
assert ev("document.getAnimations().length")==0
page.emulate_media(reduced_motion="no-preference")
page.wait_for_function("() => document.documentElement.dataset.motion==='on'")
assert not errors, errors
print("Demo, drag, modal, settings, layouts, persistence and reduced motion passed")

mock = subprocess.check_output(
    [
        "node",
        "--experimental-strip-types",
        "--input-type=module",
        "-e",
        "import { MOCK_APP_STATE as s, MOCK_RADAR_ITEMS as r } from './ui/src/mockState.ts'; console.log(JSON.stringify({s,r}))",
    ],
    cwd=repo,
    encoding="utf-8",
)
page.add_init_script(
    """(() => {
 const {s,r} = """
    + mock
    + """;
 let handler, waiting;
 const options={accent:"carbon",language:"ru",systemAllowed:true,visible:true};
 s.servers = Array.from({length:663},(_,i)=>({...s.servers[i%10], name:'Test server '+i}));
 s.activeMainNode=s.servers[0].name;
 window.all=s.servers;window.s=s;
 window.progress=(sequence,done,results,phase='running',runId=window.run.runId)=>hostEvent(phase==='running'?'pingRunProgress':'pingRunFinished',{runId,sequence,done,results,total:run.names.length,answered:done-results.filter(x=>x.pingMs===null).length,active:phase==='running'?[run.names[1]]:[],phase});

 const radar=Array.from({length:150},(_,i)=>({...r[0],key:'row'+i,processName:'app'+i}));
 radar[0]={...radar[0],processName:'VeryLongProcessName'.repeat(12),host:'subdomain.'.repeat(18)+'example.test',
    destinationIp:'2001:db8:ffff:ffff:ffff:ffff:ffff:ffff',matchedTunnelId:'discord',
    currentChain:'TUNNEL_discord -> MOSCOW-AUTO -> '+'test'.repeat(55),matchedRule:'ProcessName:'+'a'.repeat(200)};
 window.radarBase=radar;window.hostEvent=(event,data)=>handler({data:{type:'event',event,data:structuredClone(data)}});
 window.resume=ok=>waiting(ok);
 window.refreshState=()=>hostEvent('state',s);
 window.present=patch=>hostEvent('presentation',Object.assign(options, patch));
 window.chrome ??= {};
 window.chrome.webview={
   addEventListener:(_,fn)=>handler=fn,
   postMessage:msg=>{
     const {action,id,payload}=JSON.parse(msg)
     const send=(data,ok=true)=>handler({data:{type:'response',id,ok,data:structuredClone(data),error:'Simulated error'}});
     switch(action){
       case 'getUiPreferences': return send(options)
       case 'getReports': return send({decided:true,clientId:null})
       case 'getPendingDeepLink':return send({preview:null,error:null})
       case 'setAccent': options.accent=payload.accent;return send(options)
       case 'getPingRunStatus': return send(null)
       case 'getRunningApps': return send([])
       case 'startPingRun': window.run=payload;return send(payload.runId)
       case 'cancelPingRun':window.stopId=payload.runId;return send({})
       case 'setSubscriptionUrl':return send(s)
       case 'canUndoBackup':return send(false)
       case 'forgetQr':return send(true)
       case 'inspectSource':return payload.source.includes('fail.invalid')?send(null,false):
         send({token:'demo-source',description:'https://example.invalid/••••',isLocal:false,scheme:'https'})
       case 'reviewImport':return send({token:'demo-review',count:window.all.length,skipped:0})
       case 'acceptImport':if(payload.token!=='demo-review')throw Error('invalid review');s.servers=window.all;return send(s)
       case 'manageSubscription':if(payload?.source?.includes('fail.invalid'))return send(null,false);s.servers=window.all;return send(s)
       case 'refreshSubscription':if(payload?.subscriptionUrl?.includes('fail.invalid'))return send(null,false);s.servers=window.all;return send(s)
       case 'getState':return send(s)
       case 'uiReady':window.ready=true;return send({})
       case 'analyzeRoute':return send({conflicts:[],affected:[]})
       case 'getRadar':return send(radar)
       case 'stopCore':case 'startCore':case 'toggleMainVpn':
         waiting=ok=>{
           if(ok) {
             if(action==='toggleMainVpn') {
               if(!payload.enabled && payload.expectedGuard!==false) throw Error('missing explicit direct confirmation')
               s.mainVpnEnabled=payload.enabled
             }
             else s.coreRunning=action==='startCore'
           }
           send(s,ok)
         }
         return;
       default:
         console.error('Unsupported mock '+action)
         return send(null,false)
     }
   }
 };
})();"""
)
page.goto(url)
page.wait_for_function("() => window.ready")
wait(450)
assert loc("[data-slot]").count() == 80
btn = loc("[data-power]")
ev("""s.hotspotLteMode=true;s.configWarnings=["Режим LTE активен: выбранный узел test","Выбранный адаптер test отключён — используется автоопределение интерфейса.","Трафик заблокирован"];refreshState()""")
assert not loc('[data-testid="hotspot-setting"]').count()
loc(".warning").first.wait_for()
assert loc(".warning").all_text_contents()==["Трафик заблокирован"]
ev("s.hotspotLteMode=false;s.configWarnings=[];refreshState()")
page.set_viewport_size({"width": 800, "height": 600})
for language in ["en", "zh-CN", "ru"]:
    page.evaluate("language=>present({language})",language)
    page.wait_for_function("lang=>document.documentElement.lang===lang",arg=language)
    for tab in ["tunnels", "dashboard"]:
        nav(tab)
        assert loc('main').evaluate("e => e.scrollWidth <= e.clientWidth")
        assert ev("document.documentElement.dataset.motion") == "on"
page.set_viewport_size({"width": 1220, "height": 780})


def command(button, ok, mode):
    button.click()
    wait(90)
    assert (
        btn.get_attribute("aria-busy") == "true"
        and btn.get_attribute("data-power") == mode
    )
    assert not ev(
        "document.querySelector('[data-shield-check]').getAnimations().length"
    )
    ev("resume(" + json.dumps(ok) + ")")
    wait(80)


btn.click()
loc("dialog[open]").wait_for()
assert btn.get_attribute("aria-busy")=="false" and ev("s.mainVpnEnabled")
assert "IP" in loc("dialog[open]").inner_text()
command(loc(".dialog .danger"), True, "mainOn")
assert btn.get_attribute("data-power") == "tunnelsOnly"
wait(700)
command(btn, False, "tunnelsOnly")
assert loc("[role=alert]").count() == 1 and ev(
    "document.querySelector('.power-wave').getAnimations().length"
)
assert btn.get_attribute("data-power") == "tunnelsOnly"
wait(500)
command(btn, True, "tunnelsOnly")
assert btn.get_attribute("data-power") == "mainOn"
assert ev("document.querySelector('[data-shield-check]').getAnimations().length")
ev("present({visible:false})")
wait(190)
assert ev(
    "[document.documentElement.dataset.motion,document.getAnimations().length]"
) == ["off", 0]
ev("present({visible:true})")
wait(600)
page.get_by_text("Остановить ядро").click()
command(loc(".dialog .danger"), True, "mainOn")
assert btn.get_attribute("data-power") == "stopped"
wait(450)
command(btn, True, "stopped")
assert btn.get_attribute("data-power") == "mainOn"
wait(760)
ev("refreshState()")
wait(70)
assert not ev("document.getAnimations().some(a=>a.id==='power')")
loc(".server-tools input").fill("Test server 422")
assert loc("[data-slot]").count() == 1
loc(".server-tools input").fill("")
page.get_by_text("Пинг всех",exact=False).click()
assert ev("run.names.length")==663
assert not loc(".ping-badge").count()
ev("window.oldId=run.runId; progress(1,1,[{name:run.names[0],pingMs:18}])")
assert loc(".ping-cell").first.inner_text()=="18 мс"
assert loc(".run-track[role=progressbar]").get_attribute("aria-valuenow")=="1"
loc(".field input").fill("Test server 422")
nav("settings")
loc(".ping-badge").click()
assert loc(".field input").input_value()=="Test server 422"
page.get_by_text("Отменить",exact=True).click()
assert ev("stopId===oldId")
ev("progress(2,1,[],'cancelled')")
page.get_by_text("Пинг найденных",exact=False).click()
assert ev("run.names.length")==1
ev("progress(8,3,[],'finished',oldId);progress(1,1,[{name:run.names[0],pingMs:null}],'finished')")
assert loc(".ping-cell").first.inner_text()=="Нет ответа"
assert loc(".ping-neutral").first.inner_text()=="Нет ответа"
assert not loc(".run-panel").count()
page.get_by_role("button",name="Повторить без ответа").click()
ev("progress(1,1,[{name:run.names[0],pingMs:23}],'finished')")
assert loc(".ping-cell").first.inner_text()=="23 мс"
ev("""() => {let t=Date.now(); for(let i=0;i<8;i++)hostEvent('telemetry',{sampledAt:t-(7-i)*2000,uploadSpeedBps:0,downloadSpeedBps:i*100000})}""")
loc(".traffic.down").focus()
page.keyboard.press("ArrowLeft")
assert "586" in loc(".traffic.down output").inner_text()
nav("radar")
wait(380)
assert loc("[data-radar-row]").count() == 20
loc("main input").first.fill("app149")
assert loc("[data-radar-row]").count()==1
loc("main input").first.fill("")
loc("[data-radar-row]").nth(19).wait_for(state="attached")
for count in [50,80,110,140,150]:
    loc("[data-radar-row]").last.scroll_into_view_if_needed()
    page.wait_for_function("n=>document.querySelectorAll('[data-radar-row]').length>=n",arg=count)
ev("document.querySelector('main').scrollTop=0")
wait(100)
assert loc("[data-radar-row]").count()==150
ev("""() => {
 window.scroller=document.querySelector('main');
 window.bottom=()=>scroller.scrollHeight-scroller.clientHeight;
 window.reorder=n=>hostEvent('radar', radarBase.slice(n).concat(radarBase.slice(0,n)));
 scroller.scrollTop=bottom()
}""")
wait(120)
for offset in (140, 62, 18, 0):
    ev(f"reorder({offset})")
    wait(120)
    assert ev("Math.abs(scroller.scrollTop-bottom())<2 && bottom()>500")
ev("scroller.scrollTop=1710")
wait(90)
ev("reorder(24)")
wait(150)
assert ev("Math.abs(scroller.scrollTop-1710)<2")
ev("reorder(0);scroller.scrollTop=0")
wait(240)
row = loc("[data-radar-row]").first
assert row.get_by_text("Discord", exact=True).is_visible()
for width, height in [(1220, 780), (980, 640), (800, 600), (860, 600)]:
    page.set_viewport_size({"width": width, "height": height})
    assert row.evaluate("""row => {
      const grid=row.querySelector('.radar-grid');
      const cells=[...grid.children].map(c=>c.getBoundingClientRect());
      return grid.scrollWidth<=grid.clientWidth && cells.every((a,i)=>cells.slice(i+1).every(b=>
        a.right<=b.left || b.right<=a.left || a.bottom<=b.top || b.bottom<=a.top));
    }""")
row.locator("button").nth(1).click()
wait(320)
row.locator(".route-fold summary").last.press("Enter")
assert "TUNNEL_discord -> MOSCOW-AUTO" in row.locator("dl").first.inner_text()
assert ev(
    "document.querySelector('main').scrollWidth<=document.querySelector('main').clientWidth"
)
row.locator("button").nth(1).click()
page.set_viewport_size({"width": 1220, "height": 780})
wait(330)
row.locator("button").first.click()
row.locator("[data-scope]").wait_for()
ev("reorder(50)")
wait(100)
assert row.get_by_title("Discord",exact=True).is_visible()
ev("reorder(0)")
assert row.locator("[data-scope]").evaluate("el=>el===document.activeElement")
page.keyboard.press("Tab")
assert row.locator("[data-destination]").evaluate("el=>el===document.activeElement")
page.keyboard.press("Escape")
loc("[data-destination]").wait_for(state="detached")
assert row.locator("button").first.evaluate("el=>el===document.activeElement")
row.locator("button").nth(1).click()
loc("[data-frozen]").click()
ev("reorder(60)")
wait(120)
assert row.get_by_title("Discord",exact=True).is_visible()
ev("reorder(0)")
loc("[data-frozen]").click()
page.mouse.move(640, 420)
page.keyboard.down("Control")
page.mouse.wheel(0, 360)
wait(190)
print(
    "frozen",
    loc("[data-frozen]").inner_text(),
    ev('document.querySelector("main").scrollTop'),
)
assert loc("[data-frozen]").get_attribute("data-frozen") == "true"
assert ev('document.querySelector("main").scrollTop') > 0
page.keyboard.up("Control")
nav("settings")
assert ev('document.querySelector("main").scrollTop') == 0
assert not errors, errors
print(
    "Mock IPC, pending, failure, success, hide/restore, 663 servers and 150 connections passed"
)
nav("dashboard")
for patch, expected in [({"mainBlocked":True},"blocked"), ({"mainBlocked":False,"mainDirect":True},"direct"), ({"mainDirect":False,"mainConfirmed":False},"pending"), ({"mainConfirmed":True},"mainOn")]:
    ev("patch=>{Object.assign(s,patch);refreshState()}",patch)
    loc('[data-power="'+expected+'"]').wait_for()
ev("""() => {
  s.hasMoscowServers=false;
  s.faceitWebBlocked=true;
  s.faceitMoscowWhitelistEnabled=true;
  s.tunnels=['CS2','MO','Game'].map((name,i)=>({...s.tunnels[0],name,id:'game'+i,
    enabled:true,isHidden:false,routeMode:'MoscowAuto'}));
  s.tunnelStatuses=Object.fromEntries(s.tunnels.map(t=>[t.id,{isBlockedKillSwitch:true,
    effectiveTarget:'Заблокировано',warning:'Выберите другой маршрут'}]));
  s.servers[0].pingMs=67;s.servers[1].pingMs=120;s.servers[2].pingMs=360;
  refreshState();
}""")
loc(".field input").fill("")
page.get_by_text("· заблокировано 4").wait_for()
assert not loc(".warning").count()
for tone,rgb in [('good','99, 220, 164'),('medium','240, 210, 111'),('slow','255, 133, 141')]:
    cell=loc(".ping-cell.ping-"+tone).first
    cell.wait_for()
    wait(200)
    assert cell.evaluate("el=>getComputedStyle(el).color")=='rgb('+rgb+')'
loc(".power-actions button").first.click()
page.get_by_text("Изменить маршруты для",exact=False).click()
assert page.get_by_text("В подписке нет серверов Москвы",exact=False).count()==3
page.get_by_text("Добавить туннель").click()
assert loc("dialog select").first.input_value()=="MainVpn"
assert not loc('dialog option[value="MoscowAuto"]').count()
page.keyboard.press("Escape")
nav("dashboard")
loc(".power-actions button").first.click()
page.get_by_text("Выбрать сервер для сайта",exact=False).click()
loc("#faceit-moscow-server-select").wait_for()
page.wait_for_function("""()=>{
    const rect=document.querySelector('#faceit-moscow-server-select').getBoundingClientRect()
    return rect.top >= document.querySelector('main').getBoundingClientRect().top && rect.bottom <= innerHeight
}""")
assert loc('[data-testid="faceit-routing-switch"]').is_enabled()
ev("s.faceitMoscowWhitelistEnabled=false;s.faceitWebBlocked=false;refreshState()")
wait(100)
assert loc('[data-testid="faceit-routing-switch"]').is_disabled()
page.get_by_text("Обновления", exact=True).click()
ev("s.appUpdate={...s.appUpdate,status:'error',error:'Повторите попытку'}; refreshState()")
page.get_by_text("Открыть GitHub").wait_for()
ev("s.appUpdate={...s.appUpdate,status:'downloading',error:null,downloadProgress:75,downloadedBytes:753,totalBytes:1000}; refreshState()")
assert '75%' in loc('[data-testid="app-update-card"]').inner_text()
nav("dashboard")
print("Missing Moscow, FACEIT, ping colors and update controls passed")
ev("s.servers=[];s.subscription.hasSourceUrl=false;s.coreRunning=false;refreshState()")
loc(".intro").wait_for()
assert loc(".intro .primary").is_disabled()
loc(".intro input").fill("https://fail.invalid/test")
loc(".intro .primary").click()
loc(".intro [role=alert]").wait_for()
assert loc(".intro input").get_attribute("type")=="password"
loc(".intro input").fill("https://example.invalid/test")
loc(".intro .primary").click()
loc('[data-testid="import-preview"]').wait_for()
assert not loc(".hero").is_visible()
loc("dialog .primary").click()
loc('[data-testid="import-result"]').wait_for()
assert not loc(".hero").is_visible()
loc("dialog .primary").click()
wait(350)
assert loc(".hero").is_visible()
assert not errors,errors
print("Ping events, telemetry, stale replies and first launch passed")
browser.close()
pw.stop()
